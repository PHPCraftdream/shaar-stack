//! The direct-candidate phase of one dial attempt (leaves R1 and BDAY-6).
//!
//! Candidates are ordered public-first and started one after another with a short stagger, as in
//! RFC 8305 section 5: the next one starts when the previous has finished without a session, or
//! when [`CANDIDATE_STAGGER`] has passed and it is still silent. The first session wins and the
//! rest are dropped. A silent private or local candidate keeps a fixed slice and a silent public
//! one the whole attempt deadline, so a record of N silent candidates costs one attempt and not N
//! of them (runs 36 to 55 of item 62 spent 7 to 14 s on that before the first punch round).
//!
//! With a punch channel the public candidates are cut earlier, so that the punch runs in the same
//! attempt, at the price of one more direct attempt for a silent address. This is decided once, at
//! the start of the direct phase ([`punch_limit`]): only an attempt with enough time left for both
//! is cut, and all its public candidates share one limit. A private or local candidate beside them
//! ends by that limit too. This happens once per link episode. A cut address has not failed: it
//! stays in the list, and from then until the link is lost candidates keep their usual time again.
//! The rule covers a composed Client, a lane and a configured server address hint.
//!
//! Trade-off: a real public handshake slower than the limit does not finish in that attempt and
//! needs the next one, unless the punch opens a path first.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use tokio::time::{Instant, sleep_until, timeout_at};

use crate::network::NetworkError;
use crate::network::signaling::punch::EXCHANGE_BUDGET;
use crate::path::DialError;

/// Fixed connect slice for one private/local-scope candidate (R1): a silent candidate must not
/// consume the whole attempt deadline. Public-scope candidates keep the full remaining deadline, except under [`punch_limit`].
pub(in crate::startup::role) const LOCAL_CANDIDATE_SLICE: Duration = Duration::from_secs(1);

/// How long a silent candidate is given before the next one starts beside it.
pub(in crate::startup::role) const CANDIDATE_STAGGER: Duration = Duration::from_millis(250);

/// What a silent public candidate leaves of an attempt to the punch.
const PUNCH_SHARE: Duration = Duration::from_secs(2);

/// The least a public candidate is given when it is cut.
const PUBLIC_CANDIDATE_FLOOR: Duration = Duration::from_secs(1);

/// The least time an attempt needs to be cut: the floor, and one punch exchange after it.
const LEAST_TO_CUT: Duration = PUBLIC_CANDIDATE_FLOOR.saturating_add(EXCHANGE_BUDGET);

/// The one limit of the public candidates of a direct phase that starts at `start` under a punch
/// channel: [`PUNCH_SHARE`] before the deadline, but [`PUBLIC_CANDIDATE_FLOOR`] after `start` at
/// the earliest. `None`, for no cut, with less than [`LEAST_TO_CUT`] left.
fn punch_limit(start: Instant, deadline: Instant) -> Option<Instant> {
    let left = deadline.saturating_duration_since(start);
    (left >= LEAST_TO_CUT)
        .then(|| start + left.saturating_sub(PUNCH_SHARE).max(PUBLIC_CANDIDATE_FLOOR))
}

/// A denied or mismatched key is infrastructure-level rejection: retrying
/// the same key through another transport must not evade admission.
fn fatal_peer_error(error: &NetworkError) -> bool {
    matches!(
        error,
        NetworkError::AccessDenied | NetworkError::PeerMismatch
    )
}

/// Dialer-side scope heuristic (R1; documented here because the signed record
/// carries bare socket addresses with no scope information). Private/local
/// scope covers RFC 1918, CGNAT 100.64/10, IPv4 loopback and link-local, and
/// IPv6 loopback and link-local (IPv4-mapped forms count as their embedded
/// IPv4 range). Custom/fabric addresses never arrive as candidates: the
/// record publisher admits bare `TransportAddr::Ip` entries only. Everything
/// else is treated as public/reflexive scope.
pub(in crate::startup::role) fn candidate_is_local(address: SocketAddr) -> bool {
    match address.ip() {
        IpAddr::V4(ip) => ipv4_is_local(ip),
        IpAddr::V6(ip) => ipv6_is_local(ip),
    }
}

/// IPv4 ranges of the documented private/local heuristic.
fn ipv4_is_local(ip: Ipv4Addr) -> bool {
    let [first, second, _, _] = ip.octets();
    first == 10
        || (first == 172 && (16..=31).contains(&second))
        || (first == 192 && second == 168)
        || (first == 100 && (64..=127).contains(&second))
        || first == 127
        || (first == 169 && second == 254)
}

/// IPv6 ranges: loopback and link-local, with IPv4-mapped addresses
/// classified as their embedded IPv4 range.
fn ipv6_is_local(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return ipv4_is_local(mapped);
    }
    ip.is_loopback() || (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Stable public-first reordering (R1): public/reflexive-scope candidates
/// keep their record order ahead of private/local-scope candidates, which
/// keep theirs.
pub(in crate::startup::role) fn public_first_order(candidates: &mut [SocketAddr]) {
    // `sort_by_key` is stable and `false` (public) sorts before `true` (local); the
    // list is bounded by MAX_CANDIDATES, so this is a handful of comparisons.
    candidates.sort_by_key(|candidate| candidate_is_local(*candidate));
}

/// Drops from a fresh record the addresses that already failed in this dialer (leaf BDAY-6): a
/// candidate that timed out or refused once is not dialed again for the same record, because
/// every cycle of attempts would otherwise spend its whole slice on it again before the punch.
pub(in crate::startup::role) fn without_failed(
    candidates: &mut Vec<SocketAddr>,
    failed: &[SocketAddr],
) {
    candidates.retain(|candidate| !failed.contains(candidate));
}

/// The direct-candidate phase of one attempt. Returns the first completed session, or `None` when
/// every candidate was tried and failed, so the caller reaches the punch and relay phases. `Err`
/// still ends the attempt when the deadline was spent with candidates not started yet (they stay
/// in the list for the next attempt) or when the peer was denied (`fatal_peer_error`; the whole
/// list is kept). Every candidate that timed out or was refused is moved to `failed`, except a
/// cut one, which stays in the list.
///
/// `punch_cut` is `None` without a punch channel. With one it says whether a candidate was already
/// cut in this link episode, and is set when this call cuts one.
/// cancel-safe: NO — handshakes may complete after cancellation; the abandoned links close on
/// drop and the candidate list stays consistent.
pub(in crate::startup::role) async fn dial_candidate_list<T, C, Fut>(
    candidates: &mut Vec<SocketAddr>,
    failed: &mut Vec<SocketAddr>,
    deadline: Instant,
    mut punch_cut: Option<&mut bool>,
    mut connect: C,
) -> Result<Option<T>, DialError>
where
    C: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<T, NetworkError>> + 'static,
{
    public_first_order(candidates);
    let mut list = std::mem::take(candidates);
    let mut next = 0;
    // Decided once: every candidate of this call is under the same rule.
    let has_public = list.iter().any(|address| !candidate_is_local(*address));
    let may_cut = has_public && punch_cut.as_deref() == Some(&false);
    let shared = may_cut
        .then(|| punch_limit(Instant::now(), deadline))
        .flatten();
    let mut cut = Vec::new();
    let mut stagger_at: Option<Instant> = None;
    let mut pending = FuturesUnordered::new();
    loop {
        let can_start = next < list.len() && Instant::now() < deadline;
        let stagger_due = stagger_at.is_some_and(|at| Instant::now() >= at);
        if can_start && (pending.is_empty() || stagger_due) {
            let address = list[next];
            next += 1;
            let own = if candidate_is_local(address) {
                deadline.min(Instant::now() + LOCAL_CANDIDATE_SLICE)
            } else {
                deadline
            };
            let limit = shared.map_or(own, |shared| own.min(shared));
            let cuts = limit < own;
            let attempt = connect(address);
            pending.push(async move { (address, cuts, timeout_at(limit, attempt).await) });
            stagger_at = Some(Instant::now() + CANDIDATE_STAGGER);
            continue;
        }
        if pending.is_empty() {
            break;
        }
        let done = match stagger_at.filter(|_| can_start) {
            Some(at) => tokio::select! {
                biased;
                done = pending.next() => done,
                () = sleep_until(at) => continue,
            },
            None => pending.next().await,
        };
        let Some((address, cuts, outcome)) = done else {
            break;
        };
        match outcome {
            Ok(Ok(session)) => return Ok(Some(session)),
            // Upstream text is redacted: `DialError` carries no payload.
            Ok(Err(error)) if fatal_peer_error(&error) => {
                *candidates = list;
                return Err(DialError);
            }
            // Cut for the punch: not a failure, it gets the whole deadline later.
            Err(_) if cuts => {
                cut.push(address);
                // The one cut of a link episode is spent by a public candidate only.
                if let Some(flag) = punch_cut.as_deref_mut() {
                    *flag |= !candidate_is_local(address);
                }
            }
            // A timeout or a refusal: this candidate is done, the others go on.
            Ok(Err(_)) | Err(_) => failed.push(address),
        }
    }
    let unstarted = next < list.len();
    // The cut and the unstarted ones stay, in their order.
    let mut index = 0;
    list.retain(|address| {
        index += 1;
        index > next || cut.contains(address)
    });
    *candidates = list;
    if unstarted {
        return Err(DialError);
    }
    Ok(None)
}

#[cfg(test)]
#[path = "candidates_tests.rs"]
mod tests;
