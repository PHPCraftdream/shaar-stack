//! The contact's side of a rotation (FLEX-L4c): ask the trusted old key whether
//! it moved, check its proof, and send the signed acceptance only after the
//! target admitted us. Every request goes over the control channel, so it takes
//! no data session slot and touches no lane. Nothing is stored here. Where direct
//! is blocked, a key-only request goes over the Yggdrasil standby (PDN-6).

mod route;
#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use self::route::Route;
use super::super::Domain;
use super::desk::{MAX_PROOF_VALIDITY, acceptance_message, unix_now};
use super::{KeyRotationProof, RotationError};
use crate::identity::{Identity, PeerKey};
use crate::network::observe::SinkContext;
use crate::network::{
    Acceptance, Answer, Endpoint, FailureKind, Limits, NetworkError, Request, RotationOffer,
};
use crate::startup::facade::{Peer, PeerError, PeerTarget, SdkError};

/// Most attempts of one request that [`refused_for_now`] lets through again.
const ATTEMPTS: u32 = 4;
/// The first pause between attempts, doubled each time: 1.4 s in all, longer than the
/// second for which a Server holds the slot of an answered connection.
const BACKOFF: Duration = Duration::from_millis(200);
/// The bound of one request to one destination, attempts and candidates included.
const EXCHANGE_BOUND: Duration = Duration::from_secs(20);
/// The bound of one candidate address of a key-only destination.
const CANDIDATE_BOUND: Duration = Duration::from_secs(10);
/// With a standby: how long the native path, its lookup included, runs alone before the
/// standby starts beside it.
const NATIVE_SHARE: Duration = Duration::from_secs(10);
/// The longest wait for the drain of a direct request's own socket: more than the 3 s
/// that iroh grants a closing endpoint, which a shorter wait would cut and log as an error.
const CLOSE_BOUND: Duration = Duration::from_secs(5);

/// What the old key answered when asked whether it moved.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationNotice {
    /// It offers this contact no move.
    NotOffered,
    /// It offers a move whose proof passed every check; accepting is the program's choice.
    Offered(VerifiedRotation),
    /// It offered a move whose window ended before this contact accepted it.
    WindowClosed,
}

/// An offer of the trusted old key that passed every check, bound to that key and to
/// the contact that asked; only [`Peer::ask_rotation`] makes one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifiedRotation {
    rotation_id: [u8; 16],
    old: PeerKey,
    target: PeerKey,
    contact: PeerKey,
    not_after: u64,
}

impl VerifiedRotation {
    /// The identifier of the rotation.
    pub fn rotation_id(&self) -> [u8; 16] {
        self.rotation_id
    }

    /// The trusted key that offered the move.
    pub fn old(&self) -> PeerKey {
        self.old
    }

    /// The key the contact is asked to move to.
    pub fn target(&self) -> PeerKey {
        self.target
    }

    /// The last Unix second at which the proof of this offer was valid.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }
}

impl fmt::Debug for VerifiedRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedRotation")
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// Why a rotation was not offered or not accepted: no move was confirmed to this call,
/// so the program keeps the old key. No variant carries a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RotationFailure {
    /// The proof sent by the old key failed a check.
    Proof(RotationError),
    /// The offer was verified for another own key, old key or target.
    OtherKeys,
    /// The target was not reached; no acceptance was sent.
    TargetUnreachable,
    /// The target does not admit this key; no acceptance was sent.
    TargetDenied,
    /// The old key has no offer to accept.
    NoRotation,
    /// The offer was replaced or withdrawn; ask again.
    Stale,
    /// The old key refused the request. After a slow confirmation this is not final.
    Refused,
    /// The window of the offer has ended.
    WindowClosed,
}

impl RotationFailure {
    /// See [`SdkError::may_pass`](crate::SdkError::may_pass).
    pub(crate) fn may_pass(&self) -> bool {
        match self {
            Self::Proof(_) | Self::OtherKeys | Self::Stale | Self::WindowClosed => false,
            Self::TargetUnreachable | Self::TargetDenied | Self::NoRotation | Self::Refused => true,
        }
    }
}

impl fmt::Display for RotationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proof(error) => write!(f, "{error}"),
            Self::OtherKeys => f.write_str("the rotation offer belongs to other keys"),
            Self::TargetUnreachable => f.write_str("the rotation target was not reached"),
            Self::TargetDenied => f.write_str("the rotation target does not admit this key"),
            Self::NoRotation => f.write_str("there is no rotation to accept"),
            Self::Stale => f.write_str("the rotation offer is no longer current"),
            Self::Refused => f.write_str("the rotation request was refused"),
            Self::WindowClosed => f.write_str("the rotation window has ended"),
        }
    }
}

impl std::error::Error for RotationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Proof(error) => Some(error),
            _ => None,
        }
    }
}

impl Peer {
    /// Asks the address at `old`, under the key this program already trusts, whether
    /// it moved. The TLS peer is pinned to `old.key()`, and an offer is returned only
    /// after its proof passed every check: issued by that key, for this Peer's key,
    /// non-zero rotation id, a target that is neither of the two, a valid signature,
    /// issued at most 300 s ahead of this clock, not past its `not_after` (that end has
    /// no tolerance) and valid for at most one hour. Nothing is accepted or stored. A
    /// contact that already moved is offered its target again, also after the window.
    ///
    /// The SDK cannot know whose key the target is. The program must refuse, or ask the
    /// user about, a target that is another contact's key or one of its own addresses:
    /// messages meant for one contact would reach another.
    ///
    /// A key-only `old` needs a composed Peer and is dialed natively, as
    /// [`Peer::connect`] does. A failed check is `SdkError::Rotation`; a failure to ask
    /// is `SdkError::Network`, `AccessDenied`, `Peer` or `Closed`.
    ///
    /// Where the Server runs Yggdrasil in `standby` and does not refuse the key, a key-only
    /// request also goes over Yggdrasil once the native path has failed or has had 10 s
    /// (written, not yet run). The native path goes on as before, and the first answer or
    /// denial wins. The key need not be allowed: its binding is held for this request alone
    /// and admits no data and nothing inbound. The answering Server must have a binding for
    /// this Peer's key, or the standby times out. When both fail, the error is the lookup's
    /// (`SdkError::Peer`) if it gave no candidate and Yggdrasil did not reach the
    /// destination, `SdkError::Closed` after a stop, else that of Yggdrasil.
    ///
    /// Bounds: the lookup of a key-only destination 30 s, the request 20 s, a Direct
    /// socket 20 s to bind and 5 s to close. Yggdrasil ends 20 s after the request began,
    /// beside the lookup where that one is still running. Native candidates that met a
    /// capacity close beside it and all failed are walked once more after it has failed,
    /// within another 20 s. The request is attempted up to four times, and again only after
    /// the Server's capacity close (it holds one control connection per contact and four in
    /// all) or a connection that closed under it. At most four rotation requests of one Peer
    /// run at once; a further one waits for its turn, and that wait is outside these bounds.
    /// With a standby the lookup is part of the request and of its turn.
    /// cancel-safe: a dropped call changes nothing and leaves nothing running; the old
    /// address may keep this contact's control slot for a few seconds.
    pub async fn ask_rotation(&self, old: PeerTarget) -> Result<RotationNotice, SdkError> {
        let route = self.route(old).await?;
        match self.request(old.key(), &route, &Request::AskProof).await? {
            Answer::NoRotation => Ok(RotationNotice::NotOffered),
            Answer::Proof(wire) => verify_offer(&wire, unix_now(), &old.key(), &self.key())
                .map(RotationNotice::Offered)
                .map_err(|error| RotationFailure::Proof(error).into()),
            Answer::WindowClosed => Ok(RotationNotice::WindowClosed),
            Answer::Refused => Err(RotationFailure::Refused.into()),
            Answer::Accepted | Answer::Stale | Answer::Address(_) => {
                Err(SdkError::Network(NetworkError::Protocol))
            }
        }
    }

    /// Accepts `offer`: first asks `target` over the control channel, then sends the
    /// signed acceptance to `old`. `Ok` means the old address answered that the contact
    /// moved. Declining needs no call.
    ///
    /// The first step shows that `target` answers under the offered key and admits this
    /// Peer to its control channel; it takes no data session and reaches no application
    /// handler. The offered key need not be allowed first, over the standby either. The step
    /// does not show data admission: the target may have no free session slot, or still hold
    /// this contact as moved. To move back to such an address, its owner must first remove
    /// the contact's key there and allow it again.
    ///
    /// Record `offer.target()` before this call, and try it if `old` later refuses
    /// data: the answer can be lost after the move was recorded, and `Refused` after a
    /// slow confirmation is not final.
    ///
    /// `old` and `target` must name the keys of the offer, and the offer must have
    /// been verified by a Peer with this key (`RotationFailure::OtherKeys`). After an
    /// error that is no `RotationFailure` the acceptance may or may not have been
    /// recorded; calling again with the same offer is safe. It learns the outcome only if
    /// the old address still answers and, over the standby, still holds a binding for this
    /// Peer. The old address decides about the window: a repeat of a recorded acceptance
    /// succeeds after it.
    ///
    /// Bounds: as for [`Peer::ask_rotation`], once for `target` and once for `old`.
    /// cancel-safe: NO — a dropped call leaves nothing running, but an acceptance
    /// already sent may be recorded; call again with the same offer to learn it.
    pub async fn accept_rotation(
        &self,
        offer: &VerifiedRotation,
        old: PeerTarget,
        target: PeerTarget,
    ) -> Result<(), SdkError> {
        let own = self.key();
        if offer.contact != own || offer.old != old.key() || offer.target != target.key() {
            return Err(RotationFailure::OtherKeys.into());
        }
        // A route without a standby is known before anything is asked of either key.
        let old_route = self.route(old).await?;
        let target_route = self.route(target).await.map_err(target_failure)?;
        // An answer on the control channel means that the target admits this key.
        self.request(offer.target, &target_route, &Request::AskProof)
            .await
            .map_err(target_failure)?;
        let named = RotationOffer::new(offer.rotation_id, offer.target, offer.not_after);
        let message = acceptance_message(&named, &offer.old, &own);
        let request = Request::Accept(Acceptance {
            rotation_id: offer.rotation_id,
            new: *offer.target.as_bytes(),
            signature: *self.identity().sign(Domain::Control, &message).as_bytes(),
        });
        let failure = match self.request(offer.old, &old_route, &request).await? {
            Answer::Accepted => return Ok(()),
            Answer::Stale => RotationFailure::Stale,
            Answer::Refused => RotationFailure::Refused,
            Answer::WindowClosed => RotationFailure::WindowClosed,
            Answer::NoRotation => RotationFailure::NoRotation,
            Answer::Proof(_) | Answer::Address(_) => {
                return Err(SdkError::Network(NetworkError::Protocol));
            }
        };
        Err(failure.into())
    }

    /// One control request to `peer` along `route`, in one of the Peer's rotation slots.
    async fn request(
        &self,
        peer: PeerKey,
        route: &Route,
        request: &Request,
    ) -> Result<Answer, SdkError> {
        // The slots are never closed.
        let Ok(_slot) = self.rotation_slots().acquire().await else {
            return Err(SdkError::Closed);
        };
        let answer = match route {
            Route::Direct(address) => {
                // A task of its own: the backend's start and handshake take more stack than the
                // main thread of an embedding program may have (1 MiB), and boxing their state
                // does not move their frames. Dropping the set ends the task.
                let (own, request) = (self.identity().clone(), request.clone());
                let sent = from_own_socket(own, self.connection, peer, *address, request);
                let mut task = JoinSet::new();
                task.spawn(SinkContext::capture().wrap(sent));
                match task.join_next().await {
                    Some(Ok(answer)) => answer,
                    _ => Err(NetworkError::Closed),
                }
            }
            Route::Native(dial, addresses) => {
                walk(addresses, |address| {
                    persist(move || dial.control_exchange(peer, address, request))
                })
                .await
            }
            Route::StandBy(dial, ygg) => {
                let lookup = self.resolve_addresses(peer, false);
                let send = |address: SocketAddr| {
                    persist(move || dial.control_exchange(peer, address, request))
                };
                let rival = Rival::default();
                let native = found_then_walked(lookup, send, &rival);
                let standby = || persist(move || ygg.control_exchange(peer, request));
                return or_stand_by(native, standby, &rival, || self.stop_asked()).await;
            }
        };
        answer.map_err(SdkError::from)
    }
}

/// Every check of a proof that the old key `old` sent to the contact `own`, at `now`.
fn verify_offer(
    wire: &[u8],
    now: u64,
    old: &PeerKey,
    own: &PeerKey,
) -> Result<VerifiedRotation, RotationError> {
    let proof = KeyRotationProof::from_bytes(wire)?;
    proof.verify(now, old, own)?;
    let rotation_id = proof.rotation_id();
    // `verify` proved that `not_after` is past `issued_at`.
    if rotation_id == [0; 16]
        || proof.not_after() - proof.issued_at() > MAX_PROOF_VALIDITY.as_secs()
    {
        return Err(RotationError::Invalid);
    }
    let target = proof.new();
    if target == *old || target == *own {
        return Err(RotationError::SameKey);
    }
    Ok(VerifiedRotation {
        rotation_id,
        old: *old,
        target,
        contact: *own,
        not_after: proof.not_after(),
    })
}

/// A failure on the way to the target: nothing was sent to the old key.
fn target_failure(error: SdkError) -> SdkError {
    match error {
        SdkError::Closed | SdkError::Peer(PeerError::NotComposed) => error,
        SdkError::AccessDenied => RotationFailure::TargetDenied.into(),
        _ => RotationFailure::TargetUnreachable.into(),
    }
}

/// A request from a socket of its own, closed before this returns.
async fn from_own_socket(
    identity: Identity,
    settings: crate::ConnectionSettings,
    peer: PeerKey,
    address: SocketAddr,
    request: Request,
) -> Result<Answer, NetworkError> {
    let bind: SocketAddr = if address.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let binding = Endpoint::bind_with_settings(
        &identity,
        bind,
        crate::network::Allowlist::default(),
        Limits::new(1)?,
        settings,
    );
    let endpoint = timeout(EXCHANGE_BOUND, binding)
        .await
        .map_err(|_| NetworkError::Deadline)??;
    let dial = endpoint.dial_handle();
    let sent = persist(|| dial.control_exchange(peer, address, &request));
    let answer = timeout(EXCHANGE_BOUND, sent).await;
    let _ = timeout(CLOSE_BOUND, endpoint.close()).await;
    answer.unwrap_or(Err(NetworkError::Deadline))
}

/// The record candidates in order, as a key-only lane dials them; `send` is the request
/// to one candidate. [`CANDIDATE_BOUND`] each and [`EXCHANGE_BOUND`] in all.
async fn walk<F, Fut>(addresses: &[SocketAddr], send: F) -> Result<Answer, NetworkError>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = Result<Answer, NetworkError>>,
{
    let deadline = Instant::now() + EXCHANGE_BOUND;
    let mut failure = NetworkError::Closed;
    for &address in addresses {
        let candidate = timeout(CANDIDATE_BOUND, send(address));
        let Ok(outcome) = timeout_at(deadline, candidate).await else {
            return Err(NetworkError::Deadline);
        };
        match outcome.unwrap_or(Err(NetworkError::Deadline)) {
            Ok(answer) => return Ok(answer),
            // The TLS key is pinned, so a refusal is the destination's own and final.
            Err(NetworkError::AccessDenied) => return Err(NetworkError::AccessDenied),
            Err(error) => failure = error,
        }
    }
    Err(failure)
}

/// What the native path knows of the standby beside it.
#[derive(Default)]
struct Rival {
    started: AtomicBool,
    failed: Notify,
}

/// The record candidates of `lookup`, then the [`walk`] over them. A capacity close met
/// once the standby runs may mean that the standby holds the one control connection of this
/// contact, so a walk that fails after one runs once more when the standby has failed.
async fn found_then_walked<F, Fut>(
    lookup: impl Future<Output = Result<Vec<SocketAddr>, SdkError>>,
    send: F,
    rival: &Rival,
) -> Result<Answer, SdkError>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = Result<Answer, NetworkError>>,
{
    let addresses = lookup.await?;
    let crowded = AtomicBool::new(false);
    let watched = |address| {
        let (sent, crowded) = (send(address), &crowded);
        async move {
            let outcome = sent.await;
            let closed = matches!(&outcome, Err(error) if refused_for_now(*error));
            if closed && rival.started.load(Ordering::Relaxed) {
                crowded.store(true, Ordering::Relaxed);
            }
            outcome
        }
    };
    let first = walk(&addresses, watched).await;
    let denied = matches!(&first, Err(NetworkError::AccessDenied));
    if first.is_ok() || denied || !crowded.load(Ordering::Relaxed) {
        return first.map_err(SdkError::from);
    }
    rival.failed.notified().await;
    walk(&addresses, send).await.map_err(SdkError::from)
}

/// `native` runs to its own end, as it would alone. `standby` starts beside it once `native`
/// has failed or [`NATIVE_SHARE`] has passed, and ends [`EXCHANGE_BOUND`] after the call.
/// The first answer or denial wins. When both fail, [`both_failed`] names the failure,
/// unless `stopped` says that a stop overtook the request.
async fn or_stand_by<F>(
    native: impl Future<Output = Result<Answer, SdkError>>,
    standby: impl FnOnce() -> F,
    rival: &Rival,
    stopped: impl FnOnce() -> bool,
) -> Result<Answer, SdkError>
where
    F: Future<Output = Result<Answer, NetworkError>>,
{
    let denied = |error: &SdkError| matches!(error, SdkError::AccessDenied);
    let deadline = Instant::now() + EXCHANGE_BOUND;
    let mut native = pin!(native);
    let mut lost = match timeout(NATIVE_SHARE, native.as_mut()).await {
        Ok(Err(error)) if !denied(&error) => Some(error),
        Ok(decided) => return decided,
        Err(_) => None,
    };
    rival.started.store(true, Ordering::Relaxed);
    let mut beside = pin!(timeout_at(deadline, standby()));
    let failure = loop {
        tokio::select! {
            outcome = &mut native, if lost.is_none() => match outcome {
                Err(error) if !denied(&error) => lost = Some(error),
                decided => return decided,
            },
            outcome = &mut beside => match outcome.unwrap_or(Err(NetworkError::Deadline)) {
                Ok(answer) => return Ok(answer),
                Err(NetworkError::AccessDenied) => return Err(SdkError::AccessDenied),
                Err(error) => {
                    rival.failed.notify_one();
                    break error;
                }
            },
        }
    };
    let lost = match lost {
        Some(error) => error,
        None => match native.await {
            Err(error) if !denied(&error) => error,
            decided => return decided,
        },
    };
    Err(if stopped() {
        SdkError::Closed
    } else {
        both_failed(lost, failure)
    })
}

/// What a request that failed both ways reports: the lookup's miss where the standby only
/// did not reach the destination, else the standby's failure, a local one included.
fn both_failed(native: SdkError, standby: NetworkError) -> SdkError {
    let unreached = matches!(
        standby,
        NetworkError::Deadline | NetworkError::Connect { .. } | NetworkError::Handshake { .. }
    );
    match native {
        SdkError::Peer(miss) if unreached => SdkError::Peer(miss),
        SdkError::Closed => SdkError::Closed,
        _ => SdkError::from(standby),
    }
}

/// The exchange `send` makes, again after a pause while [`refused_for_now`]. Every
/// request is idempotent.
async fn persist<F, Fut>(send: F) -> Result<Answer, NetworkError>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<Answer, NetworkError>>,
{
    let mut pause = BACKOFF;
    let mut attempt = 1;
    loop {
        match send().await {
            Err(error) if attempt < ATTEMPTS && refused_for_now(error) => {
                sleep(pause).await;
                pause *= 2;
                attempt += 1;
            }
            outcome => return outcome,
        }
    }
}

/// What is asked again: the shapes the Server's capacity close takes on the asking side,
/// which a connection closed under the request shares. A connection refused before the
/// handshake, a timeout and a denial are not among them.
fn refused_for_now(error: NetworkError) -> bool {
    matches!(
        error,
        NetworkError::Protocol
            | NetworkError::Closed
            | NetworkError::Connect {
                kind: FailureKind::Closed
            }
            | NetworkError::Handshake {
                kind: FailureKind::Closed
            }
    )
}
