//! Planner helpers of the resolve engine: witnesses, rotation shortlist, and
//! pair selection.
//!
//! Endpoint ranking happens under the shared selector mutex but returns an
//! OWNED snapshot, so the O(n²)-bounded pair planning always runs with the
//! lock released. The candidate list is capped by `health::MAX_ENDPOINTS`
//! (256), so the bounded pairwise scan cannot blow up.

use std::net::Ipv4Addr;

use super::super::descriptor::{EndpointDesc, IndependenceKey};
use super::super::health::Availability;
use super::super::outcome::Outcome;
use super::Shared;

/// One useful answered attempt kept for independence and intersection checks.
#[derive(Clone)]
pub(super) struct Witness {
    pub(super) addresses: Vec<Ipv4Addr>,
    pub(super) independence: IndependenceKey,
    /// Absolute expiry computed at answer receipt from the answer's own TTL,
    /// with saturating seconds-to-milliseconds arithmetic; never re-derived
    /// later (agreement does not restart the TTL clock).
    pub(super) expires_at_ms: u64,
}

/// Two witnesses are independent only when both their registrable names and
/// IPv4 /24 networks differ. IDs are deliberately not part of this decision.
pub(super) fn independent(left: &IndependenceKey, right: &IndependenceKey) -> bool {
    left.registrable_name != right.registrable_name && left.ipv4_network != right.ipv4_network
}

/// The first shared address of two sorted, deduplicated answer sets.
pub(super) fn common(left: &[Ipv4Addr], right: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    left.iter().find(|address| right.contains(address)).copied()
}

fn rotate_offset(seed: u64, rotation: u64, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let mixed = (seed ^ rotation).wrapping_mul(6364136223846793005);
    ((mixed >> 33) as usize) % len
}

/// The result of one planned attempt inside the resolve loop.
pub(super) enum Step {
    Witnessed(Witness),
    Failed,
    /// The per-attempt window elapsed mid-flight: an endpoint-level timeout
    /// recorded as a health failure/cooldown, reported as `Deadline` only
    /// when nothing else was learned.
    AttemptTimeout,
    /// Admission (permit acquisition or admission revalidation) ran out of
    /// its attempt window: NOT an upstream failure, no health record.
    AdmissionTimeout,
    /// Batch deadline or shutdown: carry the terminal outcome directly.
    Halted(Outcome),
}

/// One owned snapshot entry: the endpoint index and its independence key.
/// Ownership lets the caller drop the shared mutex before any pair planning.
pub(super) struct OwnedCandidate {
    pub(super) index: usize,
    pub(super) independence: IndependenceKey,
}

/// Rank eligible endpoints by recent success and deterministic rotation.
/// Caller holds the shared selector mutex; the returned snapshot is owned so
/// planning can continue after the lock is released. `availability` mutates
/// health state (record insertion, eviction, pruning), so the whole snapshot
/// runs inside ONE health critical section.
pub(super) fn snapshot_candidates(
    shared: &mut Shared,
    endpoints: &[EndpointDesc],
    now: u64,
) -> Vec<OwnedCandidate> {
    let mut state = shared.health.lock();
    let mut picked: Vec<usize> = Vec::new();
    for (index, endpoint) in endpoints.iter().enumerate() {
        let key = endpoint.endpoint_key();
        match state.availability(key, endpoint.operator, now) {
            Availability::Usable | Availability::ProbeReady => picked.push(index),
            _ => {}
        }
    }
    let last_success = |index: usize| state.last_success_ms(endpoints[index].endpoint_key());
    let mut ranked: Vec<(usize, Option<u64>)> = picked
        .into_iter()
        .map(|index| (index, last_success(index)))
        .collect();
    ranked.sort_by_key(|&(_, success)| std::cmp::Reverse(success));
    // Saturating rotation counter: monotonic even after absurd elapsed time.
    let rotation = shared.rotation;
    shared.rotation = rotation.saturating_add(1);
    if let Some(lead) = ranked.first().map(|&(_, success)| success) {
        let group_len = ranked
            .iter()
            .take_while(|&&(_, success)| success == lead)
            .count();
        if group_len > 1 {
            let offset = rotate_offset(shared.seed, rotation, group_len);
            ranked[..group_len].rotate_left(offset);
        }
    }
    ranked
        .into_iter()
        .map(|(index, _)| OwnedCandidate {
            index,
            independence: endpoints[index].independence_key(),
        })
        .collect()
}

/// The initial independent endpoint pair or a bounded no-work outcome.
pub(super) enum Plan<'a> {
    Pair(&'a EndpointDesc, &'a EndpointDesc),
    Nothing(Outcome),
}

/// Pick the first independent pair from the ranked owned snapshot. The scan
/// is quadratic in the ranked length, which the constructor caps at
/// `health::MAX_ENDPOINTS` (256), so the work stays bounded; it runs outside
/// every lock.
pub(super) fn build_plan<'a>(endpoints: &'a [EndpointDesc], ranked: &[OwnedCandidate]) -> Plan<'a> {
    if ranked.is_empty() {
        return Plan::Nothing(Outcome::NoEligibleOperators);
    }
    for i in 0..ranked.len() {
        for j in (i + 1)..ranked.len() {
            let (first, second) = (&endpoints[ranked[i].index], &endpoints[ranked[j].index]);
            if independent(&ranked[i].independence, &ranked[j].independence) {
                return Plan::Pair(first, second);
            }
        }
    }
    Plan::Nothing(Outcome::NoQuorum)
}
