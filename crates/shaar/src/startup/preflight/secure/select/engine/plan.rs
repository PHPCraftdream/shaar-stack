//! Planner helpers of the resolve engine: the witness record, the rotation
//! shortlist snapshot, and the fixed two-group plan. Pure helpers over the
//! shared state snapshot; no attempt runs here.

use std::net::Ipv4Addr;

use super::super::descriptor::{EndpointDesc, OperatorId, ProviderId};
use super::super::health::Availability;
use super::super::outcome::Outcome;
use super::{Selector, Shared};

/// One answered attempt kept for the independence and intersection checks.
#[derive(Clone)]
pub(super) struct Witness {
    pub(super) operator: OperatorId,
    pub(super) provider: ProviderId,
    pub(super) key: super::super::descriptor::EndpointKey,
    pub(super) addresses: Vec<Ipv4Addr>,
    pub(super) ttl_secs: u32,
}

/// Two witnesses are independent only when both operator and provider differ.
pub(super) fn independent(left: &Witness, right: &Witness) -> bool {
    left.operator != right.operator && left.provider != right.provider
}

/// The first shared address of two sorted, deduplicated answer sets.
pub(super) fn common(left: &[Ipv4Addr], right: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    left.iter().find(|address| right.contains(address)).copied()
}

/// Deterministic rotation offset from the injectable seed and resolve count.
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
    Halted(Outcome),
}

/// One candidate endpoint and whether its attempt must open a probe slot.
pub(super) type Candidate<'a> = (&'a EndpointDesc, bool);

/// Order eligible endpoints: recent local success first, then the rotating
/// shortlist from the injectable seed; expired cooldowns become probe slots.
pub(super) fn snapshot_candidates<'a>(
    shared: &mut Shared,
    selector: &'a Selector,
    now: u64,
) -> Vec<Candidate<'a>> {
    let mut picked: Vec<(usize, bool)> = Vec::new();
    for (index, endpoint) in selector.endpoints.iter().enumerate() {
        let key = endpoint.endpoint_key();
        match shared.health.availability(key, endpoint.operator, now) {
            Availability::Usable => picked.push((index, false)),
            Availability::ProbeReady => picked.push((index, true)),
            _ => {}
        }
    }
    let last_success = |index: usize| {
        shared
            .health
            .last_success_ms(selector.endpoints[index].endpoint_key())
    };
    // Recency successes sort ahead of cold `None` endpoints; the whole
    // leading equal-rank group then rotates — including an all-`None` cold
    // shortlist, which must not stay input-order biased.
    let mut ranked: Vec<(usize, bool, Option<u64>)> = picked
        .into_iter()
        .map(|(index, probe)| (index, probe, last_success(index)))
        .collect();
    ranked.sort_by_key(|&(_, _, success)| std::cmp::Reverse(success));
    let rotation = shared.rotation;
    shared.rotation = rotation.wrapping_add(1);
    if let Some(lead) = ranked.first().map(|&(_, _, success)| success) {
        let group_len = ranked
            .iter()
            .take_while(|&&(_, _, success)| success == lead)
            .count();
        if group_len > 1 {
            let offset = rotate_offset(shared.seed, rotation, group_len);
            ranked[..group_len].rotate_left(offset);
        }
    }
    ranked
        .into_iter()
        .map(|(index, probe, _)| (&selector.endpoints[index], probe))
        .collect()
}

/// The fixed two-group plan: two endpoints of independent operators.
pub(super) enum Plan<'a> {
    Pair(&'a EndpointDesc, &'a EndpointDesc),
    Nothing(Outcome),
}

pub(super) fn build_plan<'a>(ordered: &[Candidate<'a>]) -> Plan<'a> {
    if ordered.is_empty() {
        return Plan::Nothing(Outcome::NoEligibleOperators);
    }
    // Two witnesses are independent only when both operator and provider
    // differ, so the planned pair must differ in both identities — the
    // endpoint key alone can collide across transports of one provider. The
    // first endpoint is not always viable (it can share a provider or an
    // operator with every other endpoint), so every ordered pair is examined
    // in lexicographic `(i, j)` order: the earliest independent pair wins,
    // which keeps the shortlist priority where feasible and returns quorum
    // loss only when no independent pair exists anywhere in the list.
    for i in 0..ordered.len() {
        for j in (i + 1)..ordered.len() {
            let (first, second) = (ordered[i].0, ordered[j].0);
            if first.operator != second.operator && first.provider != second.provider {
                return Plan::Pair(first, second);
            }
        }
    }
    // No two endpoints are independent by both identities, so quorum is
    // already lost.
    Plan::Nothing(Outcome::NoQuorum)
}
