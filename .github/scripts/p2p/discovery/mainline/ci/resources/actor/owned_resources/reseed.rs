// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Conditional re-seed of a still-open GET, for resolves admitted into the explicit
//! re-seed mode only. A normally finished, error-free walk with zero stored items, no
//! request in flight and rounds left parks once; while parked, the current ordinary
//! routing table is offered to the same shortlist once per operation as one more round
//! of the same operation. The park is bounded by min(original deadline, entry + 10 s)
//! and rides the existing tick/wake; it never adds rounds beyond the present cap,
//! sockets or operations.

use super::*;

/// Routing-table size at which a parked walk releases at once, without waiting for
/// other work to drain.
pub(super) const RESEED_TABLE_THRESHOLD: usize = 16;

impl Actor {
    /// Whether the walk for `target` is currently parked for its re-seed window.
    #[cfg(test)]
    pub(crate) fn owned_reseed_parked(&self, target: &Id) -> bool {
        self.owned_resources
            .as_ref()
            .is_some_and(|owner| owner.reseed_parks.contains_key(target))
    }

    /// Test-only: the operation bound to the walk for `target`, if any.
    #[cfg(test)]
    pub(crate) fn owned_walk_operation(&self, target: &Id) -> Option<OperationId> {
        self.owned_resources
            .as_ref()?
            .operations
            .get(target)
            .copied()
    }

    /// Releases a parked re-seed at once: the still-open walk rejoins the ordinary
    /// completion path and finishes with whatever it stored. A joining PUT calls this.
    /// The once-per-operation marker stays, so the released walk never parks again.
    pub(crate) fn release_owned_reseed(&mut self, target: &Id) {
        if let Some(owner) = self.owned_resources.as_mut() {
            owner.reseed_parks.remove(target);
        }
    }

    /// Existing-tick service for parks; no polling task and no per-tick candidate
    /// mutation. The scans here are read-only; the single mutation — offering the
    /// current ordinary routing table to the same shortlist — happens only at release.
    /// A park releases at its cutoff, when the table reaches the threshold, or when ALL
    /// other non-parked iterative work has drained. At release the offer is made once
    /// through the built scheduler; if it finds no newly eligible candidate (or no
    /// rounds are left) the walk simply returns its original result through the
    /// ordinary completion path.
    pub(crate) fn service_owned_reseed_parks(&mut self, now: tokio::time::Instant) {
        let table_ready = self.core.routing_table.nodes().count() >= RESEED_TABLE_THRESHOLD;
        let mut release: Vec<Id> = Vec::new();
        {
            let Some(owner) = self.owned_resources.as_ref() else {
                return;
            };
            let other_working = self.core.iterative_queries.iter().any(|(target, query)| {
                !owner.reseed_parks.contains_key(target) && !query.is_done(&self.socket)
            });
            for (target, park) in owner.reseed_parks.iter() {
                let cutoff = now >= park.deadline;
                if cutoff || table_ready || !other_working {
                    release.push(*target);
                }
            }
        }
        for target in release {
            self.release_parked_reseed(target, now);
        }
    }

    /// The one release mutation for a parked walk. First a read-only recheck of
    /// eligibility against the current table: only if at least one ordinary table
    /// node is neither already in the candidate set nor visited does the offer
    /// happen — those nodes are added exactly once, then the built scheduler
    /// (`visit_closest_at`) runs, so the regular jitter, round admission, six-round
    /// cap and original-deadline check all apply and no extra round can be created
    /// here. With no newly eligible address (or no rounds left) the walk is returned
    /// to the ordinary completion path unchanged and unmutated, so the original
    /// (empty/incomplete) result is delivered as before and no futile offer can hit
    /// `CandidateLimit`. The `reseed_used` marker is kept either way, so the released
    /// walk never parks again.
    fn release_parked_reseed(&mut self, target: Id, now: tokio::time::Instant) {
        let Some(mut query) = self.core.iterative_queries.remove(&target) else {
            self.release_owned_reseed(&target);
            return;
        };
        if query.operation().is_none() {
            self.core.iterative_queries.insert(target, query);
            self.release_owned_reseed(&target);
            return;
        }
        let has_new_eligible = self
            .core
            .routing_table
            .nodes()
            .any(|node| query.owned_table_candidate_eligible(&node.address()));
        if !has_new_eligible {
            self.core.iterative_queries.insert(target, query);
            self.release_owned_reseed(&target);
            return;
        }
        for node in self.core.routing_table.nodes() {
            if !query.owned_table_candidate_eligible(&node.address()) {
                continue;
            }
            query.add_candidate(node);
            if query.owner_error().is_some() {
                break;
            }
        }
        if query.owner_error().is_none() {
            query.visit_closest_at(&mut self.socket, now);
        }
        self.core.iterative_queries.insert(target, query);
        self.release_owned_reseed(&target);
    }
}

/// Test-only: pauses the clock and keeps the runtime busy, so that waiting for a real
/// UDP datagram can never auto-advance the paused clock past the walk's bounds. A
/// watchdog advances the clock once after 20 s of real time, so a broken case fails
/// on its own timeout guards instead of hanging.
#[cfg(test)]
pub(crate) fn paused_clock() -> tokio::task::AbortHandle {
    tokio::time::pause();
    tokio::spawn(async {
        let started = std::time::Instant::now();
        loop {
            tokio::task::yield_now().await;
            std::thread::sleep(std::time::Duration::from_micros(200));
            if started.elapsed() > std::time::Duration::from_secs(20) {
                tokio::time::advance(std::time::Duration::from_secs(3600)).await;
                break;
            }
        }
    })
    .abort_handle()
}
