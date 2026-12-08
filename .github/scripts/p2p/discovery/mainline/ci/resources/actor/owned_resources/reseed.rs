// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Conditional re-seed of a still-open GET, for resolves admitted into the explicit
//! re-seed mode only. A normally finished, error-free walk with zero stored items, no
//! request in flight and rounds left offers the current ordinary routing table to the
//! same shortlist once per operation, as one more round of the same operation: at once
//! when the table is full, no other work is active or the walk-creation + 10 s window
//! has elapsed, otherwise after a park bounded by min(original deadline, walk creation
//! + 10 s). It rides the existing tick/wake and never adds rounds beyond the present
//! cap, sockets or operations.

use super::*;

/// Routing-table size at which a parked walk releases at once, without waiting for
/// other work to drain.
pub(super) const RESEED_TABLE_THRESHOLD: usize = 16;

/// Outcome of the shared re-seed offer for a removed walk.
pub(crate) enum OfferOutcome {
    /// Nothing was offered: the walk has no operation, the original deadline has
    /// passed or is absent (checked BEFORE any candidate mutation), or no table
    /// node is newly eligible. This is the empty/no-new-candidate path: the walk
    /// has no pending work and no owner error, so the inline completion caller
    /// falls through to the ordinary completion this same tick; the parked
    /// release keeps the query and its original result untouched.
    NoOffer,
    /// Eligible table nodes were added and the built scheduler admitted the round
    /// now. The caller reinstalls the same query on the same operation.
    Scheduled,
    /// Eligible table nodes were added and there is real pending work — an
    /// unvisited shortlist candidate or a scheduled jitter round
    /// (`owned_next_round`) — but no round was admitted yet (`owned_get_rounds`
    /// did not increase). `is_done` stays false and a later tick admits it
    /// through the existing scheduled-round policy. The caller reinstalls the
    /// same query exactly like `Scheduled`.
    Deferred,
    /// An owner error was raised while adding candidates or visiting
    /// (`query.owner_error()` set after `add_candidate` or `visit_closest_at`).
    /// The caller must reinsert the query with its owner error intact and let the
    /// ordinary `retire_owned_operation_errors` pass handle it — the later pass of
    /// the same tick for a parked release (the tick that performed the release runs
    /// a second pass after the service), the next tick's pass for an inline
    /// completion (whose tick already ran the pass before the completion loop).
    /// The caller must NOT complete the walk itself, because completing after an
    /// owner error would deliver a success result for a failed operation.
    Failed,
}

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
    /// mutation, and with no parks at all it returns before any table or work scan.
    /// The scans here are read-only; the single mutation — offering the
    /// current ordinary routing table to the same shortlist — happens only at release.
    /// A park releases at its cutoff, when the table reaches the threshold, or when ALL
    /// other non-parked iterative work has drained. At release the offer is made once
    /// through the built scheduler; if it finds no newly eligible candidate (or no
    /// rounds are left) the walk simply returns its original result through the
    /// ordinary completion path.
    pub(crate) fn service_owned_reseed_parks(&mut self, now: tokio::time::Instant) {
        // Without parks there is no release work and no per-tick scan cost at all.
        if self
            .owned_resources
            .as_ref()
            .is_none_or(|owner| owner.reseed_parks.is_empty())
        {
            return;
        }
        let table_ready = self.core.routing_table.size() >= RESEED_TABLE_THRESHOLD;
        let mut release: Vec<Id> = Vec::new();
        {
            let Some(owner) = self.owned_resources.as_ref() else {
                return;
            };
            // At the threshold every park releases at once, so no other query
            // needs to be probed for pending work at all.
            let other_working = !table_ready
                && self.core.iterative_queries.iter().any(|(target, query)| {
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

    /// The shared re-seed offer for a removed walk: the current ordinary routing
    /// table is offered to the walk's shortlist exactly once through the built
    /// scheduler (`visit_closest_at`), so the regular jitter, round admission,
    /// six-round cap and original-deadline check all apply and no extra round can
    /// be created here. The walk's operation must resolve and its original deadline
    /// must still be strictly future at `now` — otherwise, and when no table node
    /// is newly eligible, `NoOffer` is returned without any
    /// candidate mutation, so the caller can complete the walk on its original
    /// (empty) result. If an owner error is raised while adding candidates or
    /// visiting, `Failed` is returned so the caller reinserts the query for the
    /// ordinary `retire_owned_operation_errors` pass — the same tick's later pass
    /// for a parked release, the next tick's pass for inline completion. The
    /// `reseed_used` marker stays set either way,
    /// so the walk never re-seeds again.
    pub(crate) fn offer_reseed_table(
        &mut self,
        query: &mut IterativeQuery,
        now: tokio::time::Instant,
    ) -> OfferOutcome {
        let Some(operation) = query.operation() else {
            return OfferOutcome::NoOffer;
        };
        // Departure from the walk stays strictly before the original deadline on
        // BOTH callers (inline completion and parked release): confirm the deadline
        // exists and is still future BEFORE scanning or mutating any candidates.
        if self
            .socket
            .owned_deadline(operation)
            .is_none_or(|deadline| now >= deadline)
        {
            return OfferOutcome::NoOffer;
        }
        if !self
            .core
            .routing_table
            .nodes()
            .any(|node| query.owned_table_candidate_eligible(&node.address()))
        {
            return OfferOutcome::NoOffer;
        }
        let rounds_before = self.socket.owned_get_rounds(operation);
        for node in self.core.routing_table.nodes() {
            if !query.owned_table_candidate_eligible(&node.address()) {
                continue;
            }
            query.add_candidate(node);
            if query.owner_error().is_some() {
                break;
            }
        }
        if query.owner_error().is_some() {
            return OfferOutcome::Failed;
        }
        query.visit_closest_at(&mut self.socket, now);
        // An error raised while visiting ends the walk outright: report it so the
        // caller reinserts the query and the ordinary tick error retirement (not
        // a success completion) handles it.
        if query.owner_error().is_some() {
            return OfferOutcome::Failed;
        }
        if self.socket.owned_get_rounds(operation) > rounds_before {
            return OfferOutcome::Scheduled;
        }
        // The eligibility scan is address-based only, so `add_candidate` may have
        // ignored every node (duplicate id/IP, or the shortlist's owned capacity
        // rejecting a farther candidate). Return `Deferred` only when the query
        // really has pending work — an unvisited shortlist candidate or a scheduled
        // jitter round — so the caller's defer branch always satisfies the
        // `is_done == false` condition of `rounds_left` (checked without calling
        // `is_done`, avoiding its logging side effects). Otherwise the walk must
        // complete now instead of idling until the next tick.
        if !query.closest_candidates().is_empty() || query.owned_next_round().is_some() {
            OfferOutcome::Deferred
        } else {
            OfferOutcome::NoOffer
        }
    }

    /// The one release mutation for a parked walk: a single offer through the
    /// shared helper above, then the walk returns to the ordinary completion path
    /// and never parks again. A `Failed` outcome is deliberately ignored here:
    /// the query is reinserted (with its owner error intact) and the park is
    /// released, so the ordinary `retire_owned_operation_errors` pass handles it —
    /// the releasing tick itself runs a later pass in the same tick, before any
    /// completion could be delivered.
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
        self.offer_reseed_table(&mut query, now);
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
