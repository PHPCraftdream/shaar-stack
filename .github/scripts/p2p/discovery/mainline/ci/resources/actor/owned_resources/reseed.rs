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
    /// Buffers one keyed `Overlap reseed` decision for `operation`: the walk's current
    /// 0-based round, its creation-time initial shortlist and the current ordinary table
    /// size. Emission follows the per-operation trace metadata (`reseed_trace_on`), so a
    /// socket with an injected tracker prints decisions without the process key; the
    /// socket side is a no-op while no tracker exists.
    pub(crate) fn trace_owned_reseed(
        &mut self,
        operation: OperationId,
        decision: ReseedDecision,
        reason: ReseedReason,
    ) {
        let initial_shortlist = self
            .owned_resources
            .as_ref()
            .and_then(|owner| owner.reseed_initial.get(&operation).copied())
            .unwrap_or_default();
        let round = self.socket.owned_get_rounds(operation).saturating_sub(1);
        let table_size = self.core.routing_table.size();
        let (Ok(initial_shortlist), Ok(table_size)) = (
            u16::try_from(initial_shortlist),
            u16::try_from(table_size),
        ) else {
            return;
        };
        self.socket.trace_owned_reseed(
            operation,
            decision,
            reason,
            round,
            initial_shortlist,
            table_size,
        );
    }

    /// Whether the keyed re-seed trace has creation metadata for `operation`, i.e. the
    /// walk was admitted into the explicit re-seed mode while the diagnostic is on.
    pub(crate) fn reseed_trace_on(&self, operation: OperationId) -> bool {
        self.owned_resources
            .as_ref()
            .is_some_and(|owner| owner.reseed_trace_traced(operation))
    }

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

    /// Untraced park removal for the ordinary timer service, which emits its own
    /// explicit `released` event before calling this. Returns the removed park, so a
    /// caller needs only this single key-off `HashMap::remove` (finding 8).
    fn remove_owned_reseed_park(&mut self, target: &Id) -> Option<ParkedReseed> {
        self.owned_resources
            .as_mut()
            .and_then(|owner| owner.reseed_parks.remove(target))
    }

    /// Releases a parked re-seed at once: the still-open walk rejoins the ordinary
    /// completion path and finishes with whatever it has stored. This is the traced
    /// entry point — including the real pending PUT admission in `put.rs`, which
    /// calls it directly before any wrapper — so it removes the park with the single
    /// key-off `HashMap::remove` of the helper (finding 8) and emits the keyed
    /// `released` decision with the `put-join` reason only when a park existed and the
    /// per-operation trace metadata is active. The actual release happens even key-off.
    /// The once-per-operation marker stays, so the released walk never parks again.
    pub(crate) fn release_owned_reseed(&mut self, target: &Id) {
        if let Some(park) = self.remove_owned_reseed_park(target) {
            if self.reseed_trace_on(park.operation) {
                self.trace_owned_reseed(
                    park.operation,
                    ReseedDecision::Released,
                    ReseedReason::PutJoin,
                );
            }
        }
    }

    /// A joining PUT releases a parked re-seed at once; the release is a keyed
    /// `released` decision with the `put-join` reason. The tracing lives in
    /// `release_owned_reseed`, so this wrapper never emits twice.
    pub(crate) fn release_owned_reseed_for_put(&mut self, target: &Id) {
        self.release_owned_reseed(target);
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
        // With the diagnostic off (finding 8) the release needs no reason at all, so the
        // scan collects bare walk ids; only the traced path allocates the tuple payload.
        let trace_active = self
            .owned_resources
            .as_ref()
            .is_some_and(|owner| owner.reseed_trace_active);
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
            if trace_active {
                let mut release: Vec<(Id, OperationId, Option<ReseedReason>)> = Vec::new();
                for (target, park) in owner.reseed_parks.iter() {
                    let cutoff = now >= park.deadline;
                    if cutoff || table_ready || !other_working {
                        // The reason exists only for the keyed trace. The release
                        // decision itself never depends on it.
                        if self.reseed_trace_on(park.operation) {
                            let reason = if cutoff {
                                ReseedReason::Cutoff
                            } else if table_ready {
                                ReseedReason::TableReady
                            } else {
                                ReseedReason::OtherWorkDrained
                            };
                            release.push((*target, park.operation, Some(reason)));
                        } else {
                            release.push((*target, park.operation, None));
                        }
                    }
                }
                for (target, _operation, reason) in release {
                    self.release_parked_reseed(target, reason, now);
                }
            } else {
                let release: Vec<Id> = owner
                    .reseed_parks
                    .iter()
                    .filter(|(_target, park)| {
                        let cutoff = now >= park.deadline;
                        cutoff || table_ready || !other_working
                    })
                    .map(|(target, _park)| *target)
                    .collect();
                for target in release {
                    self.release_parked_reseed(target, None, now);
                }
            }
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
        let traced = self.reseed_trace_on(operation);
        // Departure from the walk stays strictly before the original deadline on
        // BOTH callers (inline completion and parked release): confirm the deadline
        // exists and is still future BEFORE scanning or mutating any candidates.
        if self
            .socket
            .owned_deadline(operation)
            .is_none_or(|deadline| now >= deadline)
        {
            if traced {
                self.trace_owned_reseed(
                    operation,
                    ReseedDecision::Skipped("deadline"),
                    ReseedReason::Deadline,
                );
            }
            return OfferOutcome::NoOffer;
        }
        let eligible = self
            .core
            .routing_table
            .nodes()
            .any(|node| query.owned_table_candidate_eligible(&node.address()));
        // The ordinary table was actually examined from here on: the `offered` decision
        // is emitted even when the offer discovers no candidate at all.
        if traced {
            self.trace_owned_reseed(operation, ReseedDecision::Offered, ReseedReason::None);
            // From here the re-seed is actually attempted: remember it, so a later
            // finish blocked only by the once-per-operation marker can tell a real
            // prior offer from a park that never offered (finding 10).
            if let Some(owner) = self.owned_resources.as_mut() {
                owner.reseed_offered.insert(operation);
            }
        }
        if !eligible {
            if traced {
                self.trace_owned_reseed(
                    operation,
                    ReseedDecision::Skipped("no-new-address"),
                    ReseedReason::NoNewAddress,
                );
            }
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
            // Only a matched DHT Error is a protocol error; a local owner error
            // (budget, RPC room, visited store) has no skip token, so no decision is
            // recorded rather than a mislabel (finding 5).
            if traced && query.owned_had_network_error() {
                self.trace_owned_reseed(
                    operation,
                    ReseedDecision::Skipped("protocol-error"),
                    ReseedReason::ProtocolError,
                );
            }
            return OfferOutcome::Failed;
        }
        query.visit_closest_at(&mut self.socket, now);
        // An error raised while visiting ends the walk outright: report it so the
        // caller reinserts the query and the ordinary tick error retirement (not
        // a success completion) handles it. Only a matched DHT Error is a protocol
        // error (finding 5).
        if query.owner_error().is_some() {
            if traced && query.owned_had_network_error() {
                self.trace_owned_reseed(
                    operation,
                    ReseedDecision::Skipped("protocol-error"),
                    ReseedReason::ProtocolError,
                );
            }
            return OfferOutcome::Failed;
        }
        // A steady walk sends without a new round: its requests in flight show the offer.
        if self.socket.owned_get_rounds(operation) > rounds_before
            || query.owned_in_flight(&self.socket)
        {
            if traced {
                self.trace_owned_reseed(operation, ReseedDecision::Scheduled, ReseedReason::None);
            }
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
            if traced {
                self.trace_owned_reseed(operation, ReseedDecision::Deferred, ReseedReason::None);
                // Diagnostic-only pending marker: a later ordinary tick that actually
                // advances the round emits the delayed `scheduled` decision exactly once.
                let rounds = self.socket.owned_get_rounds(operation);
                if let Some(owner) = self.owned_resources.as_mut() {
                    owner.mark_reseed_deferred(operation, rounds);
                }
            }
            OfferOutcome::Deferred
        } else {
            if traced {
                self.trace_owned_reseed(
                    operation,
                    ReseedDecision::Skipped("no-surviving-candidate"),
                    ReseedReason::NoSurvivingCandidate,
                );
            }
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
    fn release_parked_reseed(
        &mut self,
        target: Id,
        reason: Option<ReseedReason>,
        now: tokio::time::Instant,
    ) {
        if let Some(reason) = reason {
            // The traced path needs the park's operation; resolve it before removal
            // (the helper's remove below is the single key-off map mutation).
            if let Some(operation) = self
                .owned_resources
                .as_ref()
                .and_then(|owner| owner.reseed_parks.get(&target))
                .map(|park| park.operation)
            {
                self.trace_owned_reseed(operation, ReseedDecision::Released, reason);
            }
        }
        let Some(mut query) = self.core.iterative_queries.remove(&target) else {
            let _ = self.remove_owned_reseed_park(&target);
            return;
        };
        if query.operation().is_none() {
            self.core.iterative_queries.insert(target, query);
            let _ = self.remove_owned_reseed_park(&target);
            return;
        }
        self.offer_reseed_table(&mut query, now);
        self.core.iterative_queries.insert(target, query);
        let _ = self.remove_owned_reseed_park(&target);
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
