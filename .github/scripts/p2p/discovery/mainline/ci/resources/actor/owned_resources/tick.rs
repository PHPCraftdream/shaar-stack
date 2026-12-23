// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::*;

impl Actor {
    pub(crate) fn tick_owned(&mut self) {
        if self.owned_error().is_some() {
            // Full actor failure: drop any diagnostic-only pending deferral markers.
            if let Some(owner) = self.owned_resources.as_mut() {
                owner.reseed_deferred_rounds.clear();
            }
            self.maintain_owned_puts_at(tokio::time::Instant::now());
            return;
        }
        self.retire_owned_operation_errors();
        self.expire_owned_operations_at(tokio::time::Instant::now());
        if let Some(error) = self.owned_failure() {
            self.owned_fail(error);
            self.maintain_owned_puts_at(tokio::time::Instant::now());
            return;
        }
        // Parked waiters are pruned (and parks without waiters dropped) BEFORE the
        // re-seed service runs, so a released park never resurrects a dead waiter.
        self.maintain_owned_admissions_at(tokio::time::Instant::now());
        self.service_owned_reseed_parks(tokio::time::Instant::now());
        self.maintain_owned_puts_at(tokio::time::Instant::now());
        self.periodic_node_maintaenance();
        if let Some(error) = self.owned_failure() {
            self.owned_fail(error);
            return;
        }
        self.socket.maintain_owned_requests();
        if let Some(error) = self.owned_failure() {
            self.owned_fail(error);
            return;
        }
        // Admitted re-seed rounds detected during the visit loop; the keyed
        // `scheduled` trace runs after the mutable query-map borrow ends.
        let mut admitted: Vec<(Id, OperationId)> = Vec::new();
        // The deferred marker lookup below touches two maps per query; with the
        // trace key off it is skipped entirely, so key-off walks pay nothing new.
        let reseed_trace_active = self
            .owned_resources
            .as_ref()
            .is_some_and(|owner| owner.reseed_trace_active);
        for (id, query) in self.core.iterative_queries.iter_mut() {
            // A parked re-seed holds its candidates until its single offer.
            if self
                .owned_resources
                .as_ref()
                .is_some_and(|owner| owner.reseed_parks.contains_key(id))
            {
                continue;
            }
            // A jitter-deferred re-seed offer left a pending marker: an actual
            // round increase on the ordinary visit loop admits the deferred round.
            let deferred = if reseed_trace_active {
                self.owned_resources.as_ref().and_then(|owner| {
                    owner.operations.get(id).copied().and_then(|operation| {
                        owner
                            .reseed_deferred_rounds
                            .get(&operation)
                            .map(|rounds| (operation, *rounds))
                    })
                })
            } else {
                None
            };
            // A PUT on the walk makes it a publication walk, which repeats no silent round.
            query.set_owned_publication(self.core.put_queries.contains_key(id));
            query.visit_closest(&mut self.socket);
            if let Some((operation, rounds_before)) = deferred {
                if self.socket.owned_get_rounds(operation) > rounds_before {
                    admitted.push((*id, operation));
                }
            }
        }
        for (_, operation) in admitted {
            let consumed = self
                .owned_resources
                .as_mut()
                .is_some_and(|owner| owner.take_reseed_deferred(operation).is_some());
            if !consumed {
                continue;
            }
            // Exactly once: the marker is consumed above; the trace helper emits
            // the round as `owned_get_rounds - 1`.
            self.trace_owned_reseed(operation, ReseedDecision::Scheduled, ReseedReason::None);
        }
        self.retire_owned_operation_errors();
        self.expire_owned_operations_at(tokio::time::Instant::now());
        if let Some(error) = self.owned_failure() {
            self.owned_fail(error);
            return;
        }

        let done: Vec<Id> = self
            .core
            .iterative_queries
            .iter()
            // Parked walks are excluded BEFORE `is_done`, so a walk that stays
            // parked never emits a repeated "Done" query event per tick.
            .filter(|(id, _)| {
                !self
                    .owned_resources
                    .as_ref()
                    .is_some_and(|owner| owner.reseed_parks.contains_key(*id))
            })
            .filter_map(|(id, query)| query.is_done(&self.socket).then_some(*id))
            .collect();
        let mut offer_failed = false;
        for target in done {
            if self.get_senders.contains_key(&target) {
                self.owned_fail(ResourceError::NotOwnedProfile);
                return;
            }
            let Some(operation) = self
                .owned_resources
                .as_ref()
                .and_then(|owner| owner.operations.get(&target).copied())
            else {
                self.owned_fail(ResourceError::RpcLimit);
                return;
            };
            if let Some(error) = self.owned_failure() {
                self.owned_fail(error);
                return;
            }
            let mut pending_put = self.core.put_queries.contains_key(&target);
            let mut terminal_put_failure = None;
            let mut expire_put_deadline = false;
            let mut query = self
                .core
                .iterative_queries
                .remove(&target)
                .expect("completed query retained");
            let leases = if pending_put {
                let count = query.responders().len();
                let budget = Arc::clone(
                    &self
                        .owned_resources
                        .as_ref()
                        .expect("owned actor initialized")
                        .budget,
                );
                let mut leases = Vec::with_capacity(count);
                let mut reservation_error = None;
                for _ in 0..count {
                    if let Some(error) = self.owned_failure() {
                        drop(leases);
                        drop(query);
                        self.owned_fail(error);
                        return;
                    }
                    match budget.reserve_holder() {
                        Ok(lease) => leases.push(lease),
                        Err(error) => {
                            reservation_error = Some(error);
                            break;
                        }
                    }
                }
                if let Some(error) = reservation_error {
                    drop(leases);
                    let tids = self
                        .core
                        .put_queries
                        .remove(&target)
                        .map(|put| put.transaction_ids().to_vec())
                        .unwrap_or_default();
                    self.socket.cancel_owned_transactions(&tids);
                    let put_error = PutError::Query(PutQueryError::Resource(error));
                    terminal_put_failure = Some((put_error, tids));
                    pending_put = false;
                    Vec::new()
                } else {
                    leases
                }
            } else {
                Vec::new()
            };
            if pending_put {
                if let Some(error) = self.owned_failure() {
                    drop(query);
                    drop(leases);
                    self.owned_fail(error);
                    return;
                }
                let closest = self.core.closest_nodes_from_done_iterative_query(&query);
                #[cfg(test)]
                if self
                    .owned_resources
                    .as_mut()
                    .expect("owned actor initialized")
                    .put_start_deadline_operation
                    .take()
                    == Some(operation)
                {
                    self.socket
                        .register_owned_deadline(operation, tokio::time::Instant::now())
                        .expect("cross PUT-start deadline after expiry sweep");
                }
                let start_result = self
                    .core
                    .put_queries
                    .get_mut(&target)
                    .expect("pending PUT retained")
                    .start(&mut self.socket, &closest);
                drop(closest);
                if let Err(error) = start_result {
                    let resource_error = self
                        .core
                        .put_queries
                        .get(&target)
                        .and_then(|put| put.owner_error());
                    if resource_error == Some(ResourceError::DeadlineExceeded) {
                        // The deadline sweep below retires the whole operation; release
                        // the in-flight requests now, before that sweep (as before).
                        let tids = self
                            .core
                            .put_queries
                            .get(&target)
                            .map(|put| put.transaction_ids().to_vec())
                            .unwrap_or_default();
                        self.socket.cancel_owned_transactions(&tids);
                        expire_put_deadline = true;
                    } else {
                        // The transaction ids come from the removed entry itself, not
                        // from an extra lookup before the remove (finding 8).
                        let tids = self
                            .core
                            .put_queries
                            .remove(&target)
                            .map(|put| put.transaction_ids().to_vec())
                            .unwrap_or_default();
                        self.socket.cancel_owned_transactions(&tids);
                        terminal_put_failure = Some((error, tids));
                    }
                }
                if let Some(error) = self.owned_failure() {
                    drop(query);
                    drop(leases);
                    self.owned_fail(error);
                    return;
                }
            }
            // Conditional re-seed (explicit admission mode only): a normally finished,
            // error-free walk with zero stored items, no request in flight (`is_done`
            // already means none of its transaction ids is in flight) and rounds left
            // either offers the grown ordinary routing table to the same shortlist
            // inline — once the table reaches the threshold, all other non-parked
            // iterative work has drained, or the entry + 10 s window has elapsed — or
            // parks once, bounded by min(original deadline, entry + 10 s), so the
            // offer can happen at release. PUT walks, maintenance, failures,
            // all-timeout (never network-completed) walks and non-empty or
            // cap-exhausted results never park; the park rides the existing
            // tick/wake only.
            // Deferred: a joining PUT can extend the operation deadline; that
            // bound issue is a later leaf.
            let reseed_walk = !pending_put
                && terminal_put_failure.is_none()
                && target != *self.core.routing_table.id();
            if reseed_walk {
                // Only walks admitted into the explicit re-seed mode carry keyed trace
                // metadata, so ordinary walks emit nothing even with the key on. The
                // actor-level flag short-circuits key-off walks before the lookup.
                let traced = self
                    .owned_resources
                    .as_ref()
                    .is_some_and(|owner| owner.reseed_trace_traced(operation));
                if !query.owned_reseed_eligible() {
                    if traced {
                        self.trace_owned_reseed(
                            operation,
                            ReseedDecision::Skipped("ineligible-at-creation"),
                            ReseedReason::IneligibleAtCreation,
                        );
                    }
                } else {
                    let stored_empty = !query
                        .responses()
                        .iter()
                        .any(|response| matches!(response, crate::core::Response::Mutable(_)));
                    let now = tokio::time::Instant::now();
                    // Departure from the re-seed path stays strictly before the original
                    // operation deadline.
                    let original = self.socket.owned_deadline(operation).unwrap_or(now);
                    // The 10 s window starts at the walk's lookup entry (query creation),
                    // not at this park decision, so handling completion late cannot extend it.
                    let entry_window = query.owned_entry() + std::time::Duration::from_secs(10);
                    let park_deadline = original.min(entry_window);
                    let rounds_left = !query.owned_silent_ended()
                        && usize::from(self.socket.owned_get_rounds(operation))
                            < usize::from(query.owned_effective_round_cap(&self.socket));
                    let deadline_future = self
                        .socket
                        .owned_deadline(operation)
                        .is_some_and(|deadline| now < deadline);
                    let marker_unused = !self
                        .owned_resources
                        .as_ref()
                        .expect("owned actor initialized")
                        .reseed_used
                        .contains(&operation);
                    let proceeds = stored_empty
                        && query.owned_network_completed()
                        && !query.owned_had_network_error()
                        && rounds_left
                        && query.owner_error().is_none()
                        && deadline_future
                        && marker_unused;
                    if !proceeds {
                        if traced {
                            if !stored_empty {
                                self.trace_owned_reseed(
                                    operation,
                                    ReseedDecision::Skipped("stored-item"),
                                    ReseedReason::StoredItem,
                                );
                            } else if !query.owned_network_completed() {
                                self.trace_owned_reseed(
                                    operation,
                                    ReseedDecision::Skipped("no-matched-response"),
                                    ReseedReason::NoMatchedResponse,
                                );
                            } else if query.owned_had_network_error() {
                                self.trace_owned_reseed(
                                    operation,
                                    ReseedDecision::Skipped("protocol-error"),
                                    ReseedReason::ProtocolError,
                                );
                            } else if !rounds_left {
                                self.trace_owned_reseed(
                                    operation,
                                    ReseedDecision::Skipped("round-cap"),
                                    ReseedReason::RoundCap,
                                );
                            } else if !deadline_future {
                                self.trace_owned_reseed(
                                    operation,
                                    ReseedDecision::Skipped("deadline"),
                                    ReseedReason::Deadline,
                                );
                            } else if !marker_unused {
                                // The one-shot marker blocked the re-seed attempt. When a
                                // real offer happened earlier, later normal referral rounds
                                // of the already re-seeded walk finish silently; a marker
                                // alone (a park that never offered) reports `already-used`
                                // once, at the finish (finding 10).
                                let attempted = self
                                    .owned_resources
                                    .as_ref()
                                    .is_none_or(|owner| owner.reseed_offer_attempted(operation));
                                if !attempted {
                                    self.trace_owned_reseed(
                                        operation,
                                        ReseedDecision::Skipped("already-used"),
                                        ReseedReason::AlreadyUsed,
                                    );
                                }
                            } else {
                                // A local owner error (budget, RPC room, visited store)
                                // blocked the re-seed path; it is neither a cancellation
                                // nor a protocol error and no skip token names it, so no
                                // decision is recorded (finding 5).
                            }
                        }
                    } else {
                        let parked = |id: &Id| {
                            self.owned_resources
                                .as_ref()
                                .expect("owned actor initialized")
                                .reseed_parks
                                .contains_key(id)
                        };
                        let table_ready =
                            self.core.routing_table.size() >= super::reseed::RESEED_TABLE_THRESHOLD;
                        let cutoff = now >= entry_window;
                        // The `any` scan runs only when neither the table threshold
                        // nor the window cutoff has already released the walk.
                        let other_working = !table_ready
                            && !cutoff
                            && self
                                .core
                                .iterative_queries
                                .iter()
                                .any(|(id, other)| !parked(id) && !other.is_done(&self.socket));
                        let ready_now = table_ready || !other_working;
                        let offer_now = ready_now || cutoff;
                        if offer_now {
                            let owner = self
                                .owned_resources
                                .as_mut()
                                .expect("owned actor initialized");
                            owner.reseed_used.insert(operation);
                            match self.offer_reseed_table(&mut query, now) {
                                // Either the offered round was admitted now or its added
                                // candidates ride a jitter-deferred `owned_next_round`:
                                // either way the same operation keeps running on the
                                // reinstalled walk (`is_done` stays false) and a later
                                // tick admits the round through the existing
                                // scheduled-round policy. No completion is delivered now.
                                super::reseed::OfferOutcome::Scheduled
                                | super::reseed::OfferOutcome::Deferred => {
                                    self.core.iterative_queries.insert(target, query);
                                    continue;
                                }
                                // An owner error was raised while adding candidates or
                                // visiting: reinsert the query (owner error intact)
                                // and skip completion, so the ordinary tick error
                                // retirement handles it next tick. Completing here
                                // could deliver success after an owner error.
                                super::reseed::OfferOutcome::Failed => {
                                    offer_failed = true;
                                    self.core.iterative_queries.insert(target, query);
                                    continue;
                                }
                                // Nothing was offered (no newly eligible table node or
                                // the original deadline has passed): fall through to
                                // the ordinary completion below, this same tick.
                                super::reseed::OfferOutcome::NoOffer => {}
                            }
                        } else if park_deadline > now {
                            if traced {
                                self.trace_owned_reseed(
                                    operation,
                                    ReseedDecision::Parked,
                                    ReseedReason::None,
                                );
                            }
                            let owner = self
                                .owned_resources
                                .as_mut()
                                .expect("owned actor initialized");
                            // Once per operation: the marker is set at the park, as before.
                            owner.reseed_used.insert(operation);
                            owner.reseed_parks.insert(
                                target,
                                ParkedReseed {
                                    operation,
                                    deadline: park_deadline,
                                },
                            );
                            // The query was removed above; keep it installed so
                            // `service_owned_reseed_parks` (and the cutoff) can still
                            // find the parked walk.
                            self.core.iterative_queries.insert(target, query);
                            continue;
                        } else if traced {
                            // The window closed while other work still ran: the walk completes
                            // on its original result instead of parking.
                            self.trace_owned_reseed(
                                operation,
                                ReseedDecision::Skipped("deadline"),
                                ReseedReason::Deadline,
                            );
                        }
                    }
                }
            }
            let items: Arc<[crate::MutableItem]> = query
                .take_owned_responses()
                .into_iter()
                .filter_map(|response| match response {
                    crate::core::Response::Mutable(item) => Some(item),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .into();
            let network_completed = query.owned_network_completed();
            self.socket.finish_owned_walk(
                operation,
                crate::resource::Status::Done,
                network_completed,
                items.len(),
            );
            // The owned tick returns before the public path's `cleanup_done_queries`, the only
            // writer of `core.public_address`; apply the BEP 42 votes of this finished query
            // here, before the completion is delivered, so `info()` observes them.
            if let Some(address) = query.best_address() {
                self.core.public_address = Some(address);
            }
            if let Some(owner) = self.owned_resources.as_mut() {
                owner.response_operations.remove(&operation);
                if let Some(waiters) = owner.completions.remove(&target) {
                    for waiter in waiters {
                        let now = tokio::time::Instant::now();
                        let result = if now < waiter.deadline
                            && self
                                .socket
                                .owned_deadline(operation)
                                .is_none_or(|deadline| now < deadline)
                        {
                            Ok(OwnedQueryCompletion {
                                items: Arc::clone(&items),
                                network_completed,
                                result_lease: Some(Arc::clone(&waiter.lease)),
                            })
                        } else {
                            Err(ResourceError::DeadlineExceeded)
                        };
                        let _ = waiter.sender.send(result);
                    }
                }
                // The walk finished: retire the per-walk trace metadata unconditionally,
                // whether or not a shared PUT keeps the operation live. The operation
                // marker itself is kept for a live PUT and retired with it by
                // `retire_reseed_marker` below (finding 6).
                owner.retire_reseed_trace(operation);
                if !self.core.put_queries.contains_key(&target)
                    && !owner.active_puts.contains_key(&target)
                {
                    owner.operations.remove(&target);
                    owner.retire_reseed_marker(operation);
                    if owner.maintenance != Some(operation) {
                        self.socket.retire_owned_deadline(operation);
                    } else {
                        owner.maintenance_retry_at = self.socket.owned_deadline(operation);
                    }
                }
            }
            drop(items);
            drop(query);
            drop(leases);
            if expire_put_deadline {
                self.expire_owned_operations_at(tokio::time::Instant::now());
                continue;
            }
            if let Some((error, tids)) = terminal_put_failure {
                self.owned_finish_put(target, Err(error.clone()), tids);
                if let Some(senders) = self.put_senders.remove(&target) {
                    for sender in senders {
                        let _ = sender.send(Err(error.clone()));
                    }
                }
            }
        }
        if offer_failed {
            // A failed inline offer may already have queued a partial round: retire its
            // error before the actor flushes, as the parked release does within its tick.
            self.retire_owned_operation_errors();
            if let Some(error) = self.owned_failure() {
                self.owned_fail(error);
                return;
            }
        }
        let now = tokio::time::Instant::now();
        let mut retry_deadline = false;
        let mut retry_errors: Vec<(Id, PutError)> = Vec::new();
        for (target, query) in self.core.put_queries.iter_mut() {
            if query.owned_retry_at().is_some() {
                if let Err(error) = query.retry_owned_at(&mut self.socket, now) {
                    match error {
                        PutError::Query(PutQueryError::Resource(
                            ResourceError::DeadlineExceeded,
                        )) => {
                            retry_deadline = true;
                        }
                        error => retry_errors.push((*target, error)),
                    }
                }
            } else {
                query.schedule_owned_retry(&self.socket, now);
            }
        }
        if retry_deadline {
            self.expire_owned_operations_at(now);
        }
        for (target, error) in retry_errors {
            let tids = self
                .core
                .put_queries
                .remove(&target)
                .map(|query| query.transaction_ids().to_vec())
                .unwrap_or_default();
            self.socket.cancel_owned_transactions(&tids);
            self.owned_finish_put(target, Err(error.clone()), tids);
            if let Some(senders) = self.put_senders.remove(&target) {
                for sender in senders {
                    let _ = sender.send(Err(error.clone()));
                }
            }
            if !self.core.iterative_queries.contains_key(&target) {
                if let Some(owner) = self.owned_resources.as_mut() {
                    if let Some(operation) = owner.operations.remove(&target) {
                        owner.response_operations.remove(&operation);
                        owner.retire_reseed_marker(operation);
                        self.socket.retire_owned_deadline(operation);
                    }
                }
            }
        }
        let done_put: Vec<(Id, Result<bool, PutError>, Vec<u32>)> = self
            .core
            .put_queries
            .iter()
            .filter_map(|(id, query)| {
                if query.owned_retry_at().is_some() {
                    return None;
                }
                match query.check(&self.socket) {
                    Ok(true) => Some((*id, Ok(true), query.transaction_ids().to_vec())),
                    Err(error) => Some((*id, Err(error), query.transaction_ids().to_vec())),
                    _ => None,
                }
            })
            .collect();
        for (target, result, tids) in done_put {
            let tids = self
                .core
                .put_queries
                .remove(&target)
                .map(|query| query.transaction_ids().to_vec())
                .unwrap_or(tids);
            self.socket.cancel_owned_transactions(&tids);
            self.owned_finish_put(target, result.clone().map(|_| ()), tids.clone());
            if let Some(senders) = self.put_senders.remove(&target) {
                let result = match result {
                    Ok(_)
                        if self
                            .owned_resources
                            .as_ref()
                            .and_then(|owner| owner.operations.get(&target))
                            .and_then(|operation| self.socket.owned_deadline(*operation))
                            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline) =>
                    {
                        Err(PutError::Query(PutQueryError::Resource(
                            ResourceError::DeadlineExceeded,
                        )))
                    }
                    Ok(_) => Ok(target),
                    Err(error) => Err(error),
                };
                for sender in senders {
                    let _ = sender.send(result.clone());
                }
            }
            let has_get = self.core.iterative_queries.contains_key(&target);
            if !has_get {
                if let Some(owner) = self.owned_resources.as_mut() {
                    if let Some(operation) = owner.operations.remove(&target) {
                        owner.response_operations.remove(&operation);
                        owner.retire_reseed_marker(operation);
                        self.socket.retire_owned_deadline(operation);
                    }
                }
            }
        }
        if let Some(error) = self.owned_failure() {
            self.owned_fail(error);
            return;
        }
        self.maintain_owned_admissions_at(tokio::time::Instant::now());
        self.maintain_owned_puts_at(tokio::time::Instant::now());
    }
}
