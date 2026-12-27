// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::*;

/// A walk that holds a record hands it over this long before its deadline: at the deadline
/// the caller has already given up and the resolver accepts nothing.
const HANDOVER_MARGIN: std::time::Duration = std::time::Duration::from_millis(250);

/// Answers every waiter of a finished walk; one past its own or the operation deadline gets
/// `DeadlineExceeded`.
pub(super) fn deliver_completion(
    waiters: Vec<OwnedWaiter>,
    operation_deadline: Option<tokio::time::Instant>,
    items: &Arc<[crate::MutableItem]>,
    network_completed: bool,
    partial: bool,
    walk_vote: Option<(tokio::time::Instant, std::net::SocketAddrV4)>,
) {
    for waiter in waiters {
        let now = tokio::time::Instant::now();
        let result =
            if now < waiter.deadline && operation_deadline.is_none_or(|deadline| now < deadline) {
                Ok(OwnedQueryCompletion {
                    items: Arc::clone(items),
                    network_completed,
                    partial,
                    walk_vote,
                    result_lease: Some(Arc::clone(&waiter.lease)),
                })
            } else {
                Err(ResourceError::DeadlineExceeded)
            };
        let _ = waiter.sender.send(result);
    }
}

impl Actor {
    pub(super) fn apply_walk_vote(
        &mut self,
        query: &IterativeQuery,
    ) -> Option<(tokio::time::Instant, std::net::SocketAddrV4)> {
        let address = query.best_address()?;
        self.core.public_address = Some(address);
        Some((query.owned_entry(), address))
    }
    /// The operation, hand-over instant and deadline of a record GET that holds a record, and
    /// whether that instant is the early one. A walk that a PUT shares (its sequence read),
    /// maintenance and failed walks have none.
    fn owned_handover_at(
        &self,
        target: &Id,
        query: &IterativeQuery,
    ) -> Option<(
        OperationId,
        tokio::time::Instant,
        tokio::time::Instant,
        bool,
    )> {
        let owner = self.owned_resources.as_ref()?;
        let operation = *owner.operations.get(target)?;
        let eligible = matches!(query.request.request_type, RequestTypeSpecific::GetValue(_))
            && owner.maintenance != Some(operation)
            && *target != *self.core.routing_table.id()
            && !self.core.put_queries.contains_key(target)
            && !owner.active_puts.contains_key(target)
            && !owner.reseed_parks.contains_key(target)
            && query.owner_error().is_none()
            && query
                .responses()
                .iter()
                .any(|response| matches!(response, crate::core::Response::Mutable(_)));
        if !eligible {
            return None;
        }
        let deadline = self.socket.owned_deadline(operation)?;
        let last = deadline.checked_sub(HANDOVER_MARGIN)?;
        let early = query.owned_early_due().filter(|at| *at < last);
        Some((operation, early.unwrap_or(last), deadline, early.is_some()))
    }

    /// Ends the walks that hold a record and are due (early, or about to expire), and delivers
    /// what they hold marked as partial. Runs after the finished walks of the tick.
    pub(super) fn hand_over_owned_walks_at(&mut self, now: tokio::time::Instant) {
        let due: Vec<(Id, OperationId, tokio::time::Instant, bool)> = self
            .core
            .iterative_queries
            .iter()
            .filter_map(|(target, query)| {
                let (operation, at, deadline, early) = self.owned_handover_at(target, query)?;
                (at <= now && now < deadline).then_some((*target, operation, deadline, early))
            })
            .collect();
        for (target, operation, deadline, early) in due {
            let Some(mut query) = self.core.iterative_queries.remove(&target) else {
                continue;
            };
            // Releases the requests in flight while the walk is still open.
            self.socket.request_cancel_owned_operation(operation);
            if self.reseed_trace_on(operation) {
                let (decision, reason) = if early {
                    ("stored-item", ReseedReason::StoredItem)
                } else {
                    ("deadline", ReseedReason::Deadline)
                };
                self.trace_owned_reseed(operation, ReseedDecision::Skipped(decision), reason);
            }
            if early {
                // The votes of this walk are still reported, as a finished walk does.
                query.note_early_done();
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
            self.socket.retire_owned_deadline(operation);
            let walk_vote = self.apply_walk_vote(&query);
            tracing::debug!(items = items.len(), early, "Owned GET handed over");
            let Some(owner) = self.owned_resources.as_mut() else {
                continue;
            };
            owner.operations.remove(&target);
            owner.response_operations.remove(&operation);
            owner.retire_reseed_trace(operation);
            owner.retire_reseed_marker(operation);
            if let Some(waiters) = owner.completions.remove(&target) {
                deliver_completion(
                    waiters,
                    Some(deadline),
                    &items,
                    network_completed,
                    true,
                    walk_vote,
                );
            }
        }
    }

    pub(crate) fn owned_note_response(&mut self, transaction_id: u32) {
        let accepted = self.socket.owned_response_operation();
        let routing_error = self.core.routing_table.owner_error();
        let signed_error = self.core.signed_peers_routing_table.owner_error();
        let error = routing_error.or(signed_error);
        if let (Some(error), Some((tid, operation))) = (error, accepted)
            && tid == transaction_id
        {
            self.fail_owned_operation(operation, error);
            return;
        }
        if error.is_some() && self.owned_resources.is_some() && accepted.is_none() {
            self.owned_fail(ResourceError::NotOwnedProfile);
            return;
        }
        if let Some((tid, operation)) = accepted
            && tid == transaction_id
        {
            if let Some(owner) = self.owned_resources.as_mut() {
                owner.response_operations.insert(operation);
            }
            for query in self.core.iterative_queries.values_mut() {
                if query.inflight(transaction_id) {
                    query.owned_note_network_response();
                    break;
                }
            }
        }
    }

    // A DHT `Error` reply disqualifies parking for this walk: the public completion
    // still reports `network_completed` as before, but the reseed park predicate must
    // treat any error transaction as a walk that did not run clean.
    pub(crate) fn owned_note_error(&mut self, transaction_id: u32) {
        for query in self.core.iterative_queries.values_mut() {
            if query.inflight(transaction_id) {
                query.owned_note_network_error();
                break;
            }
        }
    }

    pub(crate) fn maintain_owned_admissions_at(&mut self, now: tokio::time::Instant) {
        // The scans below are read-only on the owner: the retirement work they find is
        // collected first, so no whole-owner method call (for example
        // `retire_reseed_marker`) runs while a closure still borrows one of the
        // owner's maps.
        // Whether retirement follows a closed last waiter (`WaiterRemovalReason::Cancelled`)
        // or a deadline prune (`WaiterRemovalReason::Deadline`); `prune_waiters` reports the
        // reason of its last actual removal, used only when the list became empty.
        let mut retire: Vec<(Id, Option<OperationId>, WaiterRemovalReason)> = Vec::new();
        if let Some(owner) = self.owned_resources.as_mut() {
            owner
                .maintenance_nodes
                .retain(|(_, tid, _, _)| self.socket.inflight(tid));
            for (target, waiters) in owner.completions.iter_mut() {
                let pruned = OwnedActor::prune_waiters(waiters, now);
                if waiters.is_empty()
                    && !self.core.put_queries.contains_key(target)
                    && !owner.active_puts.contains_key(target)
                    && *target != *self.core.routing_table.id()
                    && !self.get_senders.contains_key(target)
                {
                    let operation = owner.operations.get(target).copied();
                    retire.push((*target, operation, pruned.last_removal));
                }
            }
            // A park whose waiters are all gone follows the ordinary retirement above.
            owner
                .reseed_parks
                .retain(|target, _| owner.completions.contains_key(target));
        }
        for (target, operation, cancelled) in retire {
            let cancelled = cancelled == WaiterRemovalReason::Cancelled;
            let Some(operation) = operation else {
                let Some(owner) = self.owned_resources.as_mut() else {
                    continue;
                };
                self.core.iterative_queries.remove(&target);
                owner.reseed_parks.remove(&target);
                owner.publication_observer.note_query_retired(target);
                owner.completions.remove(&target);
                continue;
            };
            let traced = self.reseed_trace_on(operation);
            // The request-cancel collects the walk's transaction ids once, buffers their
            // releases as dropped replies while the walk is still open, and leaves the
            // walk open; the skip decision is buffered next on that still-open walk,
            // the walk is finished once with the classified status (a removal caused by
            // closed callers is `Cancelled`, a deadline prune is `Failed`), and the
            // deadline retirement afterwards only drops the deadline — its internal
            // finish is a no-op on the already-finished walk. It runs exactly once.
            self.socket.request_cancel_owned_operation(operation);
            let (token, status, reason) = if cancelled {
                (
                    "cancellation",
                    crate::resource::Status::Cancelled,
                    ReseedReason::Cancellation,
                )
            } else {
                (
                    "deadline",
                    crate::resource::Status::Failed,
                    ReseedReason::Deadline,
                )
            };
            if traced {
                self.trace_owned_reseed(operation, ReseedDecision::Skipped(token), reason);
            }
            self.socket.finish_owned_walk(operation, status, false, 0);
            self.socket.retire_owned_deadline(operation);
            let Some(owner) = self.owned_resources.as_mut() else {
                continue;
            };
            owner.operations.remove(&target);
            owner.retire_reseed_marker(operation);
            owner.response_operations.remove(&operation);
            self.core.iterative_queries.remove(&target);
            owner.reseed_parks.remove(&target);
            owner.publication_observer.note_query_retired(target);
            owner.completions.remove(&target);
        }
        let admissions = self
            .owned_resources
            .as_mut()
            .map(|owner| std::mem::take(&mut owner.admissions))
            .unwrap_or_default();
        for request in admissions {
            self.admit_request_at(request, now);
        }
    }

    pub(crate) fn expire_owned_operations_at(&mut self, now: tokio::time::Instant) {
        let Some(owner) = self.owned_resources.as_ref() else {
            return;
        };
        let expired: Vec<OperationId> = owner
            .operations
            .values()
            .copied()
            .chain(owner.maintenance)
            .collect::<HashSet<_>>()
            .into_iter()
            .filter(|operation| {
                self.socket
                    .owned_deadline(*operation)
                    .is_some_and(|deadline| deadline <= now)
            })
            .collect();
        let mut completed_puts = Vec::new();
        for operation in expired {
            let targets: Vec<Id> = self
                .owned_resources
                .as_ref()
                .expect("checked actor owner")
                .operations
                .iter()
                .filter_map(|(target, existing)| (*existing == operation).then_some(*target))
                .collect();
            // The request-cancel (`request_cancel_owned_operation`) collects the walk's
            // transaction ids once, buffers their releases as dropped replies while the
            // walk is still open, and drops the operation's error bookkeeping without
            // finishing the walk. The keyed deadline skip decision is buffered on that
            // still-open walk, the walk is finished once with `Failed`, and the
            // deadline retirement afterwards only drops the deadline — its internal
            // finish is a no-op on the already-finished walk. No hand-rolled
            // `owned_operation_transactions` + `cancel_owned_transactions` sequence
            // here: it would rescan (empty) inside the cancel and finish the walk
            // twice.
            self.socket.request_cancel_owned_operation(operation);
            if self.reseed_trace_on(operation) {
                self.trace_owned_reseed(
                    operation,
                    ReseedDecision::Skipped("deadline"),
                    ReseedReason::Deadline,
                );
            }
            self.socket
                .finish_owned_walk(operation, crate::resource::Status::Failed, false, 0);
            self.socket.retire_owned_deadline(operation);
            let owner = self.owned_resources.as_mut().expect("checked actor owner");
            for target in targets {
                self.core.iterative_queries.remove(&target);
                self.core.put_queries.remove(&target);
                let held_put = owner.active_puts.contains_key(&target)
                    && owner.publication_observer.cleanup_is_held_for(target);
                if held_put {
                    owner
                        .active_puts
                        .get_mut(&target)
                        .expect("held put has an active operation")
                        .pending_error
                        .get_or_insert(ResourceError::DeadlineExceeded);
                    owner.publication_observer.note_cleanup_entered(target);
                } else if let Some(active) = owner.active_puts.remove(&target) {
                    crate::resource::overlap_put_end(
                        target.as_bytes(),
                        crate::resource::Status::Failed,
                    );
                    completed_puts.push(active);
                }
                if let Some(senders) = self.put_senders.remove(&target) {
                    for sender in senders {
                        let _ = sender.send(Err(PutQueryError::Resource(
                            ResourceError::DeadlineExceeded,
                        )
                        .into()));
                    }
                }
                if let Some(waiters) = owner.completions.remove(&target) {
                    for waiter in waiters {
                        let _ = waiter.sender.send(Err(ResourceError::DeadlineExceeded));
                    }
                }
                if !held_put {
                    owner.operations.remove(&target);
                    owner.reseed_parks.remove(&target);
                    self.socket.retire_owned_put_deadline(target);
                }
            }
            owner.response_operations.remove(&operation);
            owner.retire_reseed_marker(operation);
            if owner.maintenance == Some(operation) {
                owner.maintenance = None;
            }
            owner
                .maintenance_nodes
                .retain(|(_, tid, _, _)| self.socket.inflight(tid));
        }
        for active in completed_puts {
            let _ = active
                .result
                .send(Err(crate::resource::OwnedPutError::Resource(
                    ResourceError::DeadlineExceeded,
                )));
            drop(active.request_lease);
            drop(active.result_lease);
            let _ = active.cleanup.send(());
        }
    }

    pub(crate) fn owned_next_deadline(&self) -> Option<tokio::time::Instant> {
        let owner = self.owned_resources.as_ref()?;
        owner
            .operations
            .values()
            .copied()
            .chain(owner.maintenance)
            .filter_map(|operation| self.socket.owned_deadline(operation))
            .chain(
                owner
                    .completions
                    .values()
                    .flatten()
                    .map(|waiter| waiter.deadline),
            )
            .chain(owner.admissions.iter().map(|request| request.deadline))
            .chain(owner.put_admissions.iter().map(|put| put.deadline))
            .chain(owner.active_puts.iter().filter_map(|(target, put)| {
                (!owner.publication_observer.cleanup_is_held_for(*target)).then_some(put.deadline)
            }))
            .chain(
                self.core
                    .iterative_queries
                    .values()
                    .filter_map(|query| query.owned_next_round()),
            )
            .chain(
                self.core
                    .iterative_queries
                    .values()
                    .filter_map(|query| query.owned_place_due(&self.socket)),
            )
            .chain(owner.reseed_parks.values().map(|park| park.deadline))
            .chain(
                self.core
                    .iterative_queries
                    .iter()
                    .filter_map(|(target, query)| {
                        self.owned_handover_at(target, query).map(|(_, at, ..)| at)
                    }),
            )
            .chain(
                self.core
                    .put_queries
                    .values()
                    .filter_map(|query| query.owned_retry_at()),
            )
            .chain(self.socket.owned_next_departure())
            .chain(self.socket.owned_next_request_expiry())
            .min()
    }
}
