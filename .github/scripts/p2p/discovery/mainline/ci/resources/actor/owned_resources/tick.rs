// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::*;

impl Actor {
    pub(crate) fn tick_owned(&mut self) {
        if self.owned_error().is_some() {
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
        for (id, query) in self.core.iterative_queries.iter_mut() {
            // A parked re-seed holds its candidates until its single offer.
            if self
                .owned_resources
                .as_ref()
                .is_some_and(|owner| owner.reseed_parks.contains_key(id))
            {
                continue;
            }
            query.visit_closest(&mut self.socket);
        }
        self.retire_owned_operation_errors();
        self.expire_owned_operations_at(tokio::time::Instant::now());
        if let Some(error) = self.owned_failure() {
            self.owned_fail(error);
            return;
        }
        self.socket.maintain_owned_requests();
        if let Some(error) = self.owned_failure() {
            self.owned_fail(error);
            return;
        }

        let done: Vec<Id> = self
            .core
            .iterative_queries
            .iter()
            .filter_map(|(id, query)| query.is_done(&self.socket).then_some(*id))
            .collect();
        for target in done {
            if self.owned_resources.as_ref().is_some_and(|owner| owner.reseed_parks.contains_key(&target)) {
                // The parked walk skips the ordinary completion until its release.
                continue;
            }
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
                    let tids = self.core.put_queries.remove(&target)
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
                    let tids = self.core.put_queries.get(&target)
                        .map(|put| put.transaction_ids().to_vec())
                        .unwrap_or_default();
                    self.socket.cancel_owned_transactions(&tids);
                    if resource_error == Some(ResourceError::DeadlineExceeded) {
                        expire_put_deadline = true;
                    } else {
                        self.core.put_queries.remove(&target);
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
            // parks once, bounded by min(original deadline, entry + 10 s), so the grown
            // ordinary routing table can be offered to the same shortlist. PUT walks,
            // maintenance, failures, all-timeout (never network-completed) walks and
            // non-empty or cap-exhausted results never park; the park rides the
            // existing tick/wake only.
            #[cfg(test)]
            eprintln!(
                "RESEED-DIAG target={:?} pending_put={} terminal_put_failure={} own_id={} eligible={} net_completed={} net_error={} rounds={} cap={} owner_error={:?}",
                target,
                pending_put,
                terminal_put_failure.is_some(),
                target == *self.core.routing_table.id(),
                query.owned_reseed_eligible(),
                query.owned_network_completed(),
                query.owned_had_network_error(),
                self.socket.owned_get_rounds(operation),
                query.owned_effective_round_cap(&self.socket),
                query.owner_error(),
            );
            if !pending_put
                && terminal_put_failure.is_none()
                && target != *self.core.routing_table.id()
                && query.owned_reseed_eligible()
            {
                let stored_empty = !query
                    .responses()
                    .iter()
                    .any(|response| matches!(response, crate::core::Response::Mutable(_)));
                let now = tokio::time::Instant::now();
                let original = self.socket.owned_deadline(operation).unwrap_or(now);
                // The 10 s window starts at the walk's lookup entry (query creation),
                // not at this park decision, so handling completion late cannot extend it.
                let park_deadline =
                    original.min(query.owned_entry() + std::time::Duration::from_secs(10));
                let rounds_left = usize::from(self.socket.owned_get_rounds(operation))
                    < usize::from(query.owned_effective_round_cap(&self.socket));
                #[cfg(test)]
                eprintln!(
                    "RESEED-DIAG2 stored_empty={} original_in={:?} entry_age={:?} park_in={:?} rounds_left={} used={} owner_error={:?}",
                    stored_empty,
                    self.socket.owned_deadline(operation).map(|deadline| deadline.saturating_duration_since(now)),
                    now.saturating_duration_since(query.owned_entry()),
                    park_deadline.checked_duration_since(now),
                    rounds_left,
                    self.owned_resources.as_ref().is_some_and(|owner| owner.reseed_used.contains(&operation)),
                    query.owner_error(),
                );
                if stored_empty
                    && query.owned_network_completed()
                    && !query.owned_had_network_error()
                    && rounds_left
                    && park_deadline > now
                    && query.owner_error().is_none()
                {
                    let owner = self
                        .owned_resources
                        .as_mut()
                        .expect("owned actor initialized");
                    if !owner.reseed_used.contains(&operation) {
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
        let now = tokio::time::Instant::now();
        let mut retry_deadline = false;
        let mut retry_errors: Vec<(Id, PutError)> = Vec::new();
        for (target, query) in self.core.put_queries.iter_mut() {
            if query.owned_retry_at().is_some() {
                if let Err(error) = query.retry_owned_at(&mut self.socket, now) {
                    match error {
                        PutError::Query(PutQueryError::Resource(ResourceError::DeadlineExceeded)) => {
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
            let tids = self.core.put_queries.remove(&target)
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
            let tids = self.core.put_queries.remove(&target).map(|query| query.transaction_ids().to_vec()).unwrap_or(tids);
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
