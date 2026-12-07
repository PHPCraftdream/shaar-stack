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
        self.maintain_owned_admissions_at(tokio::time::Instant::now());
        self.maintain_owned_puts_at(tokio::time::Instant::now());
        self.periodic_node_maintaenance();
        if let Some(error) = self.owned_failure() {
            self.owned_fail(error);
            return;
        }
        for query in self.core.iterative_queries.values_mut() {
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
