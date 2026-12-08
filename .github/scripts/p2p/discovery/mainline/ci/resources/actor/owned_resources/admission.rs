// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::*;

impl Actor {
    pub(crate) fn owned_admission_until(
        &mut self,
        target: Id,
        sender: tokio::sync::oneshot::Sender<RequestReply>,
        deadline: tokio::time::Instant,
        request_lease: Arc<RequestLease>,
    ) {
        self.owned_admission_until_hinted(target, sender, deadline, request_lease, None);
    }

    pub(crate) fn owned_admission_until_hinted(
        &mut self,
        target: Id,
        sender: tokio::sync::oneshot::Sender<RequestReply>,
        deadline: tokio::time::Instant,
        request_lease: Arc<RequestLease>,
        hint: Option<crate::resource::FreshnessHint>,
    ) {
        self.owned_admission_mode(target, sender, deadline, request_lease, hint, false);
    }

    /// Explicit re-seed admission mode: this resolve opts in, once and at admission, to
    /// the conditional re-seed of a normally finished empty walk. The mode is never
    /// inferred from the freshness predicate carried beside it.
    pub(crate) fn owned_admission_until_reseeded(
        &mut self,
        target: Id,
        sender: tokio::sync::oneshot::Sender<RequestReply>,
        deadline: tokio::time::Instant,
        request_lease: Arc<RequestLease>,
        hint: Option<crate::resource::FreshnessHint>,
    ) {
        self.owned_admission_mode(target, sender, deadline, request_lease, hint, true);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn owned_admission_mode(
        &mut self,
        target: Id,
        sender: tokio::sync::oneshot::Sender<RequestReply>,
        deadline: tokio::time::Instant,
        request_lease: Arc<RequestLease>,
        hint: Option<crate::resource::FreshnessHint>,
        reseed: bool,
    ) {
        if let Some(error) = self.owned_error() {
            let _ = sender.send(RequestReply::Error(error));
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = sender.send(RequestReply::Error(ResourceError::DeadlineExceeded));
            return;
        }
        self.admit_request(PendingAdmission {
            target,
            sender,
            deadline,
            request_lease,
            fresh_hint: hint,
            reseed,
        });
    }

    fn admit_request(&mut self, request: PendingAdmission) {
        self.admit_request_at(request, tokio::time::Instant::now());
    }

    pub(super) fn admit_request_at(
        &mut self,
        request: PendingAdmission,
        now: tokio::time::Instant,
    ) {
        let PendingAdmission {
            target,
            sender,
            deadline,
            request_lease,
            fresh_hint,
            reseed,
        } = request;
        if sender.is_closed() {
            return;
        }
        if now >= deadline {
            let _ = sender.send(RequestReply::Error(ResourceError::DeadlineExceeded));
            return;
        }
        let Some(owner) = self.owned_resources.as_ref() else {
            let _ = sender.send(RequestReply::Error(ResourceError::NotOwnedProfile));
            return;
        };
        if let Some(error) = owner.terminal {
            let _ = sender.send(RequestReply::Error(error));
            return;
        }
        // Check operation capacity before acquiring a result lease. If admission
        // must wait for an operation slot, dropping a speculative lease would
        // notify this actor's own wake and spin the admission loop.
        let target_is_requester = target == *self.core.routing_table.id();
        let operation_available = owner.operations.contains_key(&target)
            || (target_is_requester && owner.maintenance.is_some())
            || owner.operation_capacity_available();
        if !operation_available {
            self.owned_resources
                .as_mut()
                .expect("owned actor initialized")
                .enqueue_admission(target, sender, deadline, request_lease, fresh_hint.clone(), reseed);
            return;
        }
        for waiters in self
            .owned_resources
            .as_mut()
            .expect("owned actor initialized")
            .completions
            .values_mut()
        {
            OwnedActor::prune_waiters(waiters, now);
        }
        let Some(lease) = self
            .owned_resources
            .as_ref()
            .expect("owned actor initialized")
            .result_budget
            .acquire()
        else {
            self.owned_resources
                .as_mut()
                .expect("owned actor initialized")
                .enqueue_admission(target, sender, deadline, request_lease, fresh_hint.clone(), reseed);
            return;
        };
        let request = GetRequestSpecific::GetValue(crate::common::GetValueRequestArguments {
            target,
            seq: None,
            salt: None,
        });
        match self.owned_get_until_hinted(request, None, deadline, fresh_hint.clone(), reseed) {
            Err(ResourceError::OperationLimit) => {
                drop(lease);
                self.owned_resources
                    .as_mut()
                    .expect("owned actor initialized")
                    .enqueue_admission(target, sender, deadline, request_lease, fresh_hint.clone(), reseed);
            }
            Err(error) => {
                let _ = sender.send(RequestReply::Error(error));
            }
            Ok(_) => {
                let (result_sender, result_receiver) = tokio::sync::oneshot::channel();
                self.owned_resources
                    .as_mut()
                    .expect("owned actor initialized")
                    .completions
                    .entry(target)
                    .or_default()
                    .push(OwnedWaiter {
                        sender: result_sender,
                        deadline,
                        lease: Arc::clone(&lease),
                        request_lease: Some(request_lease),
                    });
                let _ = sender.send(RequestReply::Ready(
                    crate::resource::ChargedResultReceiver::new(result_receiver, lease),
                ));
            }
        }
    }

    pub(crate) fn owned_mutable(
        &mut self,
        target: Id,
        sender: tokio::sync::oneshot::Sender<Result<OwnedQueryCompletion, ResourceError>>,
    ) -> Result<(), ResourceError> {
        self.owned_mutable_until(
            target,
            sender,
            tokio::time::Instant::now() + std::time::Duration::from_secs(10),
        )
    }

    pub(crate) fn owned_mutable_until(
        &mut self,
        target: Id,
        sender: tokio::sync::oneshot::Sender<Result<OwnedQueryCompletion, ResourceError>>,
        deadline: tokio::time::Instant,
    ) -> Result<(), ResourceError> {
        if sender.is_closed() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = sender.send(Err(ResourceError::DeadlineExceeded));
            return Ok(());
        }
        if let Some(owner) = self.owned_resources.as_mut() {
            for waiters in owner.completions.values_mut() {
                OwnedActor::prune_waiters(waiters, tokio::time::Instant::now());
            }
        }
        let lease = if let Some(owner) = self.owned_resources.as_ref() {
            match owner.result_budget.acquire() {
                Some(lease) => lease,
                None => {
                    let _ = sender.send(Err(ResourceError::ResultLimit));
                    return Ok(());
                }
            }
        } else {
            return Err(ResourceError::NotOwnedProfile);
        };
        let waiter = OwnedWaiter {
            sender,
            deadline,
            lease,
            request_lease: None,
        };
        if let Some(error) = self.owned_error() {
            let _ = waiter.sender.send(Err(error));
            return Err(error);
        }
        let request = GetRequestSpecific::GetValue(crate::common::GetValueRequestArguments {
            target,
            seq: None,
            salt: None,
        });
        match self.owned_get_until_hinted(request, None, deadline, None, false) {
            Ok(_) => self
                .owned_resources
                .as_mut()
                .expect("owned actor initialized")
                .completions
                .entry(target)
                .or_default()
                .push(waiter),
            Err(ResourceError::OperationLimit) => {
                let OwnedWaiter { sender, lease, .. } = waiter;
                drop(lease);
                let _ = sender.send(Err(ResourceError::OperationLimit));
                return Err(ResourceError::OperationLimit);
            }
            Err(error) => {
                let _ = waiter.sender.send(Err(error));
                return Err(error);
            }
        }
        Ok(())
    }
}
