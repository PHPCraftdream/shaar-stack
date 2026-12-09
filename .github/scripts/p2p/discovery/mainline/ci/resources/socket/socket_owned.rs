// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

use super::resources::{OWNED_GET_ROUNDS, OWNED_MAINTENANCE_ROUNDS, SocketResources};
use crate::common::{ErrorSpecific, MessageType, RequestSpecific, ResponseSpecific};
use crate::resource::{OperationId, ResourceError};

#[path = "pacer.rs"]
mod pacer;
#[cfg(test)]
#[path = "pacer_tests.rs"]
mod pacer_tests;
#[cfg(test)]
#[path = "test_controls.rs"]
mod test_controls;

#[derive(Debug)]
struct OwnedPacket {
    bytes: Vec<u8>,
    to: SocketAddrV4,
    tid: Option<u32>,
    deadline: Option<tokio::time::Instant>,
}

#[derive(Debug, Default)]
pub(super) struct OwnedSocket {
    pub(super) resources: SocketResources,
    outbox: VecDeque<OwnedPacket>,
    pacer: pacer::Pacer,
    publication_observer: Option<crate::resource::Observer>,
    pub(super) last_response: Option<(u32, OperationId)>,
    pub(super) failure: Option<ResourceError>,
    operation_errors: HashMap<OperationId, ResourceError>,
    transaction_exhausted: bool,
    #[cfg(test)]
    enqueue_failure: bool,
    #[cfg(test)]
    encode_failure: bool,
    #[cfg(test)]
    send_failure: bool,
    #[cfg(test)]
    send_gate: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
    #[cfg(test)]
    persistent_send_gate: Option<(
        Option<tokio::sync::oneshot::Sender<()>>,
        tokio::sync::oneshot::Receiver<()>,
        Option<u32>,
    )>,
    #[cfg(test)]
    charge_probe: Option<
        tokio::sync::mpsc::Receiver<tokio::sync::oneshot::Sender<(usize, usize, usize, usize)>>,
    >,
}

impl OwnedSocket {
    /// Index of the first queued packet that may leave at `now`: a reply always, a request
    /// unless the pacing holds requests back.
    fn next_due(&self, now: tokio::time::Instant) -> Option<usize> {
        let held = self.pacer.wait_until(now).is_some();
        self.outbox
            .iter()
            .position(|packet| packet.tid.is_none() || !held)
    }
}

impl super::KrpcSocket {
    pub(crate) fn enable_owned_resources(&mut self) {
        self.owned.get_or_insert_with(OwnedSocket::default);
    }

    pub(crate) fn set_owned_publication_observer(&mut self, observer: crate::resource::Observer) {
        self.owned
            .get_or_insert_with(OwnedSocket::default)
            .publication_observer = Some(observer);
    }

    pub(crate) fn is_expected_owned_publication_response(
        &mut self,
        message: &crate::common::Message,
        from: &SocketAddrV4,
    ) -> bool {
        let accepted = self.is_expected_response(message, from);
        if !accepted {
            if let Some(observer) = self
                .owned
                .as_ref()
                .and_then(|owned| owned.publication_observer.as_ref())
            {
                let _ = observer.processed(message.transaction_id);
            }
        }
        accepted
    }

    pub(crate) fn is_owned_profile(&self) -> bool {
        self.owned.is_some()
    }

    pub(crate) fn allocate_operation(&mut self) -> Result<OperationId, ResourceError> {
        self.owned
            .as_mut()
            .ok_or(ResourceError::RpcLimit)?
            .resources
            .allocate_operation()
    }

    pub(crate) fn register_owned_deadline(
        &mut self,
        operation: OperationId,
        deadline: tokio::time::Instant,
    ) -> Result<(), ResourceError> {
        self.owned.as_mut().ok_or(ResourceError::RpcLimit)?.resources.register_owned_deadline(operation, deadline)
    }

    pub(crate) fn extend_owned_deadline(
        &mut self,
        operation: OperationId,
        deadline: tokio::time::Instant,
    ) -> Result<(), ResourceError> {
        self.owned.as_mut().ok_or(ResourceError::RpcLimit)?.resources.extend_owned_deadline(operation, deadline)
    }

    pub(crate) fn owned_deadline(&self, operation: OperationId) -> Option<tokio::time::Instant> {
        self.owned.as_ref()?.resources.owned_deadline(operation)
    }

    pub(crate) fn retire_owned_deadline(&mut self, operation: OperationId) {
        if let Some(owned) = self.owned.as_mut() {
            owned.resources.retire_owned_deadline(operation);
        }
    }

    pub(crate) fn owned_get_rounds(&self, operation: OperationId) -> u8 {
        self.owned.as_ref().map_or(0, |owned| owned.resources.owned_get_rounds(operation))
    }

    /// Query rounds an owned operation may run: the maintenance operation (a lookup of the
    /// node's own ID) keeps three, any other GET gets six.
    pub(crate) fn owned_round_cap(&self, maintenance: bool) -> u8 {
        if maintenance {
            OWNED_MAINTENANCE_ROUNDS
        } else {
            OWNED_GET_ROUNDS
        }
    }

    /// How long a request may stay unanswered before the socket drops it (capped at 2 s).
    pub(crate) fn owned_request_timeout(&self) -> Duration {
        self.inflight_requests.request_timeout()
    }

    /// RPCs the owned operation may still admit; a query round visits at most this many
    /// candidates and leaves the rest for its next round instead of tripping the cap.
    pub(crate) fn owned_rpc_room(&self, operation: OperationId) -> usize {
        self.owned.as_ref().map_or(0, |owned| owned.resources.operation_rpc_room(operation))
    }

    pub(crate) fn admit_owned_get_round(
        &mut self,
        operation: OperationId,
    ) -> Result<u8, ResourceError> {
        self.owned
            .as_mut()
            .ok_or(ResourceError::NotOwnedProfile)?
            .resources
            .admit_owned_get_round(operation)
    }

    pub(crate) fn register_owned_put_deadline(
        &mut self,
        target: crate::Id,
        deadline: tokio::time::Instant,
    ) -> Result<(), ResourceError> {
        self.owned.as_mut().ok_or(ResourceError::RpcLimit)?
            .resources.register_owned_put_deadline(target, deadline)
    }

    pub(crate) fn retire_owned_put_deadline(&mut self, target: crate::Id) {
        if let Some(owned) = self.owned.as_mut() {
            owned.resources.retire_owned_put_deadline(target);
        }
    }

    pub(crate) fn request_owned(
        &mut self,
        address: SocketAddrV4,
        request: RequestSpecific,
        operation: OperationId,
    ) -> Result<u32, ResourceError> {
        let owned = self.owned.as_mut().ok_or(ResourceError::RpcLimit)?;
        if owned
            .resources
            .owned_deadline(operation)
            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            return Err(ResourceError::DeadlineExceeded);
        }
        if owned.transaction_exhausted {
            return Err(ResourceError::TransactionSpaceExhausted);
        }
        let put_deadline = match &request.request_type {
            crate::common::RequestTypeSpecific::Put(put) => {
                owned.resources.owned_put_deadline(*put.put_request_type.target())
            }
            _ => None,
        };
        if put_deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            return Err(ResourceError::DeadlineExceeded);
        }
        let operation_deadline = owned.resources.owned_deadline(operation);
        let deadline = match (operation_deadline, put_deadline) {
            (Some(operation), Some(put)) => Some(operation.min(put)),
            (Some(operation), None) => Some(operation),
            (None, put) => put,
        };
        let tid = self.inflight_requests.next_tid;
        owned.resources.admit_rpc(tid, operation, address)?;

        #[cfg(test)]
        if std::mem::replace(
            &mut self.owned.as_mut().expect("admitted owner").encode_failure,
            false,
        ) {
            self.owned
                .as_mut()
                .expect("admitted owner")
                .resources
                .rollback_rpc(tid);
            return Err(ResourceError::Encode);
        }

        let get_trace = match &request.request_type {
            crate::common::RequestTypeSpecific::GetValue(args)
                if self
                    .owned
                    .as_ref()
                    .is_some_and(|owned| owned.resources.wants_get_trace()) =>
            {
                Some((*args.target.as_bytes(), args.salt.clone()))
            }
            _ => None,
        };
        let message = self.request_message(tid, request);
        let bytes = match message.to_bytes() {
            Ok(bytes) => bytes,
            Err(_) => {
                self.owned
                    .as_mut()
                    .expect("admitted owner")
                    .resources
                    .rollback_rpc(tid);
                return Err(ResourceError::Encode);
            }
        };

        #[cfg(test)]
        if std::mem::replace(
            &mut self.owned.as_mut().expect("admitted owner").enqueue_failure,
            false,
        ) {
            self.owned
                .as_mut()
                .expect("admitted owner")
                .resources
                .rollback_rpc(tid);
            return Err(ResourceError::Enqueue);
        }

        if let Err(error) = self
            .owned
            .as_mut()
            .expect("admitted owner")
            .resources
            .enqueue(bytes.len())
        {
            self.owned
                .as_mut()
                .expect("admitted owner")
                .resources
                .rollback_rpc(tid);
            return Err(error);
        }
        let actual_tid = self.inflight_requests.add(address);
        if actual_tid != tid {
            let owned = self.owned.as_mut().expect("admitted owner");
            owned.resources.sent(bytes.len());
            owned.resources.rollback_rpc(tid);
            self.inflight_requests.remove(actual_tid);
            return Err(ResourceError::RpcLimit);
        }
        if tid == u32::MAX {
            self.owned
                .as_mut()
                .expect("admitted owner")
                .transaction_exhausted = true;
        }
        self.owned
            .as_mut()
            .expect("admitted owner")
            .outbox
            .push_back(OwnedPacket {
                bytes,
                to: address,
                tid: Some(tid),
                deadline,
            });
        if let Some((target, salt)) = get_trace {
            let owned = self.owned.as_mut().expect("admitted owner");
            owned.resources.trace_get(tid, operation, target, salt);
        }
        Ok(tid)
    }

    pub(crate) fn send_datagram_owned(
        &mut self,
        bytes: Vec<u8>,
        address: SocketAddrV4,
    ) -> Result<(), ResourceError> {
        let owned = self.owned.as_mut().ok_or(ResourceError::RpcLimit)?;
        owned.resources.enqueue(bytes.len())?;
        owned.outbox.push_back(OwnedPacket {
            bytes,
            to: address,
            tid: None,
            deadline: None,
        });
        Ok(())
    }

    pub(crate) fn response_owned(
        &mut self,
        address: SocketAddrV4,
        transaction_id: u32,
        response: ResponseSpecific,
    ) -> Result<(), ResourceError> {
        self.enqueue_owned_message(address, transaction_id, MessageType::Response(response))
    }

    pub(crate) fn error_owned(
        &mut self,
        address: SocketAddrV4,
        transaction_id: u32,
        error: ErrorSpecific,
    ) -> Result<(), ResourceError> {
        self.enqueue_owned_message(address, transaction_id, MessageType::Error(error))
    }

    fn enqueue_owned_message(
        &mut self,
        address: SocketAddrV4,
        transaction_id: u32,
        message_type: MessageType,
    ) -> Result<(), ResourceError> {
        let message = self.response_message(message_type, address, transaction_id);
        let bytes = message.to_bytes().map_err(|_| ResourceError::Encode)?;
        let owned = self.owned.as_mut().ok_or(ResourceError::RpcLimit)?;
        owned.resources.enqueue(bytes.len())?;
        owned.outbox.push_back(OwnedPacket {
            bytes,
            to: address,
            tid: None,
            deadline: None,
        });
        Ok(())
    }

    pub(crate) async fn flush_owned(&mut self) {
        loop {
            let Some(owned) = self.owned.as_mut() else {
                return;
            };
            let Some(index) = owned.next_due(tokio::time::Instant::now()) else {
                return;
            };
            let packet = &owned.outbox[index];
            let tid = packet.tid;
            let byte_len = packet.bytes.len();
            let destination = packet.to;

            let operation_deadline = tid
                .and_then(|tid| owned.resources.operation(tid))
                .and_then(|operation| owned.resources.owned_deadline(operation));
            let deadline = match (packet.deadline, operation_deadline) {
                (Some(packet), Some(operation)) => Some(packet.min(operation)),
                (Some(packet), None) => Some(packet),
                (None, operation) => operation,
            };

            #[cfg(test)]
            if owned.persistent_send_gate.is_some() {
                let released = {
                    let gate = owned
                        .persistent_send_gate
                        .as_mut()
                        .expect("persistent gate checked");
                    if gate.2.is_none() {
                        gate.2 = tid;
                    }
                    if let Some(entered) = gate.0.take() {
                        let _ = entered.send(());
                    }
                    loop {
                        tokio::select! {
                            released = &mut gate.1 => break released,
                            request = async {
                                match &mut owned.charge_probe {
                                    Some(probe) => probe.recv().await,
                                    None => std::future::pending().await,
                                }
                            } => {
                                let Some(reply) = request else {
                                    owned.charge_probe = None;
                                    continue;
                                };
                                let state = (owned.resources.datagram_count(), owned.resources.byte_count(), owned.resources.rpc_len(), self.inflight_requests.requests.len());
                                let _ = reply.send(state);
                            }
                        }
                    }
                };
                owned.persistent_send_gate = None;
                if released.is_err() {
                    return;
                }
            }

            #[cfg(test)]
            if let Some((entered, mut release)) = owned.send_gate.take() {
                let _ = entered.send(());
                loop {
                    tokio::select! {
                        released = &mut release => {
                            if released.is_err() { return; }
                            break;
                        }
                        request = async {
                            match &mut owned.charge_probe {
                                Some(probe) => probe.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            let Some(reply) = request else {
                                owned.charge_probe = None;
                                continue;
                            };
                            let state = (owned.resources.datagram_count(), owned.resources.byte_count(), owned.resources.rpc_len(), self.inflight_requests.requests.len());
                            let _ = reply.send(state);
                        }
                    }
                }
            }

            #[cfg(test)]
            let result = if std::mem::replace(&mut owned.send_failure, false) {
                Err(std::io::Error::other("injected owned send failure"))
            } else {
                self.io
                    .send_to_owned(&packet.bytes, destination.into(), deadline)
                    .await
            };
            #[cfg(not(test))]
            let result = self
                .io
                .send_to_owned(&packet.bytes, destination.into(), deadline)
                .await;

            let owned = self
                .owned
                .as_mut()
                .expect("owned socket remains enabled during flush");
            match result {
                Ok(()) => {
                    owned.outbox.remove(index);
                    owned.resources.sent(byte_len);
                    if let Some(tid) = tid {
                        owned.pacer.departed(tokio::time::Instant::now());
                        owned.resources.rpc_sent(tid);
                        if let Some(request) = self
                            .inflight_requests
                            .requests
                            .iter_mut()
                            .find(|request| request.tid == tid)
                        {
                            request.sent_at = Instant::now();
                        }
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::TimedOut && deadline.is_some() =>
                {
                    owned.outbox.remove(index);
                    owned.resources.sent(byte_len);
                    if let Some(tid) = tid {
                        self.inflight_requests.remove(tid);
                        owned.resources.rollback_rpc(tid);
                    }
                    continue;
                }
                Err(_) => {
                    let operation = tid.and_then(|tid| owned.resources.operation(tid));
                    owned.outbox.remove(index);
                    owned.resources.sent(byte_len);
                    if let Some(tid) = tid {
                        self.inflight_requests.remove(tid);
                        owned.resources.rollback_rpc(tid);
                    }
                    if let Some(operation) = operation {
                        if owned.operation_errors.len() < 8 || owned.operation_errors.contains_key(&operation) {
                            owned.operation_errors.insert(operation, ResourceError::Send);
                        } else {
                            owned.failure = Some(ResourceError::NotOwnedProfile);
                        }
                    } else {
                        owned.failure = Some(ResourceError::NotOwnedProfile);
                    }
                    return;
                }
            }
        }
    }

    /// Request-cancel an owned operation: one scan of the operation's transaction ids,
    /// a clear of the operation's error bookkeeping, and cancellation of those ids. It
    /// does NOT finish the diagnostic walk or retire the deadline, so the caller can
    /// buffer trace decisions on the still-open walk before finishing it explicitly.
    pub(crate) fn request_cancel_owned_operation(&mut self, operation: OperationId) {
        let tids = self.owned.as_ref().map_or_else(Vec::new, |owned| {
            owned.resources.cancel_operation(operation)
        });
        if let Some(owned) = self.owned.as_mut() {
            owned.operation_errors.remove(&operation);
            if owned.last_response.is_some_and(|(_, id)| id == operation) {
                owned.last_response = None;
            }
        }
        self.cancel_owned_transactions(&tids);
    }

    /// Cancel an operation and retire its deadline: the request-cancel above does the
    /// single scan-and-cancel, then the retirement finishes the walk (`Cancelled`) and
    /// drops the deadline. Use `request_cancel_owned_operation` when the caller must
    /// buffer trace decisions or finish the walk with a classified status first.
    pub(crate) fn cancel_owned_operation(&mut self, operation: OperationId) {
        self.request_cancel_owned_operation(operation);
        self.retire_owned_deadline(operation);
    }

    /// Remove queued datagrams and transaction records before dropping their leases.
    /// This method requires exclusive socket access, so it cannot race a live flush future.
    pub(crate) fn cancel_owned_transactions(&mut self, tids: &[u32]) {
        let Some(owned) = self.owned.as_mut() else {
            return;
        };
        let resources = &mut owned.resources;
        owned.outbox.retain(|packet| {
            if packet.tid.is_some_and(|tid| tids.contains(&tid)) {
                resources.sent(packet.bytes.len());
                false
            } else {
                true
            }
        });
        #[cfg(test)]
        if owned
            .persistent_send_gate
            .as_ref()
            .is_some_and(|gate| gate.2.is_some_and(|tid| tids.contains(&tid)))
        {
            owned.persistent_send_gate = None;
        }
        for &tid in tids {
            self.inflight_requests.forget(tid);
            resources.rollback_rpc(tid);
        }
    }

    pub(crate) fn expire_owned_requests(&mut self, timeout: Duration) {
        let Some(owned) = self.owned.as_mut() else {
            return;
        };
        for tid in owned.resources.expired(timeout) {
            self.inflight_requests.forget(tid);
            owned.resources.expire_rpc(tid);
            owned.pacer.observe(false);
        }
    }

    /// For the `Owned put wait` trace: of the requests `tids`, how many left and wait, how many
    /// still sit in the outbox, and how many requests the whole table holds.
    pub(crate) fn owned_request_state(&self, tids: &[u32]) -> (usize, usize, usize) {
        self.owned.as_ref().map_or((0, 0, 0), |owned| {
            let (inflight, queued) = owned.resources.request_state(tids);
            (inflight, queued, owned.resources.rpc_len())
        })
    }

    /// When the pacing releases the next queued request, if it holds one back now.
    pub(crate) fn owned_next_departure(&self) -> Option<tokio::time::Instant> {
        let owned = self.owned.as_ref()?;
        if owned.outbox.iter().all(|packet| packet.tid.is_none()) {
            return None;
        }
        owned.pacer.wait_until(tokio::time::Instant::now())
    }

    pub(crate) fn maintain_owned_requests(&mut self) {
        let timeout = self.inflight_requests.request_timeout();
        self.expire_owned_requests(timeout);
    }

    pub(crate) fn accept_owned_response(&mut self, tid: u32, from: SocketAddrV4) -> bool {
        self.maintain_owned_requests();
        let Some(operation) = self
            .owned
            .as_ref()
            .and_then(|owned| owned.resources.operation(tid))
        else {
            return false;
        };
        if self
            .owned_deadline(operation)
            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            return false;
        }
        if !self
            .owned
            .as_ref()
            .is_some_and(|owned| owned.resources.matches_response(tid, from))
        {
            return false;
        }
        if self.inflight_requests.remove(tid).is_none() {
            self.owned
                .as_mut()
                .expect("owned response owner retained")
                .resources
                .rollback_rpc(tid);
            return false;
        }
        let completed = self
            .owned
            .as_mut()
            .expect("owned response owner retained")
            .resources
            .complete_rpc(tid, from);
        debug_assert!(
            completed,
            "validated owned response remains admitted until completion"
        );
        let owned = self
            .owned
            .as_mut()
            .expect("owned response owner retained");
        owned.last_response = Some((tid, operation));
        owned.pacer.observe(true);
        true
    }

    pub(crate) fn owned_inflight(&self, tid: u32) -> bool {
        self.owned
            .as_ref()
            .is_some_and(|owned| owned.resources.operation(tid).is_some())
    }

    pub(crate) fn owned_response_operation(&self) -> Option<(u32, OperationId)> {
        self.owned.as_ref()?.last_response
    }

    pub(crate) fn owned_failure(&self) -> Option<ResourceError> {
        self.owned.as_ref()?.failure
    }

    pub(crate) fn take_owned_operation_errors(&mut self) -> Vec<(OperationId, ResourceError)> {
        self.owned.as_mut().map_or_else(Vec::new, |owned| owned.operation_errors.drain().collect())
    }

    pub(crate) fn take_owned_failure(&mut self) -> Option<ResourceError> {
        self.owned.as_mut()?.failure.take()
    }
}
