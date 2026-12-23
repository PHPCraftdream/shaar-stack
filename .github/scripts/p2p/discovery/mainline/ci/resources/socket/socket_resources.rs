// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::time::Duration;

use tokio::time::Instant;
use tracing::debug;

use crate::common::{RequestSpecific, RequestTypeSpecific};
use crate::resource::{OperationId, ResourceError};

pub(crate) fn is_remote_record_get(request: &RequestSpecific) -> bool {
    matches!(
        &request.request_type,
        RequestTypeSpecific::GetValue(args) if args.target != request.requester_id
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_deadline_can_be_extended_without_shortening_existing_deadlines() {
        let mut resources = SocketResources::default();
        let operation = OperationId::new(1);
        let start = tokio::time::Instant::now();
        let first = start + Duration::from_secs(10);
        let later = start + Duration::from_secs(45);
        resources.register_owned_deadline(operation, first).unwrap();
        resources.extend_owned_deadline(operation, later).unwrap();
        assert_eq!(resources.owned_deadline(operation), Some(later));
        resources.extend_owned_deadline(operation, first).unwrap();
        assert_eq!(resources.owned_deadline(operation), Some(later));
    }

    #[test]
    fn owned_put_deadline_index_is_bounded_and_reusable() {
        let mut resources = SocketResources::default();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let targets: Vec<_> = (0..8u8).map(|value| crate::Id::from([value; 20])).collect();
        for target in targets.iter().copied() {
            resources
                .register_owned_put_deadline(target, deadline)
                .unwrap();
        }
        let ninth = crate::Id::from([8; 20]);
        assert_eq!(
            resources.register_owned_put_deadline(ninth, deadline),
            Err(ResourceError::OperationLimit)
        );
        assert_eq!(resources.owned_put_deadline(ninth), None);
        resources.retire_owned_put_deadline(targets[0]);
        resources
            .register_owned_put_deadline(ninth, deadline)
            .unwrap();
        assert_eq!(resources.owned_put_deadline(ninth), Some(deadline));
    }
}

/// Most in-flight RPCs one owned operation may hold; a query round must stay within it.
pub(crate) const OPERATION_RPC_CAP: usize = 16;

/// Most query rounds one owned GET operation may run (leaf FIX-3d; three before it). A round
/// asks at most `OPERATION_RPC_CAP` nodes, so this bounds the requests of one operation.
pub(crate) const OWNED_GET_ROUNDS: u8 = 6;

/// Rounds of the maintenance operation (the node's own-address self-lookup). Its window is
/// bound to 10 s and publication waits for it, so six slow rounds do not fit (leaf FIX-3f).
pub(crate) const OWNED_MAINTENANCE_ROUNDS: u8 = 3;

/// How a request that left was resolved, as the `Owned pace outcome` trace prints it
/// (leaf PACE-3a).
const OUTCOME_ANSWERED: u8 = 0;
const OUTCOME_EXPIRED: u8 = 1;
/// Released with neither an answer nor an expiry: cancelled with its operation or forgotten.
const OUTCOME_DROPPED: u8 = 2;

#[derive(Debug)]
struct RpcOwner {
    operation: OperationId,
    to: SocketAddrV4,
    queued: bool,
    sent_at: Option<Instant>,
    record_get: bool,
    /// Departure index on this socket (0, 1, 2, ... in the order requests left).
    sent_index: Option<u64>,
}

#[derive(Debug, Default)]
pub(crate) struct SocketResources {
    /// Requests that have left so far.
    departures: u64,
    rpc: HashMap<u32, RpcOwner>,
    per_operation: HashMap<OperationId, usize>,
    /// Deadline, admitted GET rounds and answered requests (wrapping) of each operation.
    deadlines: HashMap<OperationId, (tokio::time::Instant, u8, u8)>,
    put_deadlines: HashMap<crate::Id, tokio::time::Instant>,
    /// GET requests of owned walks for the overlap diagnostic; `None` unless it is on.
    walks: Option<Box<crate::resource::WalkTracker>>,
    next_operation: u64,
    datagrams: usize,
    bytes: usize,
    /// The `Owned pace outcome` lines as printed. A case reads this log instead of capturing the
    /// trace: the interest cache of `tracing` is process-wide, so a case that captured with a
    /// thread-local subscriber lost its events whenever a parallel case without one hit the same
    /// callsite first.
    #[cfg(test)]
    outcome_log: Vec<String>,
}

impl SocketResources {
    /// The outcome lines printed since the last call, sorted (requests resolved together have no
    /// order).
    #[cfg(test)]
    pub(crate) fn take_outcome_log(&mut self) -> Vec<String> {
        let mut lines = std::mem::take(&mut self.outcome_log);
        lines.sort();
        lines
    }

    pub(crate) fn register_owned_deadline(
        &mut self,
        operation: OperationId,
        deadline: tokio::time::Instant,
    ) -> Result<(), ResourceError> {
        if let Some(existing) = self.deadlines.get_mut(&operation) {
            existing.0 = existing.0.min(deadline);
            return Ok(());
        }
        if self.deadlines.len() >= 8 {
            return Err(ResourceError::OperationLimit);
        }
        self.deadlines.insert(operation, (deadline, 0, 0));
        Ok(())
    }

    pub(crate) fn register_owned_put_deadline(
        &mut self,
        target: crate::Id,
        deadline: tokio::time::Instant,
    ) -> Result<(), ResourceError> {
        if self.put_deadlines.contains_key(&target) {
            return Err(ResourceError::OperationLimit);
        }
        if self.put_deadlines.len() >= 8 {
            return Err(ResourceError::OperationLimit);
        }
        self.put_deadlines.insert(target, deadline);
        Ok(())
    }

    pub(crate) fn owned_put_deadline(&self, target: crate::Id) -> Option<tokio::time::Instant> {
        self.put_deadlines.get(&target).copied()
    }

    pub(crate) fn retire_owned_put_deadline(&mut self, target: crate::Id) {
        self.put_deadlines.remove(&target);
    }

    pub(crate) fn extend_owned_deadline(
        &mut self,
        operation: OperationId,
        deadline: tokio::time::Instant,
    ) -> Result<(), ResourceError> {
        let Some((current, ..)) = self.deadlines.get_mut(&operation) else {
            return Err(ResourceError::DeadlineExceeded);
        };
        *current = (*current).max(deadline);
        Ok(())
    }

    pub(crate) fn owned_deadline(&self, operation: OperationId) -> Option<tokio::time::Instant> {
        self.deadlines
            .get(&operation)
            .map(|(deadline, ..)| *deadline)
    }

    pub(crate) fn owned_get_rounds(&self, operation: OperationId) -> u8 {
        self.deadlines
            .get(&operation)
            .map(|(_, rounds, _)| *rounds)
            .unwrap_or(0)
    }

    pub(crate) fn owned_get_answers(&self, operation: OperationId) -> u8 {
        self.deadlines
            .get(&operation)
            .map_or(0, |(.., answers)| *answers)
    }

    pub(crate) fn admit_owned_get_round(
        &mut self,
        operation: OperationId,
    ) -> Result<u8, ResourceError> {
        let Some((_, rounds, _)) = self.deadlines.get_mut(&operation) else {
            return Err(ResourceError::DeadlineExceeded);
        };
        if *rounds >= OWNED_GET_ROUNDS {
            return Err(ResourceError::DeadlineExceeded);
        }
        *rounds += 1;
        Ok(*rounds)
    }

    pub(crate) fn retire_owned_deadline(&mut self, operation: OperationId) {
        self.finish_owned_walk(operation, crate::resource::Status::Cancelled, false, 0);
        self.deadlines.remove(&operation);
    }

    /// Whether a queued GET request should be handed to `trace_get`: a tracker exists, or the
    /// diagnostic is on and the first one creates it.
    pub(crate) fn wants_get_trace(&self) -> bool {
        self.walks.is_some() || crate::resource::overlap_enabled()
    }

    /// A GET request was queued; the overlap diagnostic follows it when it is on. The stored
    /// round count of the operation is 1-based, so the first admitted batch is round 0.
    pub(crate) fn trace_get(
        &mut self,
        tid: u32,
        operation: OperationId,
        target: [u8; 20],
        salt: Option<Box<[u8]>>,
    ) {
        let round = self.owned_get_rounds(operation).saturating_sub(1);
        if self.walks.is_none() {
            self.walks = crate::resource::WalkTracker::enabled().map(Box::new);
        }
        if let Some(walks) = self.walks.as_mut() {
            walks.admit(tid, operation.value(), target, salt, round);
        }
    }

    /// The class of the reply to a GET request that the socket just released as answered.
    pub(crate) fn classify_reply(&mut self, message: &crate::common::Message) {
        if let Some(walks) = self.walks.as_mut() {
            walks.classify(message);
        }
    }

    #[cfg(test)]
    pub(crate) fn install_walk_tracker(&mut self, tracker: crate::resource::WalkTracker) {
        self.walks = Some(Box::new(tracker));
    }

    /// `(pending GETs, open walks)` of the tracker; `None` while no tracker exists.
    #[cfg(test)]
    pub(crate) fn walk_counts(&self) -> Option<(usize, usize)> {
        self.walks
            .as_ref()
            .map(|walks| (walks.pending_gets(), walks.open_walks()))
    }

    /// Suppression counter of the installed fixture tracker; `None` while no tracker
    /// exists (finding 9).
    #[cfg(test)]
    pub(crate) fn walk_suppressed(&self) -> Option<u32> {
        self.walks.as_ref().map(|walks| walks.suppressed_count())
    }

    /// Buffers one keyed re-seed decision of the walk of `operation`. Without a
    /// tracker the mode is trackerless: the keyed line itself is dropped (finding 8)
    /// and only the process suppression counter is bumped (finding 9). A per-socket
    /// tracked mode is itself a tracker, so it is already covered.
    pub(crate) fn trace_reseed(
        &mut self,
        operation: OperationId,
        decision: crate::resource::ReseedDecision,
        reason: crate::resource::ReseedReason,
        round: u8,
        initial_shortlist: u16,
        table_size: u16,
    ) {
        if let Some(walks) = self.walks.as_mut() {
            walks.trace_reseed(
                operation.value(),
                decision,
                reason,
                round,
                initial_shortlist,
                table_size,
            );
        } else {
            crate::resource::note_reseed_suppressed();
        }
    }

    /// Ends the diagnostic walk of `operation`, if one is active.
    pub(crate) fn finish_owned_walk(
        &mut self,
        operation: OperationId,
        status: crate::resource::Status,
        completed: bool,
        items: usize,
    ) {
        if let Some(walks) = self.walks.as_mut() {
            walks.finish(operation.value(), status, completed, items);
        }
    }

    pub(crate) fn finish_all_walks(&mut self, status: crate::resource::Status) {
        if let Some(walks) = self.walks.as_mut() {
            walks.finish_all(status);
        }
    }

    pub(crate) fn allocate_operation(&mut self) -> Result<OperationId, ResourceError> {
        let value = self.next_operation;
        self.next_operation = self
            .next_operation
            .checked_add(1)
            .ok_or(ResourceError::RpcLimit)?;
        Ok(OperationId::new(value))
    }

    pub(crate) fn admit_rpc(
        &mut self,
        tid: u32,
        operation: OperationId,
        to: SocketAddrV4,
    ) -> Result<(), ResourceError> {
        self.admit_rpc_classified(tid, operation, to, false)
    }

    pub(crate) fn admit_rpc_classified(
        &mut self,
        tid: u32,
        operation: OperationId,
        to: SocketAddrV4,
        record_get: bool,
    ) -> Result<(), ResourceError> {
        if self.rpc.contains_key(&tid) {
            return Err(ResourceError::RpcLimit);
        }
        let operation_count = self.per_operation.get(&operation).copied().unwrap_or(0);
        if self.rpc.len() >= 128 || operation_count >= OPERATION_RPC_CAP {
            return Err(ResourceError::RpcLimit);
        }

        self.rpc.insert(
            tid,
            RpcOwner {
                operation,
                to,
                queued: true,
                sent_at: None,
                record_get,
                sent_index: None,
            },
        );
        *self.per_operation.entry(operation).or_default() += 1;
        Ok(())
    }

    pub(crate) fn rpc_sent(&mut self, tid: u32) -> bool {
        let Some(owner) = self.rpc.get_mut(&tid) else {
            return false;
        };
        owner.queued = false;
        owner.sent_at = Some(Instant::now());
        owner.sent_index = Some(self.departures);
        let (to, index) = (owner.to, self.departures);
        self.departures += 1;
        if let Some(walks) = self.walks.as_mut() {
            walks.sent(tid, to, index);
        }
        true
    }

    pub(crate) fn matches_response(&self, tid: u32, from: SocketAddrV4) -> bool {
        self.rpc
            .get(&tid)
            .is_some_and(|owner| !owner.queued && owner.to == from)
    }

    pub(crate) fn complete_rpc(&mut self, tid: u32, from: SocketAddrV4) -> bool {
        if !self.matches_response(tid, from) {
            return false;
        }
        self.release_rpc(tid, OUTCOME_ANSWERED)
    }

    pub(crate) fn rollback_rpc(&mut self, tid: u32) -> bool {
        self.release_rpc(tid, OUTCOME_DROPPED)
    }

    /// Releases a request whose timeout ran out.
    pub(crate) fn expire_rpc(&mut self, tid: u32) -> bool {
        self.release_rpc(tid, OUTCOME_EXPIRED)
    }

    /// The single place where a request leaves the table; a request that had left prints how it
    /// was resolved, one line per request.
    fn release_rpc(&mut self, tid: u32, outcome: u8) -> bool {
        let Some(owner) = self.rpc.remove(&tid) else {
            return false;
        };
        if outcome == OUTCOME_ANSWERED {
            if let Some((.., answers)) = self.deadlines.get_mut(&owner.operation) {
                *answers = answers.wrapping_add(1);
            }
        }
        if let Some(sent) = owner.sent_index {
            debug!(sent = ?sent, kind = ?outcome, "Owned pace outcome");
            #[cfg(test)]
            self.outcome_log.push(format!("sent={sent} kind={outcome}"));
        }
        if let Some(walks) = self.walks.as_mut() {
            let outcome = match outcome {
                OUTCOME_ANSWERED => crate::resource::Outcome::Answered,
                OUTCOME_EXPIRED => crate::resource::Outcome::Expired,
                _ => crate::resource::Outcome::Dropped,
            };
            walks.released(tid, owner.sent_index, outcome);
        }
        if let Some(count) = self.per_operation.get_mut(&owner.operation) {
            *count -= 1;
            if *count == 0 {
                self.per_operation.remove(&owner.operation);
            }
        }
        true
    }

    pub(crate) fn expired(&self, timeout: Duration) -> Vec<u32> {
        self.expired_classified(timeout, timeout)
    }

    pub(crate) fn expired_classified(
        &self,
        timeout: Duration,
        record_get_timeout: Duration,
    ) -> Vec<u32> {
        let now = Instant::now();
        self.rpc
            .iter()
            .filter_map(|(&tid, owner)| {
                let timeout = if owner.record_get {
                    record_get_timeout
                } else {
                    timeout
                };
                (!owner.queued
                    && owner
                        .sent_at
                        .is_some_and(|sent_at| now.duration_since(sent_at) >= timeout))
                .then_some(tid)
            })
            .collect()
    }

    pub(crate) fn next_request_expiry(
        &self,
        timeout: Duration,
        record_get_timeout: Duration,
    ) -> Option<Instant> {
        self.rpc
            .values()
            .filter_map(|owner| {
                if owner.queued {
                    return None;
                }
                let timeout = if owner.record_get {
                    record_get_timeout
                } else {
                    timeout
                };
                owner
                    .sent_at
                    .and_then(|sent_at| sent_at.checked_add(timeout))
            })
            .min()
    }

    #[cfg(test)]
    pub(crate) fn set_sent_age(&mut self, tid: u32, age: Duration) {
        if let Some(owner) = self.rpc.get_mut(&tid) {
            owner.sent_at = Instant::now().checked_sub(age);
        }
    }

    /// Of the requests `tids`: how many left and wait for an answer, and how many still sit in
    /// the outbox. Unknown ids count nowhere.
    pub(crate) fn request_state(&self, tids: &[u32]) -> (usize, usize) {
        tids.iter()
            .filter_map(|tid| self.rpc.get(tid))
            .fold((0, 0), |(inflight, queued), owner| {
                if owner.queued {
                    (inflight, queued + 1)
                } else {
                    (inflight + 1, queued)
                }
            })
    }

    pub(crate) fn operation(&self, tid: u32) -> Option<OperationId> {
        self.rpc.get(&tid).map(|owner| owner.operation)
    }

    pub(crate) fn cancel_operation(&self, operation: OperationId) -> Vec<u32> {
        self.rpc
            .iter()
            .filter_map(|(&tid, owner)| (owner.operation == operation).then_some(tid))
            .collect()
    }

    pub(crate) fn enqueue(&mut self, bytes: usize) -> Result<(), ResourceError> {
        if bytes > 2048 {
            return Err(ResourceError::DatagramTooLarge);
        }
        if self.datagrams >= 128 {
            return Err(ResourceError::OutboxFull);
        }
        let total_bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or(ResourceError::OutboxFull)?;
        self.datagrams += 1;
        self.bytes = total_bytes;
        Ok(())
    }

    pub(crate) fn sent(&mut self, bytes: usize) {
        self.datagrams = self
            .datagrams
            .checked_sub(1)
            .expect("outbox datagram charge invariant");
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .expect("outbox byte charge invariant");
    }

    pub(crate) fn datagram_count(&self) -> usize {
        self.datagrams
    }

    pub(crate) fn byte_count(&self) -> usize {
        self.bytes
    }

    pub(crate) fn rpc_len(&self) -> usize {
        self.rpc.len()
    }

    pub(crate) fn operation_rpc_len(&self, operation: OperationId) -> usize {
        self.per_operation.get(&operation).copied().unwrap_or(0)
    }

    /// RPCs the operation may still admit before it reaches its own cap.
    pub(crate) fn operation_rpc_room(&self, operation: OperationId) -> usize {
        OPERATION_RPC_CAP.saturating_sub(self.operation_rpc_len(operation))
    }

    #[cfg(test)]
    pub(crate) fn outbox_len(&self) -> usize {
        self.datagrams
    }
}

impl super::KrpcSocket {
    /// Requests of `operation` answered so far (wrapping).
    pub(crate) fn owned_get_answers(&self, operation: OperationId) -> u8 {
        self.owned
            .as_ref()
            .map_or(0, |owned| owned.resources.owned_get_answers(operation))
    }

    /// How long `request` may stay unanswered before the socket drops it: the RTT-derived timeout
    /// (capped at 2 s), raised to the owned record GET floor for a remote record GET.
    pub(crate) fn owned_request_timeout(
        &self,
        request: &crate::common::RequestSpecific,
    ) -> Duration {
        let timeout = self.inflight_requests.request_timeout();
        if is_remote_record_get(request) {
            timeout.max(super::MIN_OWNED_GET_TIMEOUT)
        } else {
            timeout
        }
    }

    pub(crate) fn expire_owned_requests(&mut self, timeout: Duration) {
        self.expire_owned_requests_with_timeouts(timeout, timeout);
    }

    fn expire_owned_requests_with_timeouts(
        &mut self,
        timeout: Duration,
        record_get_timeout: Duration,
    ) {
        if self.owned.is_none() {
            return;
        }
        let expired = self.owned.as_ref().map_or_else(Vec::new, |owned| {
            if timeout == record_get_timeout {
                owned.resources.expired(timeout)
            } else {
                owned
                    .resources
                    .expired_classified(timeout, record_get_timeout)
            }
        });
        for tid in expired {
            self.inflight_requests.forget(tid);
            if let Some(owned) = self.owned.as_mut() {
                owned.resources.expire_rpc(tid);
                owned.pacer.observe(false);
            }
        }
    }

    pub(crate) fn maintain_owned_requests(&mut self) {
        let timeout = self.inflight_requests.request_timeout();
        self.expire_owned_requests_with_timeouts(
            timeout,
            timeout.max(super::MIN_OWNED_GET_TIMEOUT),
        );
    }

    pub(crate) fn owned_next_request_expiry(&self) -> Option<Instant> {
        let owned = self.owned.as_ref()?;
        let timeout = self.inflight_requests.request_timeout();
        owned
            .resources
            .next_request_expiry(timeout, timeout.max(super::MIN_OWNED_GET_TIMEOUT))
    }

    /// Buffers one keyed re-seed decision of the walk of `operation`.
    pub(crate) fn trace_owned_reseed(
        &mut self,
        operation: OperationId,
        decision: crate::resource::ReseedDecision,
        reason: crate::resource::ReseedReason,
        round: u8,
        initial_shortlist: u16,
        table_size: u16,
    ) {
        if let Some(owned) = self.owned.as_mut() {
            owned.resources.trace_reseed(
                operation,
                decision,
                reason,
                round,
                initial_shortlist,
                table_size,
            );
        }
    }

    /// Ends the diagnostic walk of `operation` after its requests were released.
    pub(crate) fn finish_owned_walk(
        &mut self,
        operation: OperationId,
        status: crate::resource::Status,
        completed: bool,
        items: usize,
    ) {
        if let Some(owned) = self.owned.as_mut() {
            owned
                .resources
                .finish_owned_walk(operation, status, completed, items);
        }
    }

    pub(crate) fn finish_all_owned_walks(&mut self, status: crate::resource::Status) {
        if let Some(owned) = self.owned.as_mut() {
            owned.resources.finish_all_walks(status);
        }
    }

    /// Puts the class of an incoming reply on the diagnostic departure it answered.
    pub(crate) fn classify_owned_reply(&mut self, message: &crate::common::Message) {
        if let Some(owned) = self.owned.as_mut() {
            owned.resources.classify_reply(message);
        }
    }
}
