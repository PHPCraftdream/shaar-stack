// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Leaf LOOKUP-SILENT-ROUND: a round of a record GET in which no request was answered does
//! not use up the round budget; the same nodes are asked again, at most
//! `MAX_SILENT_REPEATS` times per walk. After that a silent round is an ordinary round.
//! Publication walks, maintenance and a walk that holds an item are not repeated, nor is a
//! round whose repeat leaves no time for the remaining rounds before the deadline: a walk
//! that finds nothing is to end as completed (a miss), not as expired. A walk sends at most (6 rounds + 2 repeats) x 16 = 128
//! GET requests. A steady walk (leaf LOOKUP-NO-ROUNDS) is repeated by the same rule, at most
//! `PLACES` nodes at once.

use std::net::SocketAddrV4;
use std::time::Duration;

use tracing::debug;

use super::IterativeQuery;
use super::steady_walk::PLACES;
use crate::actor::socket::KrpcSocket;
use crate::common::RequestTypeSpecific;
use crate::resource::OperationId;

const MAX_SILENT_REPEATS: u8 = 2;
/// The longest jitter before a round.
const MAX_ROUND_JITTER: Duration = Duration::from_millis(200);
/// The in-flight cap of one operation, so no round asks more nodes.
const MAX_ASKED: usize = 16;

#[derive(Debug, Default)]
pub(super) struct SilentRounds {
    /// Nodes asked in the current round.
    asked: Vec<SocketAddrV4>,
    /// Answer count of the operation when the current round started.
    mark: u8,
    repeats: u8,
    /// Sticky: a PUT rode this walk.
    pub(super) publication: bool,
}

impl SilentRounds {
    pub(super) fn begin(&mut self, answers: u8) {
        self.asked.clear();
        self.mark = answers;
    }

    pub(super) fn sent(&mut self, address: SocketAddrV4) {
        if self.asked.len() < MAX_ASKED {
            self.asked.push(address);
        }
    }
}

impl IterativeQuery {
    pub(crate) fn set_owned_publication(&mut self, publication: bool) {
        self.silent.publication |= publication;
    }

    /// Whether the current round drew no reply so far and is to be asked again.
    pub(super) fn owned_repeat_due(&self, socket: &KrpcSocket, now: tokio::time::Instant) -> bool {
        let Some(operation) = self.operation else {
            return false;
        };
        let record_get = matches!(self.request.request_type, RequestTypeSpecific::GetValue(_))
            && self.request.requester_id != self.target();
        record_get
            && self.responses.is_empty()
            && !self.silent.publication
            && self.silent.repeats < MAX_SILENT_REPEATS
            && !self.silent.asked.is_empty()
            && socket.owned_get_answers(operation) == self.silent.mark
            && self.owned_repeat_fits(socket, operation, now)
    }

    /// The repeat and every round still left, each at its full jitter and request timeout,
    /// end before the operation deadline.
    fn owned_repeat_fits(
        &self,
        socket: &KrpcSocket,
        operation: OperationId,
        now: tokio::time::Instant,
    ) -> bool {
        let left = self
            .owned_effective_round_cap(socket)
            .saturating_sub(self.owned_rounds);
        let round = socket.owned_request_timeout(&self.request) + MAX_ROUND_JITTER;
        socket
            .owned_deadline(operation)
            .is_some_and(|deadline| now + round * (u32::from(left) + 1) <= deadline)
    }

    /// Called with no request in flight. Returns `true` when the silent round rule takes this
    /// visit: it waits for the jitter or asks the same nodes again.
    pub(super) fn visit_silent_round(
        &mut self,
        socket: &mut KrpcSocket,
        now: tokio::time::Instant,
    ) -> bool {
        let Some(operation) = self.operation else {
            return false;
        };
        if !self.owned_repeat_due(socket, now) {
            return false;
        }
        if self.owned_next_round.is_none() {
            let cap: u8 = if self.owned_rounds == 1 { 100 } else { 200 };
            let jitter = self.sample_owned_jitter(cap);
            self.owned_next_round = Some(now + std::time::Duration::from_millis(u64::from(jitter)));
        }
        if self.owned_next_round.is_some_and(|due| now < due) {
            return true;
        }
        self.owned_next_round = None;
        self.silent.repeats += 1;
        self.silent.mark = socket.owned_get_answers(operation);
        // A silent steady walk has asked start nodes only: depth 0.
        let steady = self.owned_steady();
        let (round, width) = if steady {
            (0, PLACES)
        } else {
            (self.owned_rounds, MAX_ASKED)
        };
        debug!(round = ?round, candidates = ?self.silent.asked.len().min(width), room = ?socket.owned_rpc_room(operation), timeout_ms = ?socket.owned_request_timeout(&self.request).as_millis(), "Owned GET repeat");
        // These nodes stay in the visited set: they are asked again here and nowhere else.
        self.inflight_requests.clear();
        if steady {
            socket.set_owned_trace_round(Some(0));
        }
        for &address in self.silent.asked.iter().take(width) {
            match socket.request_owned(address, self.request.clone(), operation) {
                Ok(tid) => self.inflight_requests.push(tid),
                Err(error) => {
                    self.owner_error = Some(error);
                    break;
                }
            }
        }
        socket.set_owned_trace_round(None);
        true
    }
}
