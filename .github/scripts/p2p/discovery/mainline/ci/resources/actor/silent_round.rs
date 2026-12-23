// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Leaf LOOKUP-SILENT-ROUND: a round of a record GET in which no request was answered does
//! not use up the round budget; the same nodes are asked again, at most
//! `MAX_SILENT_REPEATS` times per walk, and the next silent round ends the walk. Publication
//! walks, maintenance, and a walk that already holds a fresh item are not repeated. A walk
//! sends at most (6 rounds + 2 repeats) x 16 = 128 GET requests.

use std::net::SocketAddrV4;

use tracing::debug;

use super::IterativeQuery;
use crate::actor::socket::KrpcSocket;
use crate::common::RequestTypeSpecific;

const MAX_SILENT_REPEATS: u8 = 2;
/// The in-flight cap of one operation, so no round asks more nodes.
const MAX_ASKED: usize = 16;

#[derive(Debug, Default)]
pub(super) struct SilentRounds {
    /// Nodes asked in the current round.
    asked: Vec<SocketAddrV4>,
    /// Answer count of the operation when the current round started.
    mark: u8,
    repeats: u8,
    ended: bool,
    /// Sticky: a PUT rode this walk.
    publication: bool,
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

    /// Whether a silent round after the last repeat has ended the walk.
    pub(crate) fn owned_silent_ended(&self) -> bool {
        self.silent.ended
    }

    /// Whether the current round has drawn no reply so far and this walk judges that.
    pub(super) fn owned_round_silent(&self, socket: &KrpcSocket) -> bool {
        let Some(operation) = self.operation else {
            return false;
        };
        let record_get = matches!(self.request.request_type, RequestTypeSpecific::GetValue(_))
            && self.request.requester_id != self.target();
        let found = self.owned_fresh_hint.is_some() && self.first_fresh_round.is_some();
        record_get
            && !found
            && !self.silent.publication
            && !self.silent.ended
            && !self.silent.asked.is_empty()
            && socket.owned_get_answers(operation) == self.silent.mark
    }

    /// Called with no request in flight. Returns `true` when the silent round rule takes this
    /// visit: it waits for the jitter, asks the same nodes again, or ends the walk.
    pub(super) fn visit_silent_round(
        &mut self,
        socket: &mut KrpcSocket,
        now: tokio::time::Instant,
    ) -> bool {
        if self.silent.ended {
            return true;
        }
        let Some(operation) = self.operation else {
            return false;
        };
        if !self.owned_round_silent(socket) {
            return false;
        }
        if self.silent.repeats >= MAX_SILENT_REPEATS {
            self.silent.ended = true;
            self.owned_next_round = None;
            return true;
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
        debug!(round = ?self.owned_rounds, candidates = ?self.silent.asked.len(), room = ?socket.owned_rpc_room(operation), timeout_ms = ?socket.owned_request_timeout(&self.request).as_millis(), "Owned GET round");
        // These nodes stay in the visited set: they are asked again here and nowhere else.
        self.inflight_requests.clear();
        for &address in &self.silent.asked {
            match socket.request_owned(address, self.request.clone(), operation) {
                Ok(tid) => self.inflight_requests.push(tid),
                Err(error) => {
                    self.owner_error = Some(error);
                    break;
                }
            }
        }
        true
    }
}
