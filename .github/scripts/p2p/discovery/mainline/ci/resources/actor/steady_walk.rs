// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Leaf LOOKUP-NO-ROUNDS: a record GET of the resolver that holds no item does not wait for
//! whole rounds. It asks the closest known, not yet asked node whenever one of `PLACES` places
//! is free; a request unanswered for `PLACE_HOLD` gives its place back and is still listened to
//! until its own time-out. It is done when nothing is in flight and none of the 20 closest
//! known nodes is unasked, or once `MAX_REQUESTS` were sent.
//!
//! The rule holds while the walk carries the resolver's hint, holds no item and is shared with
//! no publication. All three can only be lost, never regained; from then on the walk follows
//! the round rules from its current state, and the visited set keeps any node from being asked
//! twice. The round counter of the operation is charged one round per `REQUESTS_PER_ROUND`
//! requests, so such a walk keeps the bound of six rounds.

use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::time::Duration;

use tokio::time::Instant;
use tracing::debug;

use super::IterativeQuery;
use crate::actor::socket::KrpcSocket;
use crate::common::{Node, RequestTypeSpecific};
use crate::resource::{OperationId, ResourceError};

/// Requests that hold a place at once.
pub(super) const PLACES: usize = 12;
/// An unanswered request gives its place back this long after it left.
const PLACE_HOLD: Duration = Duration::from_secs(1);
/// Requests one walk sends under this rule: as many as six rounds of 16.
const MAX_REQUESTS: u8 = 96;
/// Requests charged to one round of the operation.
const REQUESTS_PER_ROUND: u8 = 16;
/// Most nodes whose depth is kept; the depth only labels traces.
const MAX_DEPTHS: usize = 1024;

#[derive(Debug, Default)]
pub(super) struct SteadyWalk {
    /// Requests sent under this rule.
    sent: u8,
    /// The instant of the last visit under this rule.
    visited_at: Option<Instant>,
    /// Depth of each node named by an answer; a start node is absent and has depth 0.
    depth: HashMap<SocketAddrV4, u8>,
    /// The greatest depth asked so far.
    deepest: Option<u8>,
}

impl IterativeQuery {
    /// Whether the rule of this module governs the walk now.
    pub(super) fn owned_steady(&self) -> bool {
        self.operation.is_some()
            && matches!(self.request.request_type, RequestTypeSpecific::GetValue(_))
            && self.request.requester_id != self.target()
            && self.responses.is_empty()
            && !self.silent.publication
            && self
                .owned_fresh_hint
                .as_ref()
                .is_some_and(|hint| hint.hands_over_early())
    }

    /// Records the depth of the nodes that the answer of `from` names; call it before they
    /// become candidates.
    pub(crate) fn owned_note_named(&mut self, from: SocketAddrV4, nodes: &[Node]) {
        if !self.owned_steady() {
            return;
        }
        let depth = self
            .steady
            .depth
            .get(&from)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        for node in nodes {
            if self.steady.depth.len() >= MAX_DEPTHS {
                break;
            }
            let address = node.address();
            if self.owned_table_candidate_eligible(&address) {
                self.steady.depth.entry(address).or_insert(depth);
            }
        }
    }

    /// Whether a request of this walk still awaits its answer.
    pub(crate) fn owned_in_flight(&self, socket: &KrpcSocket) -> bool {
        self.inflight_requests.iter().any(|tid| socket.inflight(tid))
    }

    /// Whether a steady walk may still ask a node it knows.
    pub(super) fn steady_has_work(&self) -> bool {
        self.owned_steady()
            && self.steady.sent < MAX_REQUESTS
            && !self.closest_candidates().is_empty()
    }

    /// Whether a steady walk may not send now; `false` for any other walk.
    pub(super) fn steady_full(&self, socket: &KrpcSocket) -> bool {
        let Some(operation) = self.operation else {
            return false;
        };
        if !self.owned_steady() {
            return false;
        }
        let now = Instant::now();
        let held = self
            .inflight_requests
            .iter()
            .filter(|&&tid| {
                socket.inflight(&tid)
                    && socket
                        .owned_request_sent_at(tid)
                        .is_none_or(|at| now < at + PLACE_HOLD)
            })
            .count();
        self.steady.sent >= MAX_REQUESTS
            || socket.owned_rpc_room(operation) == 0
            || held >= PLACES
    }

    /// When a place comes back that an unasked node waits for.
    pub(crate) fn owned_place_due(&self, socket: &KrpcSocket) -> Option<Instant> {
        let visited_at = self.steady.visited_at?;
        if !self.steady_has_work() {
            return None;
        }
        self.inflight_requests
            .iter()
            .filter(|&&tid| socket.inflight(&tid))
            .filter_map(|&tid| socket.owned_request_sent_at(tid)?.checked_add(PLACE_HOLD))
            .filter(|due| *due > visited_at)
            .min()
    }

    /// Takes the whole visit of a steady walk; `false` for any other walk. With nothing left
    /// to ask and nothing in flight, the repeat of a silent walk may run.
    pub(super) fn visit_steady(&mut self, socket: &mut KrpcSocket, now: Instant) -> bool {
        if !self.owned_steady() {
            return false;
        }
        self.steady.visited_at = Some(now);
        if !self.steady_has_work() {
            if !self.owned_in_flight(socket) {
                self.visit_silent_round(socket, now);
            }
            return true;
        }
        self.owned_next_round = None;
        for address in self.closest_candidates() {
            if self.owner_error.is_some() || self.steady_full(socket) {
                break;
            }
            self.visit(socket, address);
        }
        true
    }

    /// Sends one request of the walk, charging a steady walk for it.
    pub(super) fn request_walk(
        &mut self,
        socket: &mut KrpcSocket,
        address: SocketAddrV4,
        operation: OperationId,
    ) -> Result<u32, ResourceError> {
        if !self.owned_steady() {
            return socket.request_owned(address, self.request.clone(), operation);
        }
        let charged = u16::from(socket.owned_get_rounds(operation));
        if u16::from(self.steady.sent) >= charged * u16::from(REQUESTS_PER_ROUND) {
            self.owned_rounds = socket.admit_owned_get_round(operation)?;
        }
        let depth = self.steady.depth.get(&address).copied().unwrap_or(0);
        socket.set_owned_trace_round(Some(depth));
        let sent = socket.request_owned(address, self.request.clone(), operation);
        socket.set_owned_trace_round(None);
        let tid = sent?;
        self.steady.sent += 1;
        if self.steady.deepest.is_none_or(|deepest| depth > deepest) {
            self.steady.deepest = Some(depth);
            debug!(round = ?depth, candidates = ?self.closest_candidates().len(), room = ?socket.owned_rpc_room(operation), timeout_ms = ?socket.owned_request_timeout(&self.request).as_millis(), "Owned GET round");
        }
        Ok(tid)
    }

    #[cfg(test)]
    pub(crate) fn owned_depth_of(&self, address: &SocketAddrV4) -> u8 {
        self.steady.depth.get(address).copied().unwrap_or(0)
    }
}
