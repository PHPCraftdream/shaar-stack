// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::*;

impl super::super::KrpcSocket {
    pub(crate) fn set_owned_request_age(&mut self, tid: u32, age: std::time::Duration) {
        if let Some(owned) = self.owned.as_mut() {
            owned.resources.set_sent_age(tid, age);
        }
    }

    /// Fixes the request time-out, as measured round trips would.
    pub(crate) fn set_owned_rtt_for_test(&mut self, rtt: std::time::Duration) {
        self.inflight_requests.estimated_rtt = rtt;
        self.inflight_requests.deviation_rtt = std::time::Duration::ZERO;
    }

    pub(crate) fn owned_test_state(&self) -> Option<(usize, usize, usize, usize)> {
        let owned = self.owned.as_ref()?;
        Some((
            owned.resources.datagram_count(),
            owned.resources.byte_count(),
            owned.resources.rpc_len(),
            self.inflight_requests.requests.len(),
        ))
    }

    pub(crate) fn fail_next_encode_for_test(&mut self) {
        self.owned
            .get_or_insert_with(OwnedSocket::default)
            .encode_failure = true;
    }

    pub(crate) fn fail_next_enqueue_for_test(&mut self) {
        self.owned
            .get_or_insert_with(OwnedSocket::default)
            .enqueue_failure = true;
    }

    pub(crate) fn fail_next_send_for_test(&mut self) {
        self.owned
            .get_or_insert_with(OwnedSocket::default)
            .send_failure = true;
    }

    pub(crate) fn install_owned_charge_probe_for_test(
        &mut self,
        receiver: tokio::sync::mpsc::Receiver<
            tokio::sync::oneshot::Sender<(usize, usize, usize, usize)>,
        >,
    ) {
        self.owned
            .get_or_insert_with(OwnedSocket::default)
            .charge_probe = Some(receiver);
    }

    pub(crate) fn hold_next_persistent_send_for_test(
        &mut self,
        entered: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        self.owned
            .get_or_insert_with(OwnedSocket::default)
            .persistent_send_gate = Some((Some(entered), release, None));
    }

    pub(crate) fn hold_next_send_for_test(
        &mut self,
        entered: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        self.owned
            .get_or_insert_with(OwnedSocket::default)
            .send_gate = Some((entered, release));
    }

    pub(crate) fn owned_counts(&self) -> Option<(usize, usize, usize)> {
        let owned = self.owned.as_ref()?;
        Some((
            owned.resources.datagram_count(),
            owned.resources.byte_count(),
            owned.resources.rpc_len(),
        ))
    }

    pub(crate) fn owned_put_deadline_for_test(
        &self,
        target: crate::Id,
    ) -> Option<tokio::time::Instant> {
        self.owned.as_ref()?.resources.owned_put_deadline(target)
    }

    pub(crate) fn exhaust_owned_transactions_for_test(&mut self) {
        self.inflight_requests.next_tid = u32::MAX - 1;
    }

    /// Engages the pacing as a window of unanswered requests does.
    pub(crate) fn collapse_owned_pacing_for_test(&mut self) {
        let owned = self.owned.get_or_insert_with(OwnedSocket::default);
        for _ in 0..pacer::WINDOW {
            owned.pacer.observe(false);
        }
    }

    /// The `Owned pace outcome` lines printed since the last call, sorted.
    pub(crate) fn take_outcomes_for_test(&mut self) -> Vec<String> {
        self.owned
            .as_mut()
            .map_or_else(Vec::new, |owned| owned.resources.take_outcome_log())
    }

    pub(crate) fn owned_pacing_rate_for_test(&self) -> Option<u32> {
        self.owned.as_ref()?.pacer.rate()
    }

    pub(crate) fn operation_rpc_len(&self, operation: OperationId) -> usize {
        self.owned
            .as_ref()
            .map_or(0, |owned| owned.resources.operation_rpc_len(operation))
    }

    /// Test-only: installs a fixture walk tracker with an explicit key, so a scenario
    /// runs the diagnostic key-on without the process key or any env access (finding 2).
    pub(crate) fn owned_install_walk_tracker_for_test(
        &mut self,
        tracker: crate::resource::WalkTracker,
    ) {
        if let Some(owned) = self.owned.as_mut() {
            owned.resources.install_walk_tracker(tracker);
        }
    }

    /// Test-only: `(pending GETs, open walks)` of this socket's walk tracker, `None`
    /// while no tracker exists (finding 3).
    pub(crate) fn owned_test_walk_counts(&self) -> Option<(usize, usize)> {
        self.owned
            .as_ref()
            .and_then(|owned| owned.resources.walk_counts())
    }
}
