// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Purpose-nested submodule of `wire` holding fixture helpers extracted to
//! keep `wire.rs` within the 700-line limit: the empty-responder helper
//! (`LoopbackPeer::serve_empty_under_id`) and the PUT-serving helper
//! (`LoopbackPeer::serve_until_put`). As a child module it may access the
//! parent's private methods and free items via `super`.

impl super::LoopbackPeer {
    /// GET response carrying `r={id, token, nodes}` with NO referral node: an
    /// expected empty response under a caller-chosen responder id — exactly the
    /// shape that still inserts `(id, source)` into the shared routing table.
    pub(crate) async fn serve_empty_under_id(
        &mut self,
        target: n0_mainline::Id,
        node_id: [u8; 20],
    ) {
        loop {
            let (source, transaction, method, seen) = self.recv_query("empty id responder").await;
            let reply = if method.as_slice() == b"get" && seen == Some(target) {
                Self::referral_reply(node_id, &[], &transaction)
            } else {
                Self::other_reply(&method, &transaction).expect("empty id responder method")
            };
            self.reply(source, reply).await;
        }
    }

    pub(crate) async fn serve_until_put(&mut self) -> super::CapturedPut {
        let captured = self.serve_puts(1).await;
        self.acknowledge_next().await;
        captured.into_iter().next().expect("one captured PUT")
    }

    /// ONE empty handshake: capture the next GET for `target` and answer it
    /// EMPTY under `node_id` (a distinct responder id), then return. Unlike
    /// [`Self::serve_empty_under_id`] this is a bounded single exchange, so a
    /// test can drive it concurrently with the walk under proof inside a
    /// `select!` arm — the handshake completing proves the empty reply was sent
    /// while the walk was in flight; a following walk calls again.
    pub(crate) async fn serve_empty_under_id_once(
        &mut self,
        target: n0_mainline::Id,
        node_id: [u8; 20],
    ) {
        loop {
            let (source, transaction, method, seen) =
                self.recv_query("one empty id responder").await;
            if method.as_slice() == b"get" && seen == Some(target) {
                self.reply(source, Self::referral_reply(node_id, &[], &transaction)).await;
                return;
            }
            let reply = Self::other_reply(&method, &transaction)
                .expect("one empty id responder method");
            self.reply(source, reply).await;
        }
    }
}
