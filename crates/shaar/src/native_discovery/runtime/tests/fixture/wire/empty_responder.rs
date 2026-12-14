// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Purpose-nested submodule of `wire` holding fixture helpers extracted to
//! keep `wire.rs` within the 700-line limit: the empty-responder helper
//! (`LoopbackPeer::serve_empty_under_id`) and the PUT-serving helper
//! (`LoopbackPeer::serve_until_put`). As a child module it may access the
//! parent's private methods and free items via `super`.

impl super::LoopbackPeer {
    /// The parent [`super::response`] shape under a caller-chosen responder `id`.
    fn response_with_id(transaction: &[u8], kind: super::ReplyKind, id: [u8; 20]) -> super::Value {
        use super::ReplyKind;
        let mut fields = vec![(b"id" as &'static [u8], super::Value::Bytes(id.to_vec()))];
        match kind {
            ReplyKind::Get => fields.push((b"token", super::Value::Bytes(super::TOKEN.to_vec()))),
            ReplyKind::FindNode => fields.push((b"nodes", super::Value::Bytes(Vec::new()))),
            ReplyKind::Ping | ReplyKind::PutAcknowledgement => {}
        }
        super::dict([
            (b"r".as_slice(), super::dict(fields)),
            (b"t".as_slice(), super::Value::Bytes(transaction.to_vec())),
            (b"y".as_slice(), super::Value::Bytes(b"r".to_vec())),
        ])
    }

    /// The parent [`Self::other_reply`] shape under a caller-chosen responder `id`.
    fn other_reply_with_id(
        method: &[u8],
        transaction: &[u8],
        id: [u8; 20],
    ) -> Option<super::Value> {
        use super::ReplyKind;
        let kind = match method {
            b"find_node" => ReplyKind::FindNode,
            b"ping" => ReplyKind::Ping,
            b"put" => ReplyKind::PutAcknowledgement,
            _ => return None,
        };
        Some(Self::response_with_id(transaction, kind, id))
    }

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
                self.reply(source, Self::referral_reply(node_id, &[], &transaction))
                    .await;
                return;
            }
            let reply = Self::other_reply_with_id(&method, &transaction, node_id)
                .expect("one empty id responder method");
            self.reply(source, reply).await;
        }
    }

    /// Waits for ONE GET for `target` and returns WITHOUT answering it, so the
    /// referred peer provably received the referral GET while staying SILENT (a
    /// silent peer cannot enter the routing table). Other datagrams are answered
    /// under `node_id` (the peer's stable id), never under a shared one.
    pub(crate) async fn observe_get_once(&mut self, target: n0_mainline::Id, node_id: [u8; 20]) {
        loop {
            let (source, transaction, method, seen) = self.recv_query("get observer").await;
            if method.as_slice() == b"get" && seen == Some(target) {
                return;
            }
            let reply = if method.as_slice() == b"get" {
                Self::response_with_id(&transaction, super::ReplyKind::Get, node_id)
            } else {
                Self::other_reply_with_id(&method, &transaction, node_id)
                    .expect("get observer method")
            };
            self.reply(source, reply).await;
        }
    }

    /// [`super::LoopbackPeer::serve_target_aware_bootstrap`] with STABLE node ids:
    /// every reply of this peer (find_node, ping, plain GET, synthetic-target
    /// GET referral, PUT acknowledgement) carries `responder_id` in `r.id`, and
    /// the referral's compact node entry carries `referral_node_id`. A peer that
    /// answers several response types then enters the shared ordinary table
    /// exactly once instead of once per distinct advertised id.
    pub(crate) async fn serve_target_aware_bootstrap_with_ids(
        &mut self,
        record_target: n0_mainline::Id,
        synthetic_target: n0_mainline::Id,
        referral: std::net::SocketAddr,
        record_empty: tokio::sync::oneshot::Sender<()>,
        synthetic_served: tokio::sync::oneshot::Sender<()>,
        responder_id: [u8; 20],
        referral_node_id: [u8; 20],
    ) {
        let node = Self::compact_node(referral_node_id, &referral);
        let (mut record_empty, mut synthetic_served) = (Some(record_empty), Some(synthetic_served));
        loop {
            let (source, transaction, method, target) = self.recv_query("bootstrap receive").await;
            let reply = match (method.as_slice(), target) {
                (b"get", Some(actual)) if actual == synthetic_target => {
                    Self::referral_reply(responder_id, &node, &transaction)
                }
                (b"get", _) => {
                    Self::response_with_id(&transaction, super::ReplyKind::Get, responder_id)
                }
                _ => Self::other_reply_with_id(&method, &transaction, responder_id)
                    .expect("bootstrap KRPC method"),
            };
            self.reply(source, reply).await;
            if let (b"get", Some(actual)) = (method.as_slice(), target) {
                if actual == record_target
                    && let Some(signal) = record_empty.take()
                {
                    let _ = signal.send(());
                }
                if actual == synthetic_target
                    && let Some(signal) = synthetic_served.take()
                {
                    let _ = signal.send(());
                }
            }
        }
    }
}
