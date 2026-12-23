// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::{LoopbackPeer, NODE_ID, TOKEN, Value, dict};
use std::net::SocketAddr;

impl LoopbackPeer {
    /// One GET reply with both the record and a referral to `next`.
    #[allow(dead_code)] // Used by the owner regressions; the composed inclusion does not call it.
    pub(crate) async fn reply_get_and_refer(
        &self,
        source: SocketAddr,
        transaction: &[u8],
        item: &n0_mainline::MutableItem,
        next: &SocketAddr,
    ) {
        let fields = vec![
            (b"id".as_slice(), Value::Bytes(NODE_ID.to_vec())),
            (b"token".as_slice(), Value::Bytes(TOKEN.to_vec())),
            (
                b"nodes".as_slice(),
                Value::Bytes(Self::compact_node([0x42; 20], next)),
            ),
            (b"k".as_slice(), Value::Bytes(item.key().to_vec())),
            (b"sig".as_slice(), Value::Bytes(item.signature().to_vec())),
            (b"seq".as_slice(), Value::Int(item.seq())),
            (b"v".as_slice(), Value::Bytes(item.value().to_vec())),
        ];
        let reply = dict([
            (b"r".as_slice(), dict(fields)),
            (b"t".as_slice(), Value::Bytes(transaction.to_vec())),
            (b"y".as_slice(), Value::Bytes(b"r".to_vec())),
        ]);
        self.reply(source, reply).await;
    }
}
