# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exact lifecycle hunk for crates/ironwood/src/encrypted/mod.rs (leaf 53.2b)."""

ORIGINAL_SHA256 = "d9ec589e31f4322ef17635165a55c1566031fa1d8d022efa4242e82106da0286"
PATCHED_SHA256 = "26e9301cd53d4b66da6be6ae3b316c204dab30a1474633d150148540d6ae4e69"

HUNKS = (
    # Hunk 1: a delivery blocked on a full receive queue must not outlive `close`.
    {
        "old": (
            b"                    if recv_tx.send(msg).await.is_err() {\n",
            b"                        return; // channel closed\n",
            b"                    }\n",
        ),
        "new": (
            b"                    // Cancellation must interrupt a delivery blocked on a full queue.\n",
            b"                    tokio::select! {\n",
            b"                        _ = cancel.cancelled() => return,\n",
            b"                        result = recv_tx.send(msg) => {\n",
            b"                            if result.is_err() {\n",
            b"                                return; // channel closed\n",
            b"                            }\n",
            b"                        }\n",
            b"                    }\n",
        ),
    },
)

HUNKS += (
    (
        b'''impl EncryptedPacketConn {
''',
        b'''impl EncryptedPacketConn {
    /// `handle_conn` whose `admit` runs once the peer has proven its key; `false` ends the
    /// connection.
    pub async fn handle_proven_conn(
        &self,
        key: Addr,
        conn: Box<dyn crate::types::AsyncConn>,
        prio: u8,
        admit: impl std::future::Future<Output = bool> + Send,
    ) -> Result<()> {
        self.inner.handle_proven_conn(key, conn, prio, admit).await
    }

''',
    ),
)
