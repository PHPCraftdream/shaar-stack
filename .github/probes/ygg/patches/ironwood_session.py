# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exact hunks for crates/ironwood/src/encrypted/session.rs (OWN-LIMITS-4, STANDBY-FIRST).

A peer drops a session request that is not newer, in whole seconds, than the last
one it took from the same key. The core repeated an unanswered request unchanged,
so a device that came back within a second of its last handshake stayed unheard
for up to a minute. A repeated request now carries the time of the repeat.

A payload written before the session stood replaced the one before it and sent a
request of its own. The first flight of a QUIC handshake is two datagrams: the
first was lost, and two requests at once left the two ends with different key
counts, so every answer was dropped until a later second. The payloads now wait
in order, at most eight, and a request is repeated after 0.9 s at the earliest.
The messages on the wire are the same.
"""

ORIGINAL_SHA256 = "4c67ff61c8a45ac5a90b0d3a3d1015450caed0975aa11f5fa3dcb4f1cbb92aed"
PATCHED_SHA256 = "953a568e3e8a6b4c6e00872c0d1a068c30b96476edc6c05dff9788d30aac9221"

HUNKS = (
    (
        b"    pub data: Option<Vec<u8>>,\n"
        b"    pub init: SessionInit,\n",
        b"    /// The payloads written since the last request, oldest first.\n"
        b"    pub data: Vec<Vec<u8>>,\n"
        b"    /// When the last request was sent.\n"
        b"    pub sent: Option<Instant>,\n"
        b"    pub init: SessionInit,\n",
    ),
    (
        b"// SessionBuffer \xe2\x80\x94 queued outgoing data before session established\n"
        b"// ---------------------------------------------------------------------------\n"
        b"\n",
        b"// SessionBuffer \xe2\x80\x94 queued outgoing data before session established\n"
        b"// ---------------------------------------------------------------------------\n"
        b"\n"
        b"/// Most payloads that wait for a session.\n"
        b"const MAX_PENDING: usize = 8;\n"
        b"\n"
        b"/// The least time between two requests for one session. Two that both arrive shift the keys of\n"
        b"/// the peer twice and those of the sender once, and its answers are dropped until the next\n"
        b"/// whole second.\n"
        b"const INIT_REPEAT: Duration = Duration::from_millis(900);\n"
        b"\n",
    ),
    (
        b"                data: None,\n"
        b"                init: SessionInit::new(&current_pub, &next_pub, 0),\n",
        b"                data: Vec::new(),\n"
        b"                sent: None,\n"
        b"                init: SessionInit::new(&current_pub, &next_pub, 0),\n",
    ),
    (
        b"        buf.data = Some(msg.to_vec());\n",
        b"        if buf.sent.is_some_and(|sent| sent.elapsed() < INIT_REPEAT) {\n"
        b"            if buf.data.len() < MAX_PENDING {\n"
        b"                buf.data.push(msg.to_vec());\n"
        b"            }\n"
        b"            return actions;\n"
        b"        }\n"
        b"        buf.sent = Some(Instant::now());\n"
        b"        buf.data.clear();\n"
        b"        buf.data.push(msg.to_vec());\n"
        b"        // A repeat carries the time of the repeat, or a peer that knows a newer one drops it.\n"
        b"        buf.init = SessionInit::new(&buf.init.current, &buf.init.next, 0);\n",
    ),
    (
        b"    ) -> (Option<Vec<u8>>, SessionInfo) {\n",
        b"    ) -> (Vec<Vec<u8>>, SessionInfo) {\n",
    ),
    (
        b"            buf.data\n"
        b"        } else {\n"
        b"            None\n"
        b"        };\n",
        b"            buf.data\n"
        b"        } else {\n"
        b"            Vec::new()\n"
        b"        };\n",
    ),
    (
        b"                // Send buffered data if any\n"
        b"                if let Some(buf_data) = buffered_data {\n",
        b"                // Send buffered data if any\n"
        b"                for buf_data in buffered_data {\n",
    ),
    (
        b"                // Send buffered data\n"
        b"                if let Some(buf_data) = buffered_data {\n",
        b"                // Send buffered data\n"
        b"                for buf_data in buffered_data {\n",
    ),
)
