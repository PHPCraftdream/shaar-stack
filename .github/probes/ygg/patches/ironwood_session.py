# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exact hunk for crates/ironwood/src/encrypted/session.rs (OWN-LIMITS-4).

A peer drops a session request that is not newer, in whole seconds, than the last
one it took from the same key. The core repeated an unanswered request unchanged,
so a device that came back within a second of its last handshake stayed unheard
for up to a minute. A repeated request now carries the time of the repeat.
"""

ORIGINAL_SHA256 = "4c67ff61c8a45ac5a90b0d3a3d1015450caed0975aa11f5fa3dcb4f1cbb92aed"
PATCHED_SHA256 = "0d6a95870015fbda93a86b244fda705c3992fe7c60b38a116cf187dd867b8712"

HUNKS = (
    (
        b"        buf.data = Some(msg.to_vec());\n",
        b"        buf.data = Some(msg.to_vec());\n"
        b"        // A repeat carries the time of the repeat, or a peer that knows a newer one drops it.\n"
        b"        buf.init = SessionInit::new(&buf.init.current, &buf.init.next, 0);\n",
    ),
)
