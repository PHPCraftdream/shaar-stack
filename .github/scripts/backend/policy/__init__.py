"""Reviewed Noq 1.7.0 payload policy; no fixture instrumentation."""
from pathlib import Path

from .budgets import (
    connection_limit_bridge,
    endpoint_capacity,
    initial_builder,
    initial_connection,
    initial_packet_capacity,
    listener_limits,
)
from .common import replace
from .native_path import (
    ATTEMPT_ID_API, NATIVE_CID_EVENT, NATIVE_CID_FIRST, NATIVE_CID_READY, NATIVE_PATH_API, NATIVE_PRUNE_SURVIVOR,
    NATIVE_PRUNE_SWAPS, NATIVE_RETENTION_FIELD, NATIVE_RETENTION_INITIAL, NATIVE_RETENTION_PROTO_API,
    native_cid_events, native_path_bridge, native_path_retention, native_path_retention_bridge,
    strip_native_path_retention,
)
from .payload import connection, forwarder, transport
from .shutdown import (
    NATIVE_SOCKET_HANDLE, NATIVE_SOCKET_HANDLES, PROTOCOL_CLOSE_DOC_NEW, PROTOCOL_CLOSE_DOC_OLD,
    PROTOCOL_CLOSE_NEW, PROTOCOL_CLOSE_OLD, joined_actor_shutdown,
)


def apply(root: Path):
    edits = {
        "src/config/transport.rs": transport,
        "src/connection/mod.rs": connection,
    }
    outputs = {name: edit((root / name).read_text(encoding="utf-8")) for name, edit in edits.items()}
    for name, text in outputs.items():
        (root / name).write_text(text, encoding="utf-8", newline="\n")
