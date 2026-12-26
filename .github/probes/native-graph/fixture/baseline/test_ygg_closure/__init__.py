# SPDX-License-Identifier: MIT OR Apache-2.0
"""Closure contracts and archive-bound backend comparison tests."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from baseline import ygg_closure as y
from baseline.test_control_lock import _parsed, _form, _dep, _closure_feats

_REG = "registry+https://github.com/rust-lang/crates.io-index"
_TOKIO = ("tokio", "1.54.1", _REG + ":" + "a" * 64)
_HEX = ("hex", "0.4.3", _REG + ":" + "b" * 64)
_SHAAR = ("shaar", "0.1.0", "path:workspace:shaar@0.1.0")

def _closure():
    return {k: ("default",) if k[0] in y.PREPARED else () for k in _closure_feats()}

def _control():
    return {_TOKIO: ("rt", "time"), _HEX: ("alloc", "std"), _SHAAR: ()}

def _candidate():
    return {**_control(), **_closure(), _TOKIO: ("full", "parking_lot", "rt", "time"),
            _HEX: ("alloc", "default", "std")}

_BASE_EDGES = [(("shaar", "0.1.0"), ("tokio", "1.54.1")), (("shaar", "0.1.0"), ("hex", "0.4.3")),
               (("base256emoji", "1.0.2"), ("const-str", "0.4.3")), (("shaar", "0.1.0"), ("base256emoji", "1.0.2")),
               (("multibase", "0.9.3"), ("base45", "3.2.0")),
               (("shaar", "0.1.0"), ("shaar-ygg", "0.1.0"))]
