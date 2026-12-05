"""Invoke the shared lock checker for the SDK consumer fixture."""

from __future__ import annotations

import importlib.util
from pathlib import Path

CHECKER = Path(__file__).resolve().parents[4] / ".github/scripts/tests/notice_tests/sdk_consumer_lock.py"
SPEC = importlib.util.spec_from_file_location("sdk_consumer_lock_impl", CHECKER)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load the SDK consumer lock checker")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
check_locks = MODULE.check_locks
main = MODULE.main

if __name__ == "__main__":
    raise SystemExit(main())
