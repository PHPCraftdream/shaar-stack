"""The owned-DNS lock digest must follow every Cargo.lock change."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "foundation", ROOT / ".github/scripts/p2p/discovery/foundation/foundation.py")
FOUNDATION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FOUNDATION)


class OwnedDnsLockPinTests(unittest.TestCase):
    def test_the_pin_matches_the_committed_lock(self):
        FOUNDATION.original_lock((ROOT / "Cargo.lock").read_bytes())
