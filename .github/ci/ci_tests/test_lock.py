"""Guards that run on every push: the owned-DNS lock digest and the licence graph."""
import importlib.util
import json
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "foundation", ROOT / ".github/scripts/p2p/discovery/foundation/foundation.py")
FOUNDATION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FOUNDATION)

BUILT_TARGETS = frozenset({
    "x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc", "aarch64-apple-darwin",
    "x86_64-apple-darwin", "aarch64-linux-android", "x86_64-linux-android",
})
ALLOWED = ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Zlib",
           "Unicode-3.0", "Unlicense", "CDLA-Permissive-2.0"]
EXCEPTIONS = [{"allow": ["MPL-2.0"], "crate": "ironwood@0.2.1"},
              {"allow": ["MPL-2.0"], "crate": "yggdrasil@0.3.1"}]
WINDOW_LIBRARIES = {"wry", "tao"}


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


class LicenceGraphTests(unittest.TestCase):
    def setUp(self):
        self.policy = tomllib.loads(read(".github/deny.toml"))

    def test_the_graph_holds_every_built_target(self):
        # An extra key such as `exclude` could hide a shipped crate from the gate.
        self.assertEqual(set(self.policy["graph"]), {"all-features", "targets"})
        targets = self.policy["graph"]["targets"]
        self.assertEqual(sorted(targets), sorted(BUILT_TARGETS))
        matrix = re.findall(r"(?m)^\s+- target: (\S+)$", read(".github/workflows/platform-build.yml"))
        hosts = re.findall(r"host=([a-z0-9_]+(?:-[a-z0-9_]+){2,3})",
                           read(".github/actions/dependency-license/action.yml"))
        notices = json.loads(read("docs/legal/notices-material/release/policy.json"))["targets"]
        for found in (matrix, hosts, notices):
            self.assertTrue(found)
            self.assertLessEqual(set(found), set(targets))

    def test_no_licence_or_exception_is_added(self):
        licences = self.policy["licenses"]
        self.assertEqual(set(licences), {"allow", "exceptions", "include-dev", "include-build"})
        self.assertEqual(licences["allow"], ALLOWED)
        self.assertEqual(licences["exceptions"], EXCEPTIONS)

    def test_the_window_libraries_are_windows_only(self):
        holders = set()
        for manifest in (ROOT / "crates").rglob("Cargo.toml"):
            document = tomllib.loads(manifest.read_text(encoding="utf-8"))
            for scope, tables in [(None, document), *document.get("target", {}).items()]:
                for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
                    for name in WINDOW_LIBRARIES & set(tables.get(kind, {})):
                        holders.add((name, scope, kind))
        self.assertEqual(holders, {(name, "cfg(windows)", "dependencies") for name in WINDOW_LIBRARIES})


class OwnedDnsLockPinTests(unittest.TestCase):
    def test_the_pin_matches_the_committed_lock(self):
        FOUNDATION.original_lock((ROOT / "Cargo.lock").read_bytes())
