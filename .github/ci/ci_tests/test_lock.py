"""Guards that run on every push: lock pin, licence graph, local source trees, runner inventory."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "foundation", ROOT / ".github/scripts/p2p/discovery/foundation/foundation.py")
FOUNDATION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FOUNDATION)
SOURCE = ROOT / ".github/actions/prepare-sources/recipe_inputs.py"
INPUTS_SPEC = importlib.util.spec_from_file_location("recipe_inputs", SOURCE)
INPUTS = importlib.util.module_from_spec(INPUTS_SPEC)
INPUTS_SPEC.loader.exec_module(INPUTS)

LOCAL_SOURCE = SOURCE.with_name("local_prepare.py")
LOCAL_SPEC = importlib.util.spec_from_file_location("local_prepare", LOCAL_SOURCE)
LOCAL = importlib.util.module_from_spec(LOCAL_SPEC)
with patch.object(sys, "path", list(sys.path)), patch.object(sys, "dont_write_bytecode", True):
    LOCAL_SPEC.loader.exec_module(LOCAL)

TREES = ("target/one", "target/two")
RECIPE = """import sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import helper
(HERE / "pins.lock").read_bytes()
for tree in sys.argv[1:]:
    Path(tree).mkdir(parents=True)
    (Path(tree) / "source.rs").write_text(helper.TEXT)
"""


def snapshot(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


class PrepareRecordTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "recipes").mkdir()
        for name, text in (("prepare.py", RECIPE), ("helper.py", "TEXT = 'one'\n"), ("pins.lock", "pin\n")):
            (self.root / "recipes" / name).write_text(text, encoding="utf-8")

    def prepare(self, *arguments):
        records = [word for tree in TREES for word in ("--record", tree)]
        return subprocess.run([sys.executable, "-I", str(SOURCE), str(self.root), *records,
                               "recipes/prepare.py", *arguments], cwd=self.root, capture_output=True, text=True)

    def reason(self, argv=("recipes/prepare.py", *TREES)):
        before = snapshot(self.root)
        reason = INPUTS.stale_reason(self.root, TREES, list(argv))
        self.assertEqual(snapshot(self.root), before)
        return reason

    def test_unchanged_inputs_keep_the_tree(self):
        self.assertIsNone(self.reason())
        result = self.prepare(*TREES)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.reason(), "")

    def test_other_recipe_arguments_refuse(self):
        self.assertEqual(self.prepare(*TREES, "--archive", "here/a.crate").returncode, 0)
        argv = ["recipes/prepare.py", *TREES, "--archive", "elsewhere/a.crate"]
        self.assertEqual(self.reason(argv), "")
        self.assertEqual(self.reason([*argv, "--lock"]), "recipe inputs changed: recipe arguments")

    def test_a_changed_or_removed_input_refuses(self):
        self.assertEqual(self.prepare(*TREES).returncode, 0)
        for name in ("prepare.py", "helper.py", "pins.lock"):
            with self.subTest(name=name):
                path = self.root / "recipes" / name
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                self.assertEqual(self.reason(), f"recipe inputs changed: recipes/{name}")
                path.unlink()
                self.assertEqual(self.reason(), f"recipe inputs changed: recipes/{name}")
                path.write_bytes(original)
                self.assertEqual(self.reason(), "")

    def test_cached_bytecode_does_not_hide_a_helper(self):
        helper = self.root / "recipes/helper.py"
        compile_run = ("import py_compile, sys; py_compile.compile(sys.argv[1], doraise=True)")
        subprocess.run([sys.executable, "-I", "-c", compile_run, str(helper)], check=True)
        self.assertEqual(self.prepare(*TREES).returncode, 0)
        helper.write_text("TEXT = 'two'\n", encoding="utf-8")
        self.assertEqual(self.reason(), "recipe inputs changed: recipes/helper.py")

    def test_a_tree_without_a_usable_record_refuses(self):
        self.assertEqual(self.prepare(*TREES).returncode, 0)
        record = self.root / TREES[1] / INPUTS.RECORD
        for content in (None, "not json", "{}", '{"inputs": {}}'):
            with self.subTest(content=content):
                if content is None:
                    record.unlink()
                else:
                    record.write_text(content, encoding="utf-8")
                self.assertTrue(self.reason().startswith(f"unknown origin: {TREES[1]} "))

    def test_an_incomplete_set_of_trees_refuses(self):
        (self.root / TREES[0]).mkdir(parents=True)
        self.assertEqual(self.reason(), f"incomplete: {TREES[1]} is missing")

    def test_a_failed_recipe_leaves_no_record(self):
        self.assertNotEqual(self.prepare(TREES[0], TREES[0]).returncode, 0)
        self.assertFalse((self.root / TREES[0] / INPUTS.RECORD).exists())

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


class LocalPrepareTests(unittest.TestCase):

    def test_the_recipe_runs_under_the_recorder(self):
        argv = LOCAL.recorded("relay", ["python", "-I", "recipe.py", "--flag"])
        self.assertEqual(argv, ["python", "-I", str(SOURCE), str(LOCAL.ROOT), "--record", "target/p2p/relay",
                                "--record", "target/p2p/swarm", "recipe.py", "--flag"])

    def test_a_stale_tree_fails_the_run_and_stays(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for name in (".git", "archives", "target/ygg"):
                (root / name).mkdir(parents=True)
            (root / "target/ygg/old.rs").write_text("old", encoding="utf-8")
            before, output, cwd = snapshot(root), io.StringIO(), os.getcwd()
            arguments = ["local_prepare.py", "--archives", str(root / "archives")]
            try:
                with patch.object(LOCAL, "ROOT", root), patch.object(sys, "argv", arguments), \
                        patch.object(LOCAL.subprocess, "run") as run, contextlib.redirect_stdout(output):
                    status = LOCAL.main()
            finally:
                os.chdir(cwd)
            self.assertEqual(status, 1)
            self.assertIn("ygg: stale tree target/ygg: unknown origin", output.getvalue())
            run.assert_not_called()
            self.assertEqual(snapshot(root), before)


class ConsumerInventoryTests(unittest.TestCase):

    def test_the_windows_inventory_does_not_go_through_wmi(self):
        source = read(".github/actions/prepare-sources/sdk-consumer/support/dht.rs")
        code = "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("//"))
        self.assertIn("NetworkInterface]::GetAllNetworkInterfaces()", code)
        # PowerShell ignores case and has short aliases for the WMI cmdlets.
        lowered = code.lower()
        for cmdlet in ("get-net", "get-ciminstance", "get-wmiobject", "gcim", "gwmi",
                       "wmisearcher"):
            self.assertNotIn(cmdlet, lowered)


class OwnedDnsLockPinTests(unittest.TestCase):
    def test_the_pin_matches_the_committed_lock(self):
        FOUNDATION.original_lock((ROOT / "Cargo.lock").read_bytes())
