"""Every library test is selected by a change of the file that holds it."""

import importlib.util
import os
from pathlib import Path
import re
import time
import unittest

ROOT = Path(__file__).resolve().parents[4]
SPEC = importlib.util.spec_from_file_location("ownership_policy", ROOT / ".github/ci/policy.py")
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)
# Comments, strings and character literals come out whole, so their braces never count.
TOKEN = re.compile(r'''//[^\n]*|/\*.*?\*/|b?r(#*)".*?"\1|b?"(?:\\.|[^"\\])*"|b?'(?:\\[^']+|[^\\'\n])'|[A-Za-z_]\w*|\S''', re.S)


def walk(path, modules, child_directory, found):
    """Textual module walk: inline and file modules, `#[path]`, `include!` and test functions."""
    text = path.read_text(encoding="utf-8")
    tokens = [match[0] for match in TOKEN.finditer(text) if not match[0].startswith(("//", "/*"))]
    blocks, mounted, is_test, index = [], None, False, 0
    while index < len(tokens):
        token = tokens[index]
        inline = [name for name in blocks if name]
        if token == "#" and tokens[index + 1:index + 2] == ["["]:
            depth, end = 0, index + 1
            while True:
                depth += {"[": 1, "]": -1}.get(tokens[end], 0)
                if not depth:
                    break
                end += 1
            body = tokens[index + 2:end]
            if body[:2] == ["path", "="]:
                mounted = body[2].strip('"')
            head = body[:body.index("(")] if "(" in body else body
            is_test = is_test or head[-1:] == ["test"]
            index = end + 1
            continue
        if token == "mod" and tokens[index + 2:index + 3] in (["{"], [";"]):
            name = tokens[index + 1]
            if tokens[index + 2] == "{":
                blocks.append(name)
            else:
                base = child_directory.joinpath(*inline)
                if mounted:
                    source = (base if inline else path.parent) / mounted
                    children = source.parent
                else:
                    source, children = base / (name + ".rs"), base / name
                    if not source.is_file():
                        source = children / "mod.rs"
                walk(Path(os.path.normpath(source)), modules + inline + [name],
                     Path(os.path.normpath(children)), found)
            mounted = None
            index += 3
            continue
        if token == "include" and tokens[index + 1:index + 3] == ["!", "("]:
            source = Path(os.path.normpath(path.parent / tokens[index + 3].strip('"')))
            if source.suffix == ".rs":
                walk(source, modules + inline, source.parent, found)
        elif token == "fn" and is_test:
            found.append((path, "::".join(modules + inline + [tokens[index + 1]])))
            is_test = False
        elif token == "{":
            blocks.append(None)
        elif token == "}":
            blocks.pop()
        if token in (";", "{", "}"):
            mounted = None
        index += 1
    if blocks:
        raise AssertionError("unbalanced braces in " + str(path))


def library_tests(package):
    home = ROOT / (POLICY.MESSENGER_DIR if package == "shaar-messenger" else "crates/" + package)
    declared = re.search(r'(?ms)^\[lib\][^\[]*?^path = "([^"]+)"', (home / "Cargo.toml").read_text(encoding="utf-8"))
    entry = home / (declared[1] if declared else "src/lib.rs")
    found = []
    walk(entry, [], entry.parent, found)
    return [(path.relative_to(ROOT).as_posix(), name) for path, name in found]


def filters_of(path, package):
    return [value for spec in POLICY.select([path])["targets"]
            if spec["package"] == package and spec["kind"] == "lib" for value in spec["filters"]]


class OwnershipTests(unittest.TestCase):
    TESTS = None

    @classmethod
    def setUpClass(cls):
        started = time.monotonic()
        cls.TESTS = {package: library_tests(package) for package in POLICY.PACKAGES}
        cls.SECONDS = time.monotonic() - started

    def test_the_scan_is_bounded_and_sees_the_mounted_modules(self):
        self.assertLess(self.SECONDS, 60)
        names = {name for tests in self.TESTS.values() for _, name in tests}
        self.assertGreater(len(names), 1000)
        for mounted in ("carrier::driver::circuit_io::tests::", "carrier::driver::relay_retention_tests::hostile_codec::",
                        "startup::preflight::resolve::persist::", "startup::role::server::dispatch::attached::tests::"):
            self.assertTrue(any(name.startswith(mounted) for name in names), mounted)

    def test_a_change_of_a_file_selects_each_of_its_tests(self):
        for package, tests in self.TESTS.items():
            filters, missed = {}, []
            for path, name in tests:
                if path not in filters:
                    try:
                        filters[path] = filters_of(path, package)
                    except ValueError:
                        filters[path] = []
                if not any(value in name for value in filters[path]):
                    missed.append(path + " " + name)
            with self.subTest(package=package):
                self.assertEqual(missed, [])

    def test_every_suite_filter_still_names_a_test(self):
        for suite, (package, values) in POLICY.SUITES.items():
            for value in values:
                with self.subTest(suite=suite, value=value):
                    self.assertTrue(any(value in name for _, name in self.TESTS[package]))

    def test_a_build_script_of_an_executable_selects_its_stack_case(self):
        for package in ("shaar-server", "shaar-client"):
            targets = POLICY.select([f"crates/{package}/build.rs"])["targets"]
            self.assertIn(("test", "stack"), {(spec["kind"], spec["name"]) for spec in targets})

    def test_the_address_rules_select_every_layer_that_calls_them(self):
        result = POLICY.select(["crates/shaar/src/config/raw/address_scope.rs"])
        self.assertEqual(result["suites"], ["native-discovery", "sdk-admission", "sdk-config",
                                            "sdk-forwarding", "sdk-signaling", "sdk-startup"])
        self.assertEqual(POLICY.select(["crates/shaar/src/config/raw/mod.rs"])["suites"], ["sdk-config"])

    def test_the_packet_codec_selects_its_contract_and_a_library_case(self):
        targets = POLICY.select(["crates/shaar-p2p/src/packet.rs"])["targets"]
        self.assertEqual({(spec["kind"], spec["name"]) for spec in targets}, {("lib", "shaar_p2p"), ("test", "packet")})

    def test_a_narrow_suite_covers_its_module_and_the_broad_one_stays_on_shared_files(self):
        source = "crates/shaar/src/startup/"
        for path, suite, module in (
                ("preflight/secure/select/mod.rs", "sdk-bootstrap-dns", "startup::preflight::"),
                ("preflight/persist/file.rs", "sdk-bootstrap-dns", "startup::preflight::"),
                ("preflight/resolve/tests.rs", "sdk-bootstrap-dns", "startup::preflight::"),
                ("facade/server/flex/control.rs", "sdk-flex", "startup::facade::server::flex::"),
                ("facade/runtime/generation/mod.rs", "sdk-runtime", "startup::facade::runtime::"),
                ("facade/runtime/generation/mod.rs", "sdk-runtime", "startup::budget::")):
            with self.subTest(path=path):
                self.assertEqual(POLICY.select([source + path])["suites"], [suite])
                filters = POLICY.SUITES[suite][1]
                outside = [name for _, name in self.TESTS["shaar"]
                           if name.startswith(module) and not any(value in name for value in filters)]
                self.assertEqual(outside, [])
        for path, suite in (
                ("crates/shaar/src/startup/relay.rs", "sdk-startup"),
                ("crates/shaar/src/config/network/own_relay/mod.rs", "sdk-config"),
                ("crates/shaar/src/config/network/own_relay/own_relay_tests.rs", "sdk-config"),
                ("crates/shaar/src/config/network/own_relay/relay_tests.rs", "sdk-config")):
            with self.subTest(path=path):
                result = POLICY.select([path])
                self.assertEqual(result["suites"], [suite])
                expected = POLICY.SUITES[suite]
                self.assertIn(POLICY.target("shaar", expected[1]), result["targets"])

        for path in ("preflight/mod.rs", "preflight/resolve.rs", "facade/server/mod.rs", "facade/client.rs",
                     "facade/runtime/generation/work.rs", "role/server/mod.rs", "resources/start/mod.rs"):
            with self.subTest(shared=path):
                self.assertIn("sdk-startup", POLICY.select([source + path])["suites"])

    def test_real_source_paths_reach_every_integration_binary(self):
        # Every declared integration target: tests/*.rs, tests/*/main.rs and the
        # explicit witness target whose source path sits outside the crate.
        binaries = set()
        for package in POLICY.PACKAGES:
            tests = ROOT / "crates" / package / "tests"
            if not tests.is_dir():
                continue
            binaries |= {(package, path.stem) for path in tests.glob("*.rs")}
            binaries |= {(package, path.parent.name) for path in tests.glob("*/main.rs")}
        binaries.add(("shaar", "native_graph_witness"))
        # One real source per shared subtree: config, network, facade, identity,
        # carrier, platform and ygg-core each compile integration binaries.
        sources = (
            "crates/shaar/src/config/mod.rs",
            "crates/shaar/src/network/admission/mod.rs",
            "crates/shaar/src/startup/facade/mod.rs",
            "crates/shaar/src/identity/mod.rs",
            "crates/shaar/src/lib.rs",
            "crates/shaar-p2p/src/carrier/mod.rs",
            "crates/shaar-p2p/src/discovery/address.rs",
            "crates/shaar-p2p/src/packet.rs",
            "crates/shaar-p2p/src/executor.rs",
            "crates/shaar-platform/src/lib.rs",
            "crates/shaar-ygg-core/src/lib.rs",
            # A build script of an executable is the one source of its `stack` case.
            "crates/shaar-server/build.rs",
            "crates/shaar-client/build.rs",
        )
        reached = set()
        per_source = {}
        for path in sources:
            reached |= {(spec["package"], spec["name"]) for spec in POLICY.select([path])["targets"]
                        if spec["kind"] == "test"}
            per_source[path] = {spec["name"] for spec in POLICY.select([path])["targets"]
                                if spec["kind"] == "test"}
        self.assertEqual(binaries - reached, set())
        # The specific mappings this policy exists to guarantee.
        config = per_source["crates/shaar/src/config/mod.rs"]
        self.assertTrue({"config", "config_load", "config_endpoints"} <= config)
        admission = per_source["crates/shaar/src/network/admission/mod.rs"]
        self.assertIn("sdk_network", admission)
        self.assertIn("backend_gate", admission)
        self.assertIn("sdk_network", per_source["crates/shaar/src/startup/facade/mod.rs"])
        self.assertIn("identity", per_source["crates/shaar/src/identity/mod.rs"])
        self.assertIn("native_graph_witness", per_source["crates/shaar/src/lib.rs"])
        self.assertIn("relay_lifecycle", per_source["crates/shaar-p2p/src/carrier/mod.rs"])
        self.assertIn("multibase_base58", per_source["crates/shaar-p2p/src/discovery/address.rs"])
        executor = per_source["crates/shaar-p2p/src/executor.rs"]
        self.assertIn("relay_expiry", executor)
        self.assertIn("relay_lifecycle", executor)
        self.assertIn("trace", per_source["crates/shaar-platform/src/lib.rs"])
        self.assertIn("exchange", per_source["crates/shaar-ygg-core/src/lib.rs"])

    def test_proof_actions_select_their_whole_job_even_for_nested_changes(self):
        wire = POLICY.select([".github/actions/wire-proofs/src/deep/nested/step.rs"])["selection"]
        self.assertTrue(all(wire[name] for name in ("ci_policy", "relay", "carrier", "carrier_frames")))
        archive = POLICY.select([".github/actions/archive-proofs/steps/inner/run.py"])["selection"]
        self.assertTrue(all(archive[name] for name in
                            ("ci_policy", "publication", "mainline", "sdk", "resolver", "dns",
                             "discovery", "kad", "backend")))

    def test_nested_action_docs_keep_proof_flags_and_unknown_workflows_fail_closed(self):
        docs = POLICY.select([".github/actions/wire-proofs/docs/nested/note.md"])["selection"]
        self.assertTrue(all(docs[name] for name in ("ci_policy", "relay", "carrier", "carrier_frames")))
        with self.assertRaisesRegex(ValueError, "No test impact rule"):
            POLICY.select([".github/workflows/never-existed.yml"])


if __name__ == "__main__":
    unittest.main()
