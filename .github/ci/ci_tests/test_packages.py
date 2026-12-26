"""Ownership of what lies below a package: a nested workspace member and an example."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("nested_package_runner", Path(__file__).resolve().parents[1] / "run.py")
RUN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUN)
POLICY = RUN.POLICY
MESSENGER = "crates/shaar/examples/messenger/"


class MessengerPackageTests(unittest.TestCase):

    def test_messenger_paths_select_only_the_messenger_library(self):
        for name in ("src/core/mod.rs", "src/lib.rs", "Cargo.toml"):
            with self.subTest(name=name):
                result = POLICY.select([MESSENGER + name])
                selection = result["selection"]
                self.assertEqual(result["targets"], [POLICY.target("shaar-messenger")])
                self.assertEqual(result["suites"], ["apps", "window"])
                expected = ["apps", "license"] if name == "Cargo.toml" else ["apps"]
                self.assertEqual([key for key in POLICY.DOMAINS if selection[key]], expected)
                self.assertTrue(selection["rust"])
                self.assertFalse(selection["full"])
                RUN.validate(result["targets"])

    def test_messenger_manifest_owns_a_lock_change(self):
        result = POLICY.select([MESSENGER + "Cargo.toml", "Cargo.lock"])
        self.assertEqual(result["targets"], [POLICY.target("shaar-messenger")])
        self.assertTrue(result["selection"]["license"])

    def test_an_unknown_example_has_no_owner(self):
        for name in ("src/lib.rs", "Cargo.toml"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                POLICY.select(["crates/shaar/examples/unknown/" + name])

    def test_the_artifact_is_looked_up_below_the_nested_root(self):
        spec = POLICY.target("shaar-messenger")
        self.assertEqual(RUN.package_arguments(spec), ["-p", "shaar-messenger"])
        with tempfile.TemporaryDirectory() as directory, patch.object(RUN, "ROOT", Path(directory)):
            binary = Path(directory) / "target/debug/deps/shaar_messenger-unit"

            def artifact(source):
                return json.dumps({
                    "reason": "compiler-artifact",
                    "profile": {"test": True},
                    "target": {"kind": ["lib"], "name": "shaar_messenger", "src_path": str(Path(directory) / source)},
                    "executable": str(binary),
                })

            self.assertEqual(RUN.executable(artifact(MESSENGER + "src/lib.rs"), spec), binary.resolve())
            with self.assertRaises(ValueError):
                RUN.executable(artifact("crates/shaar-messenger/src/lib.rs"), spec)


class SdkExampleTests(unittest.TestCase):

    def test_key_only_walkthroughs_select_guide_and_detached_build(self):
        for path in (
            "docs/guide/sdk-api.md",
            "crates/shaar/examples/key_only_server.rs",
            "crates/shaar/examples/key_only_client.rs",
        ):
            with self.subTest(path=path):
                result = POLICY.select([path])
                guide = POLICY.target("shaar", ("startup::facade::tests::guide::",))
                self.assertEqual(result["targets"], [guide])
                self.assertTrue(result["selection"]["sdk"])
                self.assertFalse(result["selection"]["full"])
                RUN.validate(result["targets"])

    def test_the_contacts_example_selects_the_sdk_cases_and_the_detached_consumer(self):
        result = POLICY.select(["crates/shaar/examples/contacts.rs"])
        self.assertEqual(result["targets"], [POLICY.target("shaar", POLICY.SUITES["sdk-startup"][1])])
        self.assertEqual(result["suites"], ["sdk-startup"])
        self.assertTrue(result["selection"]["sdk"])
        self.assertTrue(result["selection"]["rust"])
        self.assertFalse(result["selection"]["full"])
        RUN.validate(result["targets"])


class PeerProbeTests(unittest.TestCase):
    PROBE = POLICY.target("shaar", kind="bin", name="shaar-peer-probe", features=("peer-probe",))

    def test_the_probe_selects_its_own_target_with_its_feature(self):
        result = POLICY.select(["crates/shaar/probes/peer.rs"])
        self.assertEqual(result["targets"], [self.PROBE])
        self.assertEqual(result["suites"], ["bin:shaar-peer-probe"])
        self.assertTrue(result["selection"]["rust"])
        self.assertFalse(result["selection"]["full"])
        RUN.validate(result["targets"])
        self.assertEqual(RUN.lint_arguments(self.PROBE), ["-p", "shaar", "--features", "peer-probe", "--all-targets"])
        with self.assertRaisesRegex(ValueError, "features"):
            RUN.validate([POLICY.target("shaar", kind="bin", name="shaar-peer-probe")])

    def test_a_facade_change_also_checks_the_probe_and_other_sdk_changes_do_not(self):
        facade = POLICY.select(["crates/shaar/src/startup/facade/server/peer.rs"])
        self.assertIn(self.PROBE, facade["targets"])
        RUN.validate(facade["targets"])
        for path in ("crates/shaar/src/startup/role/client/mod.rs", "crates/shaar/src/path/mod.rs"):
            with self.subTest(path=path):
                self.assertNotIn(self.PROBE, POLICY.select([path])["targets"])

    def test_full_runs_enable_the_probe_feature(self):
        workflow = (Path(__file__).resolve().parents[2] / "workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("cargo clippy --workspace --all-targets --locked --features shaar/peer-probe", workflow)
        self.assertIn("cargo test --workspace --locked --features shaar/peer-probe", workflow)


class BackendProtocolCaseTests(unittest.TestCase):
    def test_the_installed_protocol_cases_select_the_backend_step(self):
        result = POLICY.select([".github/probes/iroh-paths/gate/bridge/support/native_retention.rs"])
        selection = result["selection"]
        self.assertEqual([key for key in POLICY.DOMAINS if selection[key]], ["backend"])
        self.assertTrue(selection["prepare"])


class WindowsOnlySkipTests(unittest.TestCase):
    WINFILE = POLICY.target("shaar-platform", kind="test", name="winfile")
    OTHER = POLICY.target("shaar-messenger")

    def setUp(self):
        RUN.validate([self.WINFILE, self.OTHER])

    def test_the_windows_only_binary_is_skipped_when_other_targets_are_selected(self):
        with patch.object(RUN.sys, "platform", "linux"):
            self.assertEqual(RUN.windows_only_skips([self.WINFILE, self.OTHER]), [0])
            self.assertEqual(RUN.windows_only_skips([self.OTHER, self.WINFILE]), [1])
            self.assertEqual(RUN.windows_only_skips([self.WINFILE, self.OTHER, self.OTHER]), [0])

    def test_windows_hosts_and_single_target_selections_still_run_the_binary(self):
        with patch.object(RUN.sys, "platform", "win32"):
            self.assertEqual(RUN.windows_only_skips([self.WINFILE, self.OTHER]), [])
        for targets in ([self.WINFILE], [self.WINFILE, self.WINFILE]):
            with patch.object(RUN.sys, "platform", "linux"):
                self.assertEqual(RUN.windows_only_skips(targets), [])

    def test_selections_without_the_windows_only_binary_are_untouched(self):
        with patch.object(RUN.sys, "platform", "linux"):
            self.assertEqual(RUN.windows_only_skips([self.OTHER]), [])
            self.assertEqual(RUN.windows_only_skips([self.OTHER, self.OTHER]), [])


if __name__ == "__main__":
    unittest.main()
