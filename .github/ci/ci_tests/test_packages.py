"""Ownership of what lies below a package: a nested workspace member and an example."""

import importlib.util
import json
import re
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
        facade = POLICY.select(["crates/shaar/src/startup/facade/server/peer/mod.rs"])
        self.assertIn(self.PROBE, facade["targets"])
        RUN.validate(facade["targets"])
        for path in ("crates/shaar/src/startup/role/client/mod.rs", "crates/shaar/src/path/mod.rs"):
            with self.subTest(path=path):
                self.assertNotIn(self.PROBE, POLICY.select([path])["targets"])

    def test_full_runs_enable_the_probe_feature(self):
        workflow = (Path(__file__).resolve().parents[2] / "workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("cargo clippy --workspace --all-targets --locked --features shaar/peer-probe", workflow)
        self.assertIn("cargo clippy -p shaar --lib --locked -- -D warnings", workflow)
        self.assertIn("cargo test --workspace --locked --features shaar/peer-probe", workflow)


class BackendProtocolCaseTests(unittest.TestCase):
    def test_the_installed_protocol_cases_select_the_backend_step(self):
        result = POLICY.select([".github/probes/iroh-paths/gate/bridge/support/native_retention.rs"])
        selection = result["selection"]
        self.assertEqual([key for key in POLICY.DOMAINS if selection[key]], ["backend"])
        self.assertTrue(selection["prepare"])


class BackendGateWiringTests(unittest.TestCase):
    """The ordinary backend selection must keep the production preparation regressions wired in CI."""

    WORKFLOWS = Path(__file__).resolve().parents[2] / "workflows"
    CI = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    GATE = (WORKFLOWS / "iroh-gate.yml").read_text(encoding="utf-8")
    LOCK = (WORKFLOWS / "sdk-lock.yml").read_text(encoding="utf-8")

    def test_the_backend_gate_runs_production_checks_and_gates_only_calibration(self):
        job = self.CI.split("\n  backend_gate:\n", 1)[1].split("\n  native_graph_resolve:\n", 1)[0]
        self.assertIn("uses: ./.github/workflows/iroh-gate.yml", job)
        self.assertNotIn("backend_only", job)
        bridge = self.GATE.split("\n  bridge:\n", 1)[1].split("\n  backend:\n", 1)[0]
        production = bridge.index("python3 -I .github/scripts/backend/checks.py")
        self.assertNotIn("if:", bridge[:production])
        self.assertIn(
            "python3 -I .github/scripts/backend/checks.py \\\n"
            "            --noq-archive target/iroh-gate/noq-archive/noq-proto.crate \\\n"
            "            --iroh-archive target/iroh-gate/iroh-archive/iroh.crate \\\n"
            "            --runtime-archive target/iroh-gate/runtime-archive/noq.crate \\\n"
            "            --probe .github/probes/iroh-paths \\\n"
            "            --gate-noq target/iroh-gate/noq-source/noq-proto-1.7.0 \\\n"
            "            --destination target/iroh-gate/production -v\n", bridge)
        calibration = bridge.index("- name: Prepare bridge calibration\n        if: ${{ !inputs.backend_only }}")
        self.assertGreater(calibration, production)
        self.assertIn("set -euo pipefail", bridge[calibration:])
        self.assertIn("gate/bridge/prepare.py", bridge[calibration:])
        gated = ("      - name: Verify bridge checks\n        if: ${{ !inputs.backend_only }}\n",
                 "      - name: Verify clean production source preparation and runtime gate\n        if: ${{ !inputs.backend_only }}\n",
                 "      - name: Check authored formatting and execute real iroh calibration\n        if: ${{ !inputs.backend_only }}\n",
                 "      - name: Upload bridge evidence\n        if: ${{ always() && !inputs.backend_only }}\n")
        for step in gated:
            with self.subTest(step=step.strip().splitlines()[0]):
                self.assertIn(step, bridge)
                self.assertGreater(bridge.index(step), production)

    def test_public_smoke_build_binds_the_revision_guard_to_the_workflow_input(self):
        # The gate fixture injects SOURCE_REVISION into the environment, so only the actual step env
        # binding in the workflow proves the guard receives the reviewed input before checkout.
        job = self.LOCK.split("\n  public-smoke-build:\n", 1)[1].split("\n  public-smoke-server:\n", 1)[0]
        validation = job.index("Validate the reviewed source revision before checkout")
        checkout = job.index("uses: actions/checkout@")
        self.assertLess(validation, checkout)
        step = job[validation:checkout]
        self.assertIn("env:\n          SOURCE_REVISION: ${{ inputs.source_revision }}\n", step)
        self.assertIn("[[ $SOURCE_REVISION =~ ^[0-9a-f]{40}$ ]]", step)

    def test_revision_guard_jobs_bind_source_revision_at_the_job_level_before_steps(self):
        # The guard scripts read os.environ["SOURCE_REVISION"], so each job must bind the reviewed
        # workflow input at the job level, ahead of every step, or the guard cannot see it.
        boundaries = (
            ("resolve", "direct-feedback"),
            ("direct-feedback", "controlled-network-tools"),
            ("public-smoke-server", "public-smoke-client"),
            ("public-smoke-client", "resource-budget"),
        )
        for job_name, next_job in boundaries:
            job = self.LOCK.split("\n  %s:\n" % job_name, 1)[1].split("\n  %s:\n" % next_job, 1)[0]
            with self.subTest(job=job_name):
                header = job[:job.index("\n    steps:\n") + 1]
                block = re.search(r"(?m)^    env:\n((?:      [^\n]+\n)+)", header)
                self.assertIsNotNone(block, "job-level env block missing")
                self.assertIn("      SOURCE_REVISION: ${{ inputs.source_revision }}\n", block.group(1))


class RunnerEntryTests(unittest.TestCase):
    """RUN.tests must attempt the platform-correct first Cargo target and stop before anything runs."""

    class Stop(BaseException):
        pass

    WINFILE = POLICY.target("shaar-platform", kind="test", name="winfile")
    OTHER = POLICY.target("shaar-messenger")

    def test_the_first_attempted_cargo_test_target_follows_the_platform_skip(self):
        targets = [self.WINFILE, self.OTHER]
        for platform, expected in (("linux", self.OTHER), ("win32", self.WINFILE)):
            with self.subTest(platform=platform):
                captured = []

                def fake_capture(arguments, log, **kwargs):
                    captured.append(list(arguments))
                    if arguments[:2] == ["cargo", "test"]:
                        raise RunnerEntryTests.Stop
                    return "", 0

                with tempfile.TemporaryDirectory() as directory:
                    with patch.object(RUN, "ROOT", Path(directory)), \
                            patch.object(RUN.sys, "platform", platform), \
                            patch.object(RUN, "capture", fake_capture):
                        with self.assertRaises(RunnerEntryTests.Stop):
                            RUN.tests(targets)
                expected_arguments = ["cargo", "test", "--locked",
                                      *RUN.package_arguments(expected), *RUN.cargo_target(expected),
                                      "--no-run", "--message-format=json"]
                self.assertEqual(len(captured), 1)
                self.assertEqual(captured[0], expected_arguments)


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

    def test_the_stack_cases_of_the_executables_are_windows_only_too(self):
        stacks = [POLICY.target(package, kind="test", name="stack") for package in ("shaar-server", "shaar-client")]
        with patch.object(RUN.sys, "platform", "linux"):
            self.assertEqual(RUN.windows_only_skips([*stacks, self.OTHER]), [0, 1])
        with patch.object(RUN.sys, "platform", "win32"):
            self.assertEqual(RUN.windows_only_skips([*stacks, self.OTHER]), [])

    def test_present_retired_workflows_have_no_owner(self):
        for name in ("nat-topology.yml", "quic-nat.yml"):
            with self.subTest(name=name), patch.object(POLICY.os.path, "isfile", return_value=True), \
                    self.assertRaisesRegex(ValueError, "No test impact rule"):
                POLICY.select([".github/workflows/" + name])


if __name__ == "__main__":
    unittest.main()
