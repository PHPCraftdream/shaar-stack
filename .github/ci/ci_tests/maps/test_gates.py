"""Wiring of the gates a green run could otherwise miss: backend, dependents, isolated and empty runs."""

import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
SPEC = importlib.util.spec_from_file_location("gates_workspace", ROOT / ".github/ci/workspace.py")
WORKSPACE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WORKSPACE)
RUN = WORKSPACE.runner()
POLICY = RUN.POLICY


def text(path):
    return (ROOT / path).read_text(encoding="utf-8")


CI = text(".github/workflows/ci.yml")
GATE = text(".github/workflows/iroh-gate.yml")


class BackendGateTests(unittest.TestCase):
    def test_ci_calls_the_gate_under_the_backend_flag_with_unconditional_production_checks(self):
        job = CI.split("\n  backend_gate:\n", 1)[1].split("\n  native_graph_resolve:\n", 1)[0]
        self.assertIn("fromJSON(needs.plan.outputs.selection).backend }}", job)
        self.assertIn("uses: ./.github/workflows/iroh-gate.yml", job)
        self.assertNotIn("backend_only", job)
        header = GATE.split("\npermissions:", 1)[0]
        for trigger in ("  workflow_call:\n", "  workflow_dispatch:\n", "        default: true\n"):
            self.assertIn(trigger, header)
        self.assertNotIn("develop", header)
        self.assertNotIn("  push:", header)
        # The bridge job itself is unconditional; only its calibration steps are gated.
        self.assertIn("  bridge:\n    runs-on: ${{ matrix.os }}\n", GATE)
        self.assertNotIn("  bridge:\n    if:", GATE)
        bridge = GATE.split("\n  bridge:\n", 1)[1].split("\n  backend:\n", 1)[0]
        production = bridge.index("python3 -I .github/scripts/backend/checks.py")
        self.assertNotIn("if:", bridge[:production])
        self.assertIn("--destination target/iroh-gate/production -v\n", bridge)
        calibration = bridge.index("- name: Prepare bridge calibration")
        self.assertGreater(calibration, production)
        self.assertIn("if: ${{ !inputs.backend_only }}", bridge[calibration:])
        self.assertNotIn("    if:", GATE.split("\n  backend:\n", 1)[1].split("    steps:", 1)[0])

    def test_every_recipe_input_of_the_gate_sets_the_backend_flag(self):
        recipe = [".github/probes/iroh-paths/gate/" + path.name
                  for path in (ROOT / ".github/probes/iroh-paths/gate").iterdir()
                  if path.suffix in {".py", ".rs"}]
        self.assertGreaterEqual(len(recipe), 5)
        recipe += [".github/scripts/backend/policy/" + path.name
                   for path in (ROOT / ".github/scripts/backend/policy").glob("*.py")]
        for path in recipe + [".github/probes/iroh-paths/Cargo.lock",
                              ".github/probes/iroh-paths/ci/native_retention.sh", ".github/workflows/iroh-gate.yml"]:
            with self.subTest(path=path):
                self.assertTrue(POLICY.select([path])["selection"]["backend"])
        self.assertTrue(POLICY.select([], full=True)["selection"]["backend"])

    def test_the_protocol_close_negative_control_alone_sets_the_backend_flag(self):
        # ci.yml runs this script under the backend flag; its owner must select backend alone.
        self.assertIn("bash .github/probes/iroh-paths/ci/protocol_close.sh",
                      CI.split("\n      - name: Verify high-PTO shutdown negative control", 1)[1]
                        .split("\n      - name:", 1)[0])
        self.assertTrue(POLICY.select([".github/probes/iroh-paths/ci/protocol_close.sh"])
                        ["selection"]["backend"])

    def test_native_graph_action_selects_its_baseline_regressions(self):
        path = ".github/actions/native-graph-proof/action.yml"
        self.assertTrue(POLICY.select([path])["selection"]["native_graph"])
        self.assertIn("workspace.py counted python -I -m unittest discover -s .github/probes/native-graph/fixture/baseline", text(path))

    def test_the_gate_cases_must_run(self):
        self.assertEqual(GATE.count("workspace.py counted cargo test "), 2)

    def test_a_backend_recipe_change_selects_the_exact_parked_set_case(self):
        selected = POLICY.select([".github/scripts/backend/runtime.py"])
        self.assertTrue(selected["selection"]["backend"])
        full_name = ("network::admission::policy::pending::tests::"
                     "real_first_datagrams_fill_the_parked_set_and_the_allowed_peer_still_connects")
        # The exact parked-set case plus the graph witness the backend recipes always carry.
        self.assertCountEqual(selected["targets"], [
            POLICY.target("shaar", (full_name,)),
            POLICY.target("shaar", kind="test", name="native_graph_witness"),
        ])
        # The runner refuses a filter that no suite registers.
        RUN.validate(selected["targets"])


class AdvisoryJobTests(unittest.TestCase):
    def test_the_advisory_job_knows_the_scope_and_does_not_block_the_plan(self):
        job = CI.split("\n  advisories:\n", 1)[1].split("\n  backend_gate:\n", 1)[0]
        self.assertIn("    needs: plan\n", job)
        self.assertIn("full: ${{ fromJSON(needs.plan.outputs.selection).full }}", job)
        self.assertEqual(CI.count("uses: ./.github/actions/dependency-advisories"), 1)
        action = text(".github/actions/dependency-advisories/action.yml")
        self.assertIn('--accepted .github/actions/dependency-advisories/accepted.toml --full "$FULL"', action)


class WorkspaceRunTests(unittest.TestCase):
    def dependents(self, targets, status=0):
        with patch.object(RUN, "capture", return_value=("", status)) as capture:
            WORKSPACE.dependents(RUN, targets)
        return [call.args[0] for call in capture.call_args_list]

    def test_a_library_change_lints_the_workspace_and_a_test_target_does_not(self):
        command, = self.dependents([POLICY.target("shaar-p2p", ("bridge::",))])
        self.assertEqual(command[:6], ["cargo", "clippy", "--workspace", "--lib", "--bins", "--locked"])
        self.assertEqual(command[-3:], ["--", "-D", "warnings"])
        self.assertEqual(command[7], "shaar-server/unified,shaar/peer-probe")
        self.assertEqual(self.dependents([POLICY.target("shaar", kind="test", name="identity")]), [])
        with self.assertRaises(ValueError):
            self.dependents([POLICY.target("shaar")], status=101)
        self.assertIn("python -I .github/ci/run.py lint\n            python -I .github/ci/workspace.py dependents\n", CI)

    def test_isolated_cases_are_skipped_in_parallel_runs_and_must_run_alone(self):
        name, = POLICY.ISOLATED_CASES
        self.assertEqual(WORKSPACE.isolated_skips(RUN), ["--skip", name])
        for output, passes in (("test " + name + " ... ok\n", True), ("running 0 tests\n", False)):
            with self.subTest(passes=passes), patch.object(RUN, "capture", return_value=(output, 0)) as capture:
                if passes:
                    WORKSPACE.isolated(RUN)
                else:
                    with self.assertRaises(ValueError):
                        WORKSPACE.isolated(RUN)
                self.assertEqual(capture.call_args.args[0][-2:], ["--test-threads=1", name])
                self.assertNotEqual(capture.call_args.kwargs["stderr"], capture.call_args.args[1])
        full = CI.split("      - name: cargo test\n", 1)[1].split("\n      - ", 1)[0]
        self.assertIn('--no-fail-fast -- "${skips[@]}" ', full)
        self.assertIn("workspace.py isolated || alone=$?", full)
        lifecycle = text(".github/actions/lifecycle-diagnostics/action.yml")
        self.assertIn('--color never "${skips[@]}" ', lifecycle)

    def test_a_green_command_without_tests_is_refused(self):
        def run(script):
            return WORKSPACE.counted([sys.executable, "-I", "-c", script], io.BytesIO())
        self.assertEqual(run("print('Ran 3 tests in 0.1s')"), 0)
        self.assertEqual(run("print('test result: ok. 2 passed; 0 failed; 0 ignored')"), 0)
        self.assertEqual(run("raise SystemExit(7)"), 7)
        for script in ("print('Ran 0 tests in 0.0s')", "print('test result: ok. 0 passed; 0 failed;')", "pass"):
            with self.subTest(script=script), self.assertRaises(ValueError):
                run(script)
        for workflow in (CI, GATE, *(text(f".github/actions/{name}/action.yml") for name in ("dependency-advisories", "wire-proofs", "archive-proofs"))):
            for line in workflow.splitlines():
                if "unittest discover" in line:
                    self.assertIn("workspace.py counted ", line)


if __name__ == "__main__":
    unittest.main()
