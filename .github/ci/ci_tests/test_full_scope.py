"""The full scope accepts what targeted runs accept for the feature-gated bin and process cases."""

import importlib.util
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("full_scope_runner", Path(__file__).resolve().parents[1] / "run.py")
RUN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUN)
POLICY = RUN.POLICY
WORKFLOW = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
PROCESS_CALL = "python -I .github/ci/run.py process-feedback"


def step(name):
    return WORKFLOW.split("      - name: " + name + "\n", 1)[1].split("\n      - ", 1)[0]
# Setup steps keep the default condition: nothing that verifies runs before them.
SETUP = ("uses: actions/checkout@", "uses: actions/setup-python@", "name: Install Rust ",
         "uses: actions/upload-artifact@")
PREREQUISITES = {"checkout", "python", "toolchain", "prepare_sources"}
WITHOUT_SOURCES = ("Verify supplied timestamp encoder", "Verify mainline lifecycle archive",
                   "Verify selected-test runner", "actions/prepare-sources", "Verify ingress ownership",
                   "Record toolchain versions", "Structural limits", "Structural guard tests", "Page logic tests")


def check_step_conditions(workflow):
    """A verification step waits for its prerequisites only, never for another verdict."""
    steps = re.split(r"(?m)^(?=      - )", workflow.split("\n  checks:\n", 1)[1])[1:]
    known = set()
    for body in steps:
        title = body.split("\n", 1)[0].strip()
        conditions = re.findall(r"(?m)^        if: (.+)$", body)
        for used in re.findall(r"steps\.(\w+)\.", "".join(conditions)):
            if used not in known:
                raise AssertionError(f"{title}: no earlier step has the id {used}")
        known.update(re.findall(r"(?m)^        id: (\w+)$", body))
        if any(marker in body for marker in SETUP):
            continue
        condition = conditions[0] if len(conditions) == 1 else ""
        required = ["!cancelled()"]
        if "Page logic tests" in title:
            required.append("steps.checkout.outcome == 'success'")
        else:
            required += ["steps.python.outcome == 'success'", "steps.toolchain.outcome != 'failure'"]
        if not any(marker in title for marker in WITHOUT_SOURCES):
            required.append("steps.prepare_sources.outcome != 'failure'")
        verdicts = set(re.findall(r"steps\.(\w+)\.(?:outcome|conclusion)", condition)) - PREREQUISITES
        if (any(term not in condition for term in required) or verdicts or "continue-on-error:" in body
                or re.search(r"\b(always|success|failure)\(\)", condition)):
            raise AssertionError(f"{title}: the step must run whatever other verification steps did")


class FullScopeTests(unittest.TestCase):

    def test_a_red_step_does_not_hide_the_verdicts_of_later_steps(self):
        check_step_conditions(WORKFLOW)
        added = "      - name: Added proof\n        run: cargo test\n"
        gate = " && !cancelled() && steps.python.outcome == 'success'"
        condition = re.search(r"(?m)^        if: .+$", step("cargo test")).group()
        waiting = added.replace("        run:", condition + " && steps.resolver_product.outcome == 'success'\n        run:")
        installing = added.replace("cargo test", "rustup toolchain install stable && cargo test")
        check_step_conditions(WORKFLOW + added.replace("        run:", condition + "\n        run:"))
        for changed in (WORKFLOW + added, WORKFLOW + waiting, WORKFLOW + installing,
                        WORKFLOW.replace(gate, "", 1),
                        WORKFLOW.replace(gate, gate + " && always()", 1),
                        WORKFLOW.replace(" && steps.prepare_sources.outcome != 'failure'", "", 1),
                        WORKFLOW.replace("steps.toolchain.outcome", "steps.toolchian.outcome", 1),
                        WORKFLOW.replace("        id: resolver_product\n", "", 1)):
            self.assertNotEqual(changed, WORKFLOW)
            with self.assertRaises(AssertionError):
                check_step_conditions(changed)

    def test_full_scope_selects_no_targets_so_the_full_step_owns_the_process_cases(self):
        result = POLICY.select([], full=True)
        self.assertEqual(result["targets"], [])
        self.assertFalse(result["selection"]["product"])
        self.assertTrue(result["selection"]["ci_policy"])
        full = step("cargo test")
        self.assertTrue(full.startswith("        if: fromJSON(needs.plan.outputs.selection).full && !cancelled() "))
        self.assertEqual(full.count(PROCESS_CALL), 1)
        self.assertEqual(WORKFLOW.count("process-feedback"), 1)

    def test_full_lint_and_test_enable_every_required_feature(self):
        commands = [line for line in WORKFLOW.splitlines()
                    if "cargo clippy --workspace" in line or "cargo test --workspace" in line]
        self.assertEqual(len(commands), 2)
        for command in commands:
            enabled = command.split("--features ", 1)[1].split()[0].split(",")
            for (package, _, _), features in POLICY.REQUIRED_FEATURES.items():
                for feature in features:
                    with self.subTest(command=command.strip(), feature=feature):
                        self.assertIn(package + "/" + feature, enabled)

    def test_a_red_full_run_still_runs_every_later_target(self):
        command, = [line for line in step("cargo test").splitlines() if "cargo test --workspace" in line]
        self.assertIn(" --no-fail-fast ", command)

    def test_full_scope_lints_and_tests_every_nested_manifest_locked(self):
        for package, manifest in POLICY.NESTED.items():
            selected = " ".join(RUN.package_arguments(POLICY.target(package)))
            self.assertNotIn("[features]", (ROOT / manifest).read_text(encoding="utf-8"))
            for name, verb, scope in (("cargo clippy", "clippy", "--all-targets -- -D warnings"),
                                      ("cargo test", "test", '--no-fail-fast >>"$log" 2>&1 || status=$?')):
                with self.subTest(package=package, verb=verb):
                    self.assertIn(f"cargo {verb} --locked --target-dir target {selected} {scope}\n", step(name))

    def test_the_receipt_of_the_full_process_cases_is_uploaded(self):
        upload = step("Preserve selected-test inventories and execution receipts")
        self.assertIn("always()", upload)
        self.assertIn("selection).ci_policy", upload)
        self.assertIn("\n            target/ci-process/receipt.json\n", upload)
        self.assertIn("if-no-files-found: error", upload)

    def test_the_full_step_runs_process_cases_only_after_green_tests_and_fails_with_them(self):
        script = textwrap.dedent(step("cargo test").split("        run: |\n", 1)[1])
        for tests, nested, cases, expected, ran in ((0, 0, 0, 0, True), (101, 0, 0, 101, False),
                                                    (0, 9, 0, 9, False), (0, 0, 7, 7, True)):
            with self.subTest(tests=tests, nested=nested, cases=cases), tempfile.TemporaryDirectory() as directory:
                stubs = (f'cargo() {{ if [[ "$*" == *--manifest-path* ]]; then printf ran > nested; return {nested}; '
                         f'fi; return {tests}; }}\n'
                         'python() { if [[ "$*" == *process-feedback* ]]; then '
                         f"printf ran > marker; return {cases}; fi; }}\n"
                         "RUNNER_TEMP=.\n")
                result = subprocess.run(["bash", "-c", stubs + script], cwd=directory, capture_output=True,
                                        timeout=60, check=False)
                self.assertEqual(result.returncode, expected)
                self.assertEqual((Path(directory) / "marker").is_file(), ran)
                self.assertTrue((Path(directory) / "nested").is_file(), "a red workspace still tests the core")


if __name__ == "__main__":
    unittest.main()
