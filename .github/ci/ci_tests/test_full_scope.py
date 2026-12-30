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
        named = added.replace("Added proof", "Earlier proof").replace("        run:", "        id: earlier\n" + condition + "\n        run:")
        waiting = named + added.replace("        run:", condition + " && steps.earlier.outcome == 'success'\n        run:")
        installing = added.replace("cargo test", "rustup toolchain install stable && cargo test")
        check_step_conditions(WORKFLOW + added.replace("        run:", condition + "\n        run:"))
        for changed in (WORKFLOW + added, WORKFLOW + waiting, WORKFLOW + installing,
                        WORKFLOW.replace(gate, "", 1),
                        WORKFLOW.replace(gate, gate + " && always()", 1),
                        WORKFLOW.replace(" && steps.prepare_sources.outcome != 'failure'", "", 1),
                        WORKFLOW.replace("steps.toolchain.outcome", "steps.toolchian.outcome", 1),
                        WORKFLOW.replace("        id: prepare_sources\n", "", 1)):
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
        command = "cargo clippy -p shaar --lib --locked -- -D warnings"
        lint = step("cargo clippy")
        self.assertIn("if ${{ fromJSON(needs.plan.outputs.selection).full }}; then", lint)
        self.assertIn(command + "\n", lint)
        self.assertEqual(lint.count(command), 1)
        self.assertLess(lint.index(command), lint.index("cargo clippy --workspace --lib --bins"))
        commands = [line for line in WORKFLOW.splitlines()
                    if "cargo clippy --workspace" in line or "cargo test --workspace" in line]
        self.assertEqual(len(commands), 3)
        # Test targets turn on shaar-p2p/relay-search, so the product build is linted without them.
        self.assertIn("cargo clippy --workspace --lib --bins --locked ", commands[0])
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


ACTIONS = {name: (ROOT / f".github/actions/{name}/action.yml").read_text(encoding="utf-8")
           for name in ("lifecycle-diagnostics", "native-graph-proof")}
GATE = ("    if: ${{ !(github.event_name == 'workflow_dispatch' && inputs.native_graph_resolve) "
        "&& fromJSON(needs.plan.outputs.selection).")
MOVED = {
    "lifecycle-diagnostics": ("lifecycle", "full", ("    runs-on: windows-latest\n",), (
        "Diagnose native-after-signaling path lifecycle (Windows only)",
        "Diagnose unreachable native lifecycle under SDK parallelism (Windows only)")),
    "native-graph-proof": ("native_graph", "native_graph", (
        "        os: [ubuntu-latest, windows-latest]\n", "      fail-fast: false\n",
        "    runs-on: ${{ matrix.os }}\n", "          system: ${{ matrix.os }}\n"), (
        "Verify locked native graph candidate", "Preserve native graph verification receipt")),
}


def check_moved_jobs(workflow, actions):
    """A moved group runs beside checks, under its own selection, with its own preparation."""
    for action, (job, key, own, names) in MOVED.items():
        body = re.split(r"(?m)^  (?=\w+:$)", workflow.split(f"\n  {job}:\n", 1)[1])[0]
        required = (GATE + key + " }}\n", "    needs: plan\n", '      RUSTUP_TOOLCHAIN: "1.99.1"\n',
                    "    timeout-minutes: 90\n", "          fetch-depth: 0\n",
                    f"      - uses: ./.github/actions/{action}\n",
                    "          selection: ${{ needs.plan.outputs.selection }}\n", *own)
        if any(line not in body for line in required) or "continue-on-error:" in body:
            raise AssertionError(job + ": job wiring differs")
        text = actions[action]
        for name in names:
            if text.count(f"    - name: {name}\n") != 1 or name in workflow:
                raise AssertionError(name + ": the step must live in its action only")
            title = text.split(f"    - name: {name}\n", 1)[1].split("\n    - ", 1)[0]
            if f"fromJSON(inputs.selection).{key}" not in title:
                raise AssertionError(name + ": selection condition differs")
        steps = text.split("  steps:\n", 1)[1]
        check_step_conditions("\n  checks:\n" + textwrap.indent(steps, "  "))
        for step_body in re.split(r"(?m)^(?=    - )", steps):
            if "      run:" in step_body and "      shell:" not in step_body:
                raise AssertionError(action + ": a composite run step needs a shell")
    names = re.findall(r"(?m)^ +name: ([\w-]+-\$\{\{ (?:matrix\.os|inputs\.system) \}\}|source-preparation-\S+)$",
                       workflow + "".join(actions.values()))
    if len(names) != len(set(names)):
        raise AssertionError("artifact names must stay unique")


class MovedJobTests(unittest.TestCase):

    def test_the_moved_groups_keep_their_gates_and_preparation(self):
        check_moved_jobs(WORKFLOW, ACTIONS)

    def test_a_weakened_moved_job_or_action_is_rejected(self):
        for old, new in ((GATE + "full }}", GATE + "rust }}"), (GATE + "native_graph }}", GATE + "full }}"),
                         ("      - uses: ./.github/actions/native-graph-proof\n", ""),
                         ("    runs-on: windows-latest\n", "    runs-on: ubuntu-latest\n")):
            with self.subTest(workflow=old):
                self.assertIn(old, WORKFLOW)
                with self.assertRaises(AssertionError):
                    check_moved_jobs(WORKFLOW.replace(old, new, 1), ACTIONS)
        for action, text in ACTIONS.items():
            for old, new in (("!cancelled()", "success()"), (" && steps.prepare_sources.outcome != 'failure'", ""),
                             ("      shell: bash\n      run: bash", "      run: bash"),
                             ("      id: prepare_sources\n", "")):
                if old not in text:
                    continue
                with self.subTest(action=action, mutation=old):
                    changed = text.replace(old, new) if "shell" in old else text.replace(old, new, 1)
                    with self.assertRaises(AssertionError):
                        check_moved_jobs(WORKFLOW, {**ACTIONS, action: changed})


if __name__ == "__main__":
    unittest.main()
