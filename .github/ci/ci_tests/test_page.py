"""Selection and wiring of the node tests of the messenger: its page and its Windows window."""

import importlib.util
import json
from pathlib import Path
import re
import unittest

SPEC = importlib.util.spec_from_file_location("page_plan", Path(__file__).resolve().parents[1] / "plan.py")
PLAN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PLAN)
POLICY = PLAN.POLICY
ROOT = Path(__file__).resolve().parents[3]
MESSENGER = "crates/shaar/examples/messenger/"
ENTRY = MESSENGER + "page-tests/run.mjs"


class PageSelectionTests(unittest.TestCase):

    def test_a_page_file_selects_the_node_tests_and_the_library_that_reads_it(self):
        for name in ("assets/scripts/state.js", "assets/scripts/screens/rotation.js", "assets/index.html"):
            with self.subTest(name=name):
                result = POLICY.select([MESSENGER + name])
                self.assertIs(result["selection"]["page"], True)
                self.assertEqual(result["targets"], [POLICY.target("shaar-messenger")])
                self.assertEqual(result["suites"], ["apps", "page", "window"])

    def test_a_page_test_selects_the_node_tests_alone(self):
        for name in ("page-tests/state.test.mjs", "page-tests/standin.mjs", "page-tests/run.mjs"):
            with self.subTest(name=name):
                result = POLICY.select([MESSENGER + name])
                selection = result["selection"]
                self.assertIs(selection["page"], True)
                self.assertEqual(result["suites"], ["page"])
                self.assertEqual(result["targets"], [])
                self.assertFalse(any(selection[key] for key in ("rust", "product", "prepare", "full")))

    def test_other_paths_do_not_carry_the_page_key(self):
        for name in (MESSENGER + "src/core/mod.rs", MESSENGER + "Cargo.toml",
                     MESSENGER + "page-tests/README.md", ".github/ci/policy.py"):
            with self.subTest(name=name):
                self.assertNotIn("page", POLICY.select([name])["selection"])

    def test_the_full_scope_runs_the_page_tests(self):
        self.assertIs(POLICY.select([], full=True)["selection"]["page"], True)

    def test_the_plan_transports_the_optional_key_and_still_refuses_others(self):
        head, base = "a" * 40, "b" * 40

        def planned(selection):
            result = POLICY.select([MESSENGER + "page-tests/run.mjs"])
            result["selection"] = selection
            result.update(scope="targeted", event="push", base=base, head=head, checkout=head, trigger="diff")
            return PLAN.serialize_outputs(result, head)

        selected = POLICY.select([MESSENGER + "page-tests/run.mjs"])["selection"]
        self.assertTrue(json.loads(planned(selected)[1])["page"])
        without = {key: value for key, value in selected.items() if key != "page"}
        self.assertNotIn("page", json.loads(planned(without)[1]))
        for broken in (dict(selected, page=1), dict(selected, pages=True),
                       {key: value for key, value in selected.items() if key != "rust"}):
            with self.assertRaises(ValueError):
                planned(broken)


class PageWorkflowTests(unittest.TestCase):

    def test_one_step_of_the_checks_job_runs_the_entry_when_selected(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        checks = text.split("\n  checks:\n", 1)[1]
        step = ("      - name: Page logic tests\n"
                "        if: fromJSON(needs.plan.outputs.selection).page && !cancelled() && steps.checkout.outcome == 'success'\n"
                "        run: node " + ENTRY + "\n")
        self.assertIn(step, checks)
        self.assertEqual(text.count(ENTRY), 1)
        self.assertNotIn("setup-node", text)
        self.assertTrue((ROOT / ENTRY).is_file())

    def test_the_page_links_nothing_of_its_tests(self):
        assets = ROOT / MESSENGER / "assets"
        for path in assets.rglob("*"):
            if path.is_file():
                self.assertIsNone(re.search(r"page-tests|\.mjs", path.read_text(encoding="utf-8")), path.name)


class WindowSmokeTests(unittest.TestCase):
    ENTRY = MESSENGER + "window-tests/run.mjs"

    def test_what_the_window_is_built_from_selects_the_smoke_test(self):
        for name in ("src/main.rs", "src/window/shell.rs", "assets/scripts/vault/unlock.js", "Cargo.toml"):
            with self.subTest(name=name):
                result = POLICY.select([MESSENGER + name])
                self.assertIs(result["selection"]["window"], True)
                self.assertIn("window", result["suites"])

    def test_a_smoke_test_file_selects_the_smoke_test_alone_and_prepares_its_build(self):
        for name in ("window-tests/run.mjs", "window-tests/devtools.mjs"):
            with self.subTest(name=name):
                result = POLICY.select([MESSENGER + name])
                selection = result["selection"]
                self.assertEqual(result["suites"], ["window"])
                self.assertEqual(result["targets"], [])
                self.assertEqual([key for key, value in selection.items() if value], ["window", "prepare"])

    def test_other_paths_do_not_carry_the_window_key(self):
        for name in (MESSENGER + "page-tests/run.mjs", MESSENGER + "window-tests/README.md",
                     "crates/shaar/src/path/mod.rs", ".github/ci/policy.py"):
            with self.subTest(name=name):
                self.assertNotIn("window", POLICY.select([name])["selection"])

    def test_the_full_scope_runs_the_smoke_test_and_the_plan_transports_the_key(self):
        result = POLICY.select([], full=True)
        self.assertIs(result["selection"]["window"], True)
        result.update(scope="full", event="push", base=None, head="a" * 40, checkout="a" * 40,
                      trigger="commit-marker")
        self.assertTrue(json.loads(PLAN.serialize_outputs(result, "a" * 40)[1])["window"])

    def test_one_windows_step_builds_the_binary_and_runs_the_entry(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        checks = text.split("\n  checks:\n", 1)[1]
        step = checks.split("      - name: Window smoke test (Windows only)\n", 1)[1].split("\n      - ", 1)[0]
        self.assertIn("if: matrix.os == 'windows-latest' && fromJSON(needs.plan.outputs.selection).window && ", step)
        self.assertIn("timeout-minutes: 20\n", step)
        self.assertIn("run: cargo build --locked -p shaar-messenger && node " + self.ENTRY, step)
        self.assertEqual(text.count(self.ENTRY), 1)
        prepare, = [part for part in checks.split("      - ") if "./.github/actions/prepare-sources" in part]
        self.assertIn("selection).window", prepare)
        self.assertTrue((ROOT / self.ENTRY).is_file())


if __name__ == "__main__":
    unittest.main()
