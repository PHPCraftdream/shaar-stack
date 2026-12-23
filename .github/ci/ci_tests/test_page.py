"""Selection and wiring of the node tests of the messenger page."""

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
                self.assertEqual(result["suites"], ["apps", "page"])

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


if __name__ == "__main__":
    unittest.main()
