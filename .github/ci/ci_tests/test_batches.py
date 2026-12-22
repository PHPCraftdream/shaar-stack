"""A failed batch does not hide the batches and targets after it."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("batch_runner", Path(__file__).resolve().parents[1] / "run.py")
RUN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUN)


def passed(name):
    return (f"running 1 test\ntest {name} ... ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n")


class BatchTests(unittest.TestCase):

    def run_batches(self, outputs, targets):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            single = lambda names: [([name], False) for name in names]
            with patch.object(RUN, "ROOT", root), \
                 patch.object(RUN, "capture", side_effect=outputs) as capture, \
                 patch.object(RUN, "planned_batches", side_effect=single), \
                 patch.object(RUN, "executable", return_value=root / "target/binary"):
                with self.assertRaises(ValueError) as failure:
                    RUN.tests([RUN.POLICY.target(name) for name in targets])
            receipt = json.loads((root / "target/ci-selected/receipt.json").read_text(encoding="utf-8"))
            return str(failure.exception), receipt, capture.call_count

    def test_every_batch_of_every_target_runs_and_the_first_status_is_reported(self):
        outputs = [("built", 0), ("built", 0),
                   ("a: test\nb: test\nc: test\n", 0), ("", 0),
                   ("a failed", 101), (passed("b"), 0), ("c failed", 7),
                   ("d: test\n", 0), ("", 0), ("d failed", 9)]
        message, receipt, calls = self.run_batches(outputs, ["shaar-p2p", "shaar-ygg"])
        self.assertEqual(message, "selected test cases failed; Cargo exit code: 101")
        self.assertEqual(calls, len(outputs))
        self.assertEqual([item["status"] for item in receipt], ["failed", "failed"])
        self.assertEqual([item["exit_code"] for item in receipt], [101, 9])
        self.assertEqual(receipt[0]["verified_passed"], ["b"])
        self.assertEqual(receipt[0]["unverified_batch"], ["a", "c"])
        self.assertEqual(receipt[1]["unverified_batch"], ["d"])

    def test_a_green_target_after_a_red_one_does_not_make_the_run_green(self):
        outputs = [("built", 0), ("built", 0),
                   ("a: test\n", 0), ("", 0), ("a failed", 101),
                   ("b: test\n", 0), ("", 0), (passed("b"), 0)]
        message, receipt, _ = self.run_batches(outputs, ["shaar-p2p", "shaar-ygg"])
        self.assertEqual(message, "selected test cases failed; Cargo exit code: 101")
        self.assertEqual(receipt[0]["status"], "failed")
        self.assertEqual(receipt[1]["executed"], ["b"])


if __name__ == "__main__":
    unittest.main()
