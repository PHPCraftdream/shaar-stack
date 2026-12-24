"""The advisory gate: annotations, expiry and the difference between full and targeted runs."""

import contextlib
import datetime
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import advisories as AUDIT
import gate as GATE

TODAY = datetime.date(2027, 3, 31)
ACCEPTED = """[[accepted]]
id = "RUSTSEC-2024-0001"
package = "alpha"
reason = "not reachable"
expires = 2027-03-31
"""


def report(*identifiers):
    records = [AUDIT._record(identifier, "alpha", AUDIT.parse_version("1.0.0"), "vulnerability")
               for identifier in identifiers]
    return AUDIT.format_report(records, [])


class GateTests(unittest.TestCase):
    def run_gate(self, text, full, today=TODAY, accepted=ACCEPTED):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "report").write_text(text, encoding="utf-8")
            (root / "accepted").write_text(accepted, encoding="utf-8")
            output = io.StringIO()
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(root / "summary")}), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                status = GATE.main(["--report", str(root / "report"), "--accepted", str(root / "accepted"),
                                    "--full", full], today)
            return status, output.getvalue(), (root / "summary").read_text(encoding="utf-8")

    def test_each_entry_of_the_readers_report_is_annotated_and_summarised(self):
        status, output, summary = self.run_gate(report("RUSTSEC-2024-0001", "RUSTSEC-2024-0002"), "false")
        self.assertEqual(status, 0)
        self.assertEqual(output.count("::warning::RustSec "), 2)
        self.assertEqual(summary.count("\n- RUSTSEC-"), 2)
        self.assertIn("RUSTSEC-2024-0002 alpha 1.0.0 (vulnerability): NOT ACCEPTED", summary)

    def test_a_full_run_fails_on_an_unlisted_or_expired_entry_only(self):
        self.assertEqual(self.run_gate(report("RUSTSEC-2024-0001"), "true")[0], 0)
        self.assertEqual(self.run_gate(report("RUSTSEC-2024-0002"), "true")[0], 1)
        later = TODAY + datetime.timedelta(days=1)
        status, output, _ = self.run_gate(report("RUSTSEC-2024-0001"), "true", later)
        self.assertEqual(status, 1)
        self.assertIn("ACCEPTANCE EXPIRED", output)
        self.assertEqual(self.run_gate(report("RUSTSEC-2024-0001"), "false", later)[0], 0)

    def test_an_acceptance_without_a_report_entry_is_noted_not_failed(self):
        status, output, _ = self.run_gate(report(), "true")
        self.assertEqual(status, 0)
        self.assertIn("::notice::accepted advisory no longer reported: RUSTSEC-2024-0001 alpha", output)

    def test_an_incomplete_or_repeated_acceptance_is_refused(self):
        for text in (ACCEPTED.replace('reason = "not reachable"\n', ""),
                     ACCEPTED.replace("expires = 2027-03-31", 'expires = "2027-03-31"'),
                     ACCEPTED.replace("not reachable", " "), ACCEPTED + ACCEPTED):
            with self.subTest(text=text), self.assertRaises(ValueError):
                GATE.load_accepted(text)

    def test_the_reviewed_file_is_well_formed(self):
        text = Path(__file__).with_name("accepted.toml").read_text(encoding="utf-8")
        entries = GATE.load_accepted(text)
        self.assertGreaterEqual(len(entries), 3)
        for identifier, _ in entries:
            self.assertRegex(identifier, AUDIT.ID_RE)


if __name__ == "__main__":
    unittest.main()
