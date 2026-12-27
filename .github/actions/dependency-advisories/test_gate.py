"""The advisory gate: annotations, expiry and the difference between full and targeted runs."""

import contextlib
import datetime
import io
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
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
FORK_ACCEPTED = ACCEPTED + 'kind = "fork-parent"\nfork = "beta@1.0.0"\n'
BLOCKED = """[[blocked]]
id = "RUSTSEC-2024-0001"
package = "alpha"
fork = "beta@1.0.0"
reason = "affected parent"
"""
FORK_REPORT = "advisory id=RUSTSEC-2024-0001 package=alpha version=beta@1.0.0 kind=fork-parent"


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

    def test_unreadable_is_rejected_even_with_both_scopes_accepted(self):
        for version in ("1.0.0", "beta@1.0.0"):
            line = f"advisory id=RUSTSEC-2024-0001 package=alpha version={version} kind=unreadable"
            for full, expected in (("true", 1), ("false", 0)):
                with self.subTest(version=version, full=full):
                    status, output, summary = self.run_gate(line, full, accepted=ACCEPTED + FORK_ACCEPTED)
                    self.assertEqual(status, expected)
                    self.assertIn("(unreadable): NOT ACCEPTED", output)
                    self.assertIn("(unreadable): NOT ACCEPTED", summary)

    def test_direct_and_fork_reviews_are_independent(self):
        direct = report("RUSTSEC-2024-0001")
        for text, accepted, unused in ((FORK_REPORT, ACCEPTED, "direct"),
                                       (direct, FORK_ACCEPTED, "fork-parent")):
            with self.subTest(unused=unused):
                status, output, summary = self.run_gate(text, "true", accepted=accepted)
                self.assertEqual(status, 1)
                self.assertIn(f"no longer reported: RUSTSEC-2024-0001 alpha ({unused})", output)
                self.assertIn("NOT ACCEPTED", summary)
                self.assertEqual(self.run_gate(text, "false", accepted=accepted)[0], 0)
        status, output, summary = self.run_gate(direct + "\n" + FORK_REPORT, "true",
                                                accepted=ACCEPTED + FORK_ACCEPTED)
        self.assertEqual(status, 0)
        self.assertNotIn("::notice::", output)
        self.assertEqual(summary.count("accepted until 2027-03-31"), 2)

    def test_parent_review_matches_only_the_exact_fork_and_advisory(self):
        for old, new in (("beta", "gamma"), ("1.0.0", "1.0.1"), ("1.0.0", "1.0.0+build"),
                         ("0001", "0002"), ("alpha", "other")):
            line = FORK_REPORT.replace(old, new)
            for full, expected in (("true", 1), ("false", 0)):
                with self.subTest(line=line, full=full):
                    status, output, summary = self.run_gate(line, full, accepted=FORK_ACCEPTED)
                    self.assertEqual(status, expected)
                    self.assertIn("::warning::RustSec ", output)
                    self.assertIn("(fork-parent): NOT ACCEPTED", output)
                    self.assertIn("(fork-parent): NOT ACCEPTED", summary)
                    self.assertIn("no longer reported: RUSTSEC-2024-0001 alpha (fork-parent) beta@1.0.0", output)

    def test_blocked_reason_is_not_a_waiver_and_is_scoped_to_one_fork(self):
        changed = FORK_REPORT.replace("1.0.0", "1.0.1")
        reviews = BLOCKED + ACCEPTED + FORK_ACCEPTED.replace("1.0.0", "1.0.1")
        text = "\n".join((FORK_REPORT, changed, report("RUSTSEC-2024-0001")))
        for full, expected in (("true", 1), ("false", 0)):
            status, output, summary = self.run_gate(text, full, accepted=reviews)
            self.assertEqual(status, expected)
            self.assertIn("::warning::RustSec RUSTSEC-2024-0001 alpha beta@1.0.0 (fork-parent): BLOCKED: affected parent", output)
            self.assertIn("BLOCKED: affected parent", summary)
            self.assertEqual(summary.count("affected parent"), 1)
            self.assertEqual(summary.count("accepted until"), 2)
        status, output, summary = self.run_gate(changed, "true", accepted=BLOCKED)
        self.assertEqual(status, 1)
        self.assertIn("::notice::blocked advisory no longer reported", output)
        self.assertIn("NOT ACCEPTED", summary)
        self.assertNotIn("affected parent", summary)

    def test_fork_review_expires_after_its_last_day(self):
        later = TODAY + datetime.timedelta(days=1)
        for full, expected in (("true", 1), ("false", 0)):
            status, output, summary = self.run_gate(FORK_REPORT, full, later, FORK_ACCEPTED)
            self.assertEqual(status, expected)
            self.assertIn("beta@1.0.0 (fork-parent): ACCEPTANCE EXPIRED", output)
            self.assertIn("ACCEPTANCE EXPIRED on 2027-03-31", summary)

    def test_an_acceptance_without_a_report_entry_is_noted_not_failed(self):
        status, output, _ = self.run_gate(report(), "true")
        self.assertEqual(status, 0)
        self.assertIn("::notice::accepted advisory no longer reported: RUSTSEC-2024-0001 alpha", output)

    def test_an_incomplete_or_repeated_acceptance_is_refused(self):
        for text in (ACCEPTED.replace('reason = "not reachable"\n', ""),
                     ACCEPTED.replace("expires = 2027-03-31", 'expires = "2027-03-31"'),
                     ACCEPTED.replace("not reachable", " "), ACCEPTED + ACCEPTED,
                     FORK_ACCEPTED + FORK_ACCEPTED, ACCEPTED + 'kind = "unreadable"\n',
                     ACCEPTED + 'kind = "fork"\n', ACCEPTED + 'extra = true\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                GATE.load_accepted(text)

    def test_invalid_fork_reviews_and_collisions_are_refused(self):
        for text in (BLOCKED + BLOCKED, BLOCKED + FORK_ACCEPTED, FORK_ACCEPTED + BLOCKED,
                     ACCEPTED + 'fork = "beta@1.0.0"\n', BLOCKED + 'kind = "fork-parent"\n',
                     BLOCKED + 'expires = 2027-03-31\n', BLOCKED + 'extra = true\n',
                     BLOCKED.replace("affected parent", " "), BLOCKED.replace("affected parent", r"a\nb"),
                     BLOCKED.replace("alpha", "two names"), BLOCKED.replace("RUSTSEC", "invalid"),
                     '[blocked]', 'blocked = [1]'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                GATE.load_accepted(text)
        for review in (FORK_ACCEPTED, BLOCKED):
            for field in ('', 'fork = 1', 'fork = ""', 'fork = "beta"', 'fork = "beta@*"',
                          'fork = "@1.0.0"', 'fork = "beta@1.0"', 'fork = "beta@1.0.0 "'):
                with self.subTest(review=review, field=field), self.assertRaises(ValueError):
                    GATE.load_accepted(review.replace('fork = "beta@1.0.0"', field))

    def test_the_reviewed_file_is_well_formed(self):
        text = Path(__file__).with_name("accepted.toml").read_text(encoding="utf-8")
        entries = GATE.load_accepted(text)
        self.assertGreaterEqual(len(entries), 3)
        for identifier, _, _, _ in entries:
            self.assertRegex(identifier, AUDIT.ID_RE)
        reviewed = {
            ("quinn", "noq@1.7.0"): {
                "accepted": ("2021-0035",),
            },
            ("quinn-proto", "noq-proto@1.7.0"): {
                "accepted": ("2023-0063", "2024-0373", "2026-0037", "2026-0185", "2026-0338",
                             "2026-0339", "2026-0340", "2026-0341", "2026-0342", "2026-0343",
                             "2026-0523", "2026-0524"),
            },
            ("quinn-udp", "noq-udp@1.7.0"): {"accepted": ("2026-0538",)},
        }
        for (parent, token), groups in reviewed.items():
            for _, ids in groups.items():
                for suffix in ids:
                    identifier = f"RUSTSEC-{suffix}"
                    prefix = f"advisory id={identifier} package={parent}"
                    with self.subTest(identifier=identifier):
                        line = f"{prefix} version={token} kind=fork-parent"
                        status, _, summary = self.run_gate(line, "true", TODAY, text)
                        self.assertEqual(status, 0)
                        self.assertIn(f"{token} (fork-parent): accepted until {TODAY}", summary)
                    with self.subTest(identifier=identifier, scope="direct"):
                        direct = f"{prefix} version=1.0.0 kind=vulnerability"
                        status, _, summary = self.run_gate(direct, "true", TODAY, text)
                        self.assertEqual(status, 1)
                        self.assertIn("(vulnerability): NOT ACCEPTED", summary)

    def test_fork_rows_cite_their_source_evidence(self):
        text = Path(__file__).with_name("accepted.toml").read_text(encoding="utf-8")
        entries = GATE.load_accepted(text)
        ack = entries["RUSTSEC-2026-0340", "quinn-proto", "fork-parent", "noq-proto@1.7.0"]
        for requirement in ("Repaired", "budgets.py", "upper = rtt.max(MIN_AUTOMATIC_ACK_DELAY).max(min_ack_delay)",
                            "clamp", "initial_cases.rs", "native_retention.sh:29"):
            self.assertIn(requirement, ack["reason"])

        udp = entries["RUSTSEC-2026-0538", "quinn-udp", "fork-parent", "noq-udp@1.7.0"]
        for requirement in ("Repaired", "prepare_recv", "MSG_TRUNC", "EAGAIN"):
            self.assertIn(requirement, udp["reason"])

        quinn = entries["RUSTSEC-2021-0035", "quinn", "fork-parent", "noq@1.7.0"]
        for requirement in ("UdpSocketState", "decode_socket_addr", "ss_family"):
            self.assertIn(requirement, quinn["reason"])

    def test_the_initial_packet_capacity_recipe_is_cited(self):
        text = Path(__file__).with_name("accepted.toml").read_text(encoding="utf-8")
        entries = GATE.load_accepted(text)
        initial = entries["RUSTSEC-2026-0524", "quinn-proto", "fork-parent", "noq-proto@1.7.0"]
        for requirement in ("prepare.py:58", "initial_packet_capacity",
                            "packet_builder.rs", "PROTOCOL_VIOLATION",
                            "write_acked", "CONNECTION_CLOSE",
                            "initial_cases", "proto-limits", "native_retention.sh:29"):
            self.assertIn(requirement, initial["reason"])


class ReportingStepTests(unittest.TestCase):
    locks = ("Cargo.lock", "crates/shaar-ygg-core/Cargo.lock")
    stubs = r"""
    git() { exit 99; }
    timeout() { [[ $FAIL != clone ]]; }
    python() {
        case "$2" in
            */advisories.py)
                [[ $4 != "$FAIL" ]] || return 42
                echo "report:$4" ;;
            */gate.py)
                echo "gate:${*:5}" >&2
                cat "$4" >&2
                return "$GATE_STATUS" ;;
            *) exit 98 ;;
        esac
    }
    """

    def run_step(self, full, fail="", gate_status=0):
        action = Path(__file__).with_name("action.yml").read_text(encoding="utf-8")
        step = action.split("- name: Report locked RustSec advisories", 1)[1]
        block = step.split("run: |\n", 1)[1].split("\n    - ", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            return subprocess.run(
                ["bash", "-e", "-o", "pipefail", "-c", self.stubs + textwrap.dedent(block)],
                cwd=directory, capture_output=True, text=True, timeout=10,
                env={"PATH": os.environ["PATH"], "RUNNER_TEMP": directory, "FULL": full,
                     "FAIL": fail, "GATE_STATUS": str(gate_status)})

    def test_clone_and_scan_failures_stop_before_gate(self):
        for full, status, level in (("true", 1, "error"), ("false", 0, "warning")):
            for fail in ("clone", *self.locks):
                with self.subTest(full=full, fail=fail):
                    result = self.run_step(full, fail)
                    output = result.stdout + result.stderr
                    self.assertEqual(result.returncode, status, output)
                    self.assertIn(f"::{level}::", output)
                    self.assertEqual(output.count("::error::") + output.count("::warning::"), 1)
                    self.assertNotIn("gate:", output)

    def test_gate_receives_both_reports_once_and_controls_exit_status(self):
        reports = [f"report:{lock}" for lock in self.locks]
        for full in ("true", "false"):
            for status in (0, 17):
                with self.subTest(full=full, status=status):
                    result = self.run_step(full, gate_status=status)
                    self.assertEqual(result.returncode, status, result.stderr)
                    args = f"--accepted .github/actions/dependency-advisories/accepted.toml --full {full}"
                    self.assertEqual(result.stderr.splitlines(), [f"gate:{args}", *reports])


if __name__ == "__main__":
    unittest.main()
