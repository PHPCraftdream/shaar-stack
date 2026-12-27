"""Contract tests for the parent advisories of locked forks."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import advisories as AUDIT
import gate
from test_advisories import advisory, lockfile


class ForkParentTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.lock = root / "Cargo.lock"
        self.database = root / "db"
        self.crates = self.database / "crates"
        self.crates.mkdir(parents=True)

    def read_report(self, locked):
        self.lock.write_bytes(lockfile(locked))
        output = StringIO()
        with redirect_stdout(output):
            status = AUDIT.main(["--lock", str(self.lock), "--database", str(self.database)])
        self.assertEqual(status, 0)
        return output.getvalue().splitlines()

    def full_gate(self, locked, reviews=""):
        report = self.lock.parent / "report.txt"
        accepted = self.lock.parent / "accepted.toml"
        report.write_text("\n".join(self.read_report(locked)), encoding="utf-8")
        accepted.write_text(reviews, encoding="utf-8")
        output = StringIO()
        with patch.dict(gate.os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            with redirect_stdout(output), redirect_stderr(StringIO()):
                status = gate.main([
                    "--report", str(report), "--accepted", str(accepted), "--full", "true",
                ], today=date(2024, 2, 1))
        return status, output.getvalue()

    def test_source_binding_forces_unreadable_for_registry_build(self):
        package = self.crates / "quinn-proto"
        package.mkdir()
        (package / "RUSTSEC-2026-0524.md").write_bytes(advisory(
            "RUSTSEC-2026-0524", "quinn-proto"
        ))
        self.lock.write_text(
            'version = 4\n'
            '[[package]]\nname = "noq-proto"\nversion = "1.7.0"\n',
            encoding="utf-8",
        )
        records = AUDIT.fork_parent_records(self.lock, self.database)
        self.assertEqual(records, [
            "advisory id=RUSTSEC-2026-0524 package=quinn-proto "
            "version=noq-proto@1.7.0 kind=fork-parent",
        ])
        self.lock.write_text(
            'version = 4\n'
            '[[package]]\nname = "noq-proto"\nversion = "1.7.0"\n'
            'source = "registry+https://example.test/alt"\n',
            encoding="utf-8",
        )
        records = AUDIT.fork_parent_records(self.lock, self.database)
        self.assertEqual(records, [
            "advisory id=RUSTSEC-2026-0524 package=quinn-proto "
            "version=noq-proto@1.7.0 kind=unreadable",
        ])

    def test_full_gate_distinguishes_builds_of_the_same_fork_version(self):
        parent = self.crates / "quinn"
        parent.mkdir()
        (parent / "RUSTSEC-2024-0001.md").write_bytes(advisory(
            "RUSTSEC-2024-0001", "quinn"
        ))
        reviews = '''
[[accepted]]
id = "RUSTSEC-2024-0001"
package = "quinn"
kind = "fork-parent"
fork = "noq@1.3.0"
reason = "Reviewed synthetic fork"
expires = 2024-03-01
'''
        plain = ("noq", "1.3.0")
        status, output = self.full_gate([plain], reviews)
        self.assertEqual(status, 0)
        self.assertIn("noq@1.3.0 (fork-parent): accepted until", output)
        status, output = self.full_gate([
            ("noq", "1.3.0+Build.002"), plain, ("noq", "1.3.0+Build.001"),
        ], reviews)
        self.assertEqual(status, 1)
        self.assertIn("noq@1.3.0 (fork-parent): accepted until", output)
        self.assertIn("noq@1.3.0+Build.001 (fork-parent): NOT ACCEPTED", output)
        self.assertIn("noq@1.3.0+Build.002 (fork-parent): NOT ACCEPTED", output)

    def test_full_gate_rejects_unreviewed_mainline_parent(self):
        parent = self.crates / "mainline"
        parent.mkdir()
        (parent / "RUSTSEC-2024-0001.md").write_bytes(advisory(
            "RUSTSEC-2024-0001", "mainline", patched=(">=0",)
        ))
        status, output = self.full_gate([("n0-mainline", "0.7.0")])
        self.assertEqual(status, 1)
        self.assertIn(
            "RUSTSEC-2024-0001 mainline n0-mainline@0.7.0 (fork-parent): NOT ACCEPTED",
            output,
        )

    def test_locked_fork_lists_parent_advisories_whatever_its_version(self):
        package = self.crates / "quinn-proto"
        package.mkdir()
        (package / "RUSTSEC-2024-0001.md").write_bytes(advisory(
            "RUSTSEC-2024-0001", "quinn-proto", patched=(">=0.1.0",)
        ))
        (package / "RUSTSEC-2024-0002.md").write_bytes(advisory(
            "RUSTSEC-2024-0002", "quinn-proto", withdrawn="2024-02-03"
        ))
        (package / "RUSTSEC-2024-0003.md").write_bytes(b"broken")
        report = self.read_report([("noq-proto", "1.3.0"), ("noq-proto", "1.2.0")])
        self.assertEqual(report, [
            "vulnerabilities:", "warnings:",
            "advisory id=RUSTSEC-2024-0001 package=quinn-proto version=noq-proto@1.2.0 kind=fork-parent",
            "advisory id=RUSTSEC-2024-0001 package=quinn-proto version=noq-proto@1.3.0 kind=fork-parent",
            "advisory id=RUSTSEC-2024-0003 package=quinn-proto version=noq-proto@1.2.0 kind=unreadable",
            "advisory id=RUSTSEC-2024-0003 package=quinn-proto version=noq-proto@1.3.0 kind=unreadable",
            "summary: vulnerabilities=0 warnings=4 skipped=0",
        ])

    def test_all_quinn_parents_and_malformed_direct_record_in_reader_output(self):
        for parent in ("quinn", "quinn-proto", "quinn-udp"):
            package = self.crates / parent
            package.mkdir()
            (package / "RUSTSEC-2024-0001.md").write_bytes(advisory(
                "RUSTSEC-2024-0001", parent, unaffected=(">=0",)
            ))
        direct = self.crates / "noq"
        direct.mkdir()
        (direct / "RUSTSEC-2024-0002.md").write_bytes(b"broken")
        (self.crates / "quinn-udp" / "RUSTSEC-bad id.md").write_bytes(b"broken")
        with redirect_stderr(StringIO()):
            report = self.read_report([
                ("noq", "1.3.0"), ("noq-proto", "1.3.0"), ("noq-udp", "1.3.0"),
            ])
        self.assertEqual(report, [
            "vulnerabilities:", "warnings:",
            "advisory id=RUSTSEC-2024-0002 package=noq version=1.3.0 kind=unreadable",
            "advisory id=RUSTSEC-2024-0001 package=quinn version=noq@1.3.0 kind=fork-parent",
            "advisory id=RUSTSEC-2024-0001 package=quinn-proto version=noq-proto@1.3.0 kind=fork-parent",
            "advisory id=RUSTSEC-2024-0001 package=quinn-udp version=noq-udp@1.3.0 kind=fork-parent",
            "advisory id=RUSTSEC-bad_id package=quinn-udp version=noq-udp@1.3.0 kind=unreadable",
            "summary: vulnerabilities=0 warnings=5 skipped=1",
        ])

    def test_absent_fork_and_absent_parent_directory_are_silent(self):
        package = self.crates / "quinn-proto"
        package.mkdir()
        (package / "RUSTSEC-2024-0001.md").write_bytes(b"broken")
        self.assertEqual(self.read_report([("n0-mainline", "0.7.0")]), [
            "vulnerabilities:", "warnings:", "summary: vulnerabilities=0 warnings=0 skipped=0",
        ])

    def test_parent_directory_errors_fail_the_scan(self):
        self.lock.write_bytes(lockfile([("noq", "1.3.0")]))
        parent = self.crates / "quinn"
        parent.mkdir()
        original = AUDIT.os.lstat

        def inspect(path):
            if Path(path) == parent:
                raise PermissionError("denied")
            return original(path)

        with patch.object(AUDIT.os, "lstat", side_effect=inspect):
            with self.assertRaisesRegex(AUDIT.ScanError, "cannot inspect package directory quinn"):
                AUDIT.fork_parent_records(self.lock, self.database)
        with patch.object(AUDIT.os, "scandir", side_effect=PermissionError("denied")):
            with self.assertRaisesRegex(AUDIT.ScanError, "cannot read package directory quinn"):
                AUDIT.fork_parent_records(self.lock, self.database)


if __name__ == "__main__":
    unittest.main()
