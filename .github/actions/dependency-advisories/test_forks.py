"""Contract tests for the parent advisories of locked forks."""

from pathlib import Path
import tempfile
import unittest

import advisories as AUDIT
from test_advisories import advisory, lockfile


class ForkParentTests(unittest.TestCase):
    def records(self, locked):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            lock.write_bytes(lockfile(locked))
            package = root / "db" / "crates" / "quinn-proto"
            package.mkdir(parents=True)
            (package / "RUSTSEC-2024-0001.md").write_bytes(advisory(
                "RUSTSEC-2024-0001", "quinn-proto", patched=(">=0.1.0",)
            ))
            (package / "RUSTSEC-2024-0002.md").write_bytes(advisory(
                "RUSTSEC-2024-0002", "quinn-proto", withdrawn="2024-02-03"
            ))
            (package / "RUSTSEC-2024-0003.md").write_text("broken", encoding="utf-8")
            found = AUDIT.fork_parent_records(lock, root / "db")
            vulnerabilities = AUDIT.scan(lock, root / "db")[0]
        self.assertEqual(vulnerabilities, [])
        return found

    def test_locked_fork_lists_parent_advisories_whatever_its_version(self):
        self.assertEqual(self.records([("noq-proto", "1.3.0")]), [
            "parent advisory, check by hand: id=RUSTSEC-2024-0001 "
            "fork=noq-proto parent=quinn-proto",
            "parent advisory, check by hand: id=RUSTSEC-2024-0003 "
            "fork=noq-proto parent=quinn-proto",
        ])

    def test_absent_fork_and_absent_parent_directory_are_silent(self):
        self.assertEqual(self.records([("alpha", "1.0.0")]), [])
        self.assertEqual(self.records([("n0-mainline", "0.7.0")]), [])


if __name__ == "__main__":
    unittest.main()
