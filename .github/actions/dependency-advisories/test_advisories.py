"""Contract tests for the bounded RustSec advisory reader."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import advisories as AUDIT


def lockfile(packages):
    sections = [
        'version = 4\n',
        *[
            '[[package]]\n'
            f'name = "{name}"\n'
            f'version = "{version}"\n'
            for name, version in packages
        ],
    ]
    return "\n".join(sections).encode("utf-8")


def advisory(
    identifier, package, *, patched=(), unaffected=(), informational=None, withdrawn=None
):
    rows = [
        "```toml",
        "[advisory]",
        f'id = "{identifier}"',
        f'package = "{package}"',
        'date = "2024-01-02"',
    ]
    if informational is not None:
        rows.append(f'informational = "{informational}"')
    if withdrawn is not None:
        rows.append(f'withdrawn = "{withdrawn}"')
    rows.extend(("", "[versions]"))
    for field, values in (("patched", patched), ("unaffected", unaffected)):
        if values:
            quoted = ", ".join(f'"{value}"' for value in values)
            rows.append(f"{field} = [{quoted}]")
    rows.append("```")
    return ("\n".join(rows) + "\n").encode("utf-8")


class AdvisoryContractTests(unittest.TestCase):
    def test_comparison_operators_cover_inclusive_and_exclusive_endpoints(self):
        cases = (
            (">= 1.2.3", "1.2.2", False),
            (">= 1.2.3", "1.2.3", True),
            (">= 1.2.3", "1.2.4", True),
            ("> 1.2.3", "1.2.2", False),
            ("> 1.2.3", "1.2.3", False),
            ("> 1.2.3", "1.2.4", True),
            ("< 1.2.3", "1.2.2", True),
            ("< 1.2.3", "1.2.3", False),
            ("< 1.2.3", "1.2.4", False),
            ("<= 1.2.3", "1.2.2", True),
            ("<= 1.2.3", "1.2.3", True),
            ("<= 1.2.3", "1.2.4", False),
            ("= 1.2.3", "1.2.3", True),
            ("= 1.2.3", "1.2.4", False),
            ("1.2.3", "1.2.3", True),
            ("1.2.3", "1.2.4", True),
            ("1.2.3", "2.0.0", False),
        )
        for requirement, candidate, expected in cases:
            with self.subTest(requirement=requirement, candidate=candidate):
                self.assertEqual(
                    AUDIT.matches_requirement(candidate, requirement), expected
                )

    def test_comma_joined_comparators_are_conjunctive(self):
        requirement = ">= 1.2.3, < 2.0.0"
        self.assertTrue(AUDIT.matches_requirement("1.5.0", requirement))
        self.assertFalse(AUDIT.matches_requirement("1.2.2", requirement))
        self.assertFalse(AUDIT.matches_requirement("2.0.0", requirement))

    def test_prerelease_order_and_cargo_prerelease_gating(self):
        ordered = (
            "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
            "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
        )
        for first, second in zip(ordered, ordered[1:]):
            left = AUDIT.parse_version(first)
            right = AUDIT.parse_version(second)
            self.assertLess(AUDIT.compare_versions(left, right), 0)
        self.assertEqual(
            AUDIT.compare_versions(
                AUDIT.parse_version("1.0.0+build.1"),
                AUDIT.parse_version("1.0.0+build.2"),
            ),
            0,
        )
        self.assertTrue(
            AUDIT.matches_requirement("1.0.0-beta.2", ">= 1.0.0-beta")
        )
        self.assertFalse(
            AUDIT.matches_requirement("1.0.0-beta.2", ">= 1.0.0")
        )
        self.assertFalse(
            AUDIT.matches_requirement("1.0.0-beta.2", ">= 0.9.0")
        )
        self.assertFalse(
            AUDIT.matches_requirement("1.0.0-beta.2", "< 1.0.0-alpha")
        )
        self.assertTrue(
            AUDIT.matches_requirement("1.0.0-beta.2", ">= 1.0.0-alpha")
        )

    def test_caret_ranges_use_major_minor_and_patch_zero_rules(self):
        self.assertTrue(AUDIT.matches_requirement("1.9.9", "^1.2.3"))
        self.assertFalse(AUDIT.matches_requirement("1.2.2", "^1.2.3"))
        self.assertTrue(AUDIT.matches_requirement("1.2.3", "^1.2.3"))
        self.assertFalse(AUDIT.matches_requirement("2.0.0", "^1.2.3"))
        self.assertTrue(AUDIT.matches_requirement("0.2.9", "^0.2.3"))
        self.assertFalse(AUDIT.matches_requirement("0.3.0", "^0.2.3"))
        self.assertFalse(AUDIT.matches_requirement("0.0.3", "^0.0.4"))
        self.assertTrue(AUDIT.matches_requirement("0.0.4", "^0.0.4"))
        self.assertFalse(AUDIT.matches_requirement("0.0.5", "^0.0.4"))

    def test_tilde_three_component_ends_at_next_minor(self):
        self.assertTrue(AUDIT.matches_requirement("3.4.99", "~3.4.2"))
        self.assertTrue(AUDIT.matches_requirement("3.4.2", "~3.4.2"))
        self.assertFalse(AUDIT.matches_requirement("3.5.0", "~3.4.2"))
        self.assertFalse(AUDIT.matches_requirement("3.4.1", "~3.4.2"))

    def test_complete_synthetic_scan_with_withdrawal_and_informational_kinds(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            database = root / "db"
            lock.write_bytes(lockfile([
                ("alpha", "1.2.0"), ("alpha", "1.3.0"), ("beta", "0.2.0"),
            ]))
            alpha = database / "crates" / "alpha"
            beta = database / "crates" / "beta"
            alpha.mkdir(parents=True)
            beta.mkdir(parents=True)
            (alpha / "RUSTSEC-2024-0001.md").write_bytes(advisory(
                "RUSTSEC-2024-0001", "alpha", patched=[">= 1.3.0"]
            ))
            (alpha / "RUSTSEC-2024-0002.md").write_bytes(advisory(
                "RUSTSEC-2024-0002", "alpha", unaffected=["= 1.2.0"],
                informational="unmaintained",
            ))
            (alpha / "RUSTSEC-2024-0003.md").write_bytes(advisory(
                "RUSTSEC-2024-0003", "alpha", informational="unsound"
            ))
            (alpha / "RUSTSEC-2024-0004.md").write_bytes(advisory(
                "RUSTSEC-2024-0004", "alpha", informational="other"
            ))
            (alpha / "RUSTSEC-2024-0005.md").write_bytes(advisory(
                "RUSTSEC-2024-0005", "alpha", withdrawn="2024-02-01"
            ))
            (alpha / "RUSTSEC-2024-0006.md").write_text(
                "```toml\n[advisory\nid = nope\n```\n", encoding="utf-8"
            )
            (beta / "RUSTSEC-2024-0007.md").write_bytes(advisory(
                "RUSTSEC-2024-0007", "beta"
            ))
            vulnerabilities, warnings, malformed = AUDIT.scan(lock, database)
        self.assertEqual(vulnerabilities, [
            "advisory id=RUSTSEC-2024-0001 package=alpha version=1.2.0 "
            "kind=vulnerability",
            "advisory id=RUSTSEC-2024-0007 package=beta version=0.2.0 "
            "kind=vulnerability",
        ])
        self.assertEqual(warnings, [
            "advisory id=RUSTSEC-2024-0002 package=alpha version=1.3.0 "
            "kind=unmaintained",
            "advisory id=RUSTSEC-2024-0003 package=alpha version=1.2.0 "
            "kind=unsound",
            "advisory id=RUSTSEC-2024-0003 package=alpha version=1.3.0 "
            "kind=unsound",
            "advisory id=RUSTSEC-2024-0004 package=alpha version=1.2.0 "
            "kind=notice",
            "advisory id=RUSTSEC-2024-0004 package=alpha version=1.3.0 "
            "kind=notice",
        ])
        self.assertEqual(len(malformed), 1)
        report = AUDIT.format_report(vulnerabilities, warnings)
        self.assertLess(report.index("warnings:"), report.index(warnings[0]))
        self.assertIn("summary: vulnerabilities=2 warnings=5", report)

    def test_unaffected_ranges_take_precedence_over_patched_ranges(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            database = root / "db"
            lock.write_bytes(lockfile([("alpha", "1.0.0")]))
            package = database / "crates" / "alpha"
            package.mkdir(parents=True)
            (package / "RUSTSEC-2024-0001.md").write_bytes(advisory(
                "RUSTSEC-2024-0001", "alpha", patched=[">= 1.0.0"],
                unaffected=["= 1.0.0"],
            ))
            vulnerabilities, warnings, malformed = AUDIT.scan(lock, database)
        self.assertEqual((vulnerabilities, warnings, malformed), ([], [], []))

    def test_malformed_advisory_is_skipped_without_aborting_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            database = root / "db"
            lock.write_bytes(lockfile([("alpha", "1.0.0")]))
            package = database / "crates" / "alpha"
            package.mkdir(parents=True)
            (package / "RUSTSEC-2024-0001.md").write_text(
                "not a front matter document", encoding="utf-8"
            )
            (package / "RUSTSEC-2024-0002.md").write_bytes(advisory(
                "RUSTSEC-2024-0002", "alpha"
            ))
            vulnerabilities, warnings, malformed = AUDIT.scan(lock, database)
        self.assertEqual(len(vulnerabilities), 1)
        self.assertEqual(warnings, [])
        self.assertEqual(len(malformed), 1)

    def test_lock_size_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            lock.write_bytes(lockfile([("alpha", "1.0.0")]))
            database = root / "db"
            (database / "crates").mkdir(parents=True)
            with patch.object(AUDIT, "MAX_LOCK_BYTES", lock.stat().st_size - 1):
                with self.assertRaisesRegex(AUDIT.ScanError, "Cargo.lock"):
                    AUDIT.scan(lock, database)

    def test_advisory_file_size_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            lock.write_bytes(lockfile([("alpha", "1.0.0")]))
            database = root / "db"
            package = database / "crates" / "alpha"
            package.mkdir(parents=True)
            path = package / "RUSTSEC-2024-0001.md"
            path.write_bytes(advisory("RUSTSEC-2024-0001", "alpha"))
            with patch.object(AUDIT, "MAX_ADVISORY_BYTES", path.stat().st_size - 1):
                with self.assertRaisesRegex(AUDIT.ScanError, "advisory exceeds"):
                    AUDIT.scan(lock, database)

    def test_candidate_file_count_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            lock.write_bytes(lockfile([("alpha", "1.0.0")]))
            database = root / "db"
            package = database / "crates" / "alpha"
            package.mkdir(parents=True)
            for index in range(2):
                (package / f"RUSTSEC-2024-000{index + 1}.md").write_bytes(b"bad")
            with patch.object(AUDIT, "MAX_ADVISORY_FILES", 1):
                with self.assertRaisesRegex(AUDIT.ScanError, "candidate count"):
                    AUDIT.scan(lock, database)

    def test_aggregate_lock_and_advisory_read_budget_is_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            lock.write_bytes(lockfile([("alpha", "1.0.0")]))
            database = root / "db"
            package = database / "crates" / "alpha"
            package.mkdir(parents=True)
            content = advisory("RUSTSEC-2024-0001", "alpha")
            (package / "RUSTSEC-2024-0001.md").write_bytes(content)
            budget = lock.stat().st_size + len(content) - 1
            with patch.object(AUDIT, "MAX_TOTAL_BYTES", budget):
                with self.assertRaisesRegex(AUDIT.ScanError, "read limit"):
                    AUDIT.scan(lock, database)

    def test_symbolic_link_advisories_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            lock.write_bytes(lockfile([("alpha", "1.0.0")]))
            database = root / "db"
            package = database / "crates" / "alpha"
            package.mkdir(parents=True)
            target = root / "outside.md"
            target.write_bytes(advisory("RUSTSEC-2024-0001", "alpha"))
            link = package / "RUSTSEC-2024-0001.md"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symbolic links unavailable")
            with self.assertRaisesRegex(AUDIT.ScanError, "not a regular file"):
                AUDIT.scan(lock, database)

    def test_invalid_lock_and_missing_database_root_are_scan_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            lock.write_text("invalid = [", encoding="utf-8")
            with self.assertRaisesRegex(AUDIT.ScanError, "invalid Cargo.lock"):
                AUDIT.scan(lock, root / "missing")
            lock.write_bytes(lockfile([("../escape", "1.0.0")]))
            with self.assertRaisesRegex(AUDIT.ScanError, "safe path component"):
                AUDIT.scan(lock, root / "missing")

    def test_findings_exit_success_and_scan_errors_exit_nonzero(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            lock.write_bytes(lockfile([("alpha", "1.0.0")]))
            database = root / "db"
            package = database / "crates" / "alpha"
            package.mkdir(parents=True)
            (package / "RUSTSEC-2024-0001.md").write_bytes(advisory(
                "RUSTSEC-2024-0001", "alpha"
            ))
            self.assertEqual(
                AUDIT.main(["--lock", str(lock), "--database", str(database)]), 0
            )
            self.assertEqual(AUDIT.main([
                "--lock", str(lock), "--database", str(root / "missing")
            ]), 2)


if __name__ == "__main__":
    unittest.main()
