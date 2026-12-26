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

    def test_partial_versions_zero_fill_and_optional_whitespace(self):
        self.assertTrue(AUDIT.matches_requirement("2.5.0", ">= 2"))
        self.assertFalse(AUDIT.matches_requirement("1.9.9", ">=2"))
        self.assertTrue(AUDIT.matches_requirement("0.22.9", "< 0.23"))
        self.assertFalse(AUDIT.matches_requirement("0.23.0", "<0.23"))
        self.assertTrue(AUDIT.matches_requirement("1.9.9", "^1.2"))
        self.assertFalse(AUDIT.matches_requirement("2.0.0", "^1.2"))
        self.assertTrue(AUDIT.matches_requirement("0.22.5", ">= 0.20, < 0.23"))
        self.assertFalse(AUDIT.matches_requirement("0.19.0", ">= 0.20, < 0.23"))
        self.assertFalse(AUDIT.matches_requirement("0.23.0", ">= 0.20, < 0.23"))

    def test_malformed_requirement_forms_raise_instead_of_matching(self):
        for requirement in ("", "   ", ">= ", "banana", ">= <2.0.0", "=1.2.3.4"):
            with self.subTest(requirement=requirement):
                with self.assertRaises(ValueError):
                    AUDIT.matches_requirement("1.0.0", requirement)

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
            vulnerabilities, warnings, skipped, malformed = AUDIT.scan(lock, database)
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
            "advisory id=RUSTSEC-2024-0006 package=alpha version=1.2.0 kind=unreadable",
            "advisory id=RUSTSEC-2024-0006 package=alpha version=1.3.0 kind=unreadable",
        ])
        self.assertEqual(len(malformed), 1)
        self.assertEqual(skipped, 2)
        report = AUDIT.format_report(vulnerabilities, warnings, skipped)
        self.assertLess(report.index("warnings:"), report.index(warnings[0]))
        self.assertIn("summary: vulnerabilities=2 warnings=7 skipped=2", report)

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
            vulnerabilities, warnings, skipped, malformed = AUDIT.scan(lock, database)
        self.assertEqual((vulnerabilities, warnings, malformed), ([], [], []))
        self.assertEqual(skipped, 0)

    def test_malformed_advisory_is_reported_without_aborting_scan(self):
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
            vulnerabilities, warnings, skipped, malformed = AUDIT.scan(lock, database)
        self.assertEqual(len(vulnerabilities), 1)
        self.assertEqual(warnings, [
            "advisory id=RUSTSEC-2024-0001 package=alpha version=1.0.0 kind=unreadable",
        ])
        self.assertEqual(len(malformed), 1)
        self.assertEqual(skipped, 1)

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

    def scan_crate(self, versions, crate, advisory_bytes, filename=None):
        if filename is None:
            identifier = advisory_bytes.split(b'id = "', 1)[1].split(b'"', 1)[0]
            filename = identifier.decode("ascii") + ".md"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            database = root / "db"
            lock.write_bytes(lockfile([(crate, version) for version in versions]))
            package = database / "crates" / crate
            package.mkdir(parents=True)
            (package / filename).write_bytes(advisory_bytes)
            return AUDIT.scan(lock, database)

    def test_ed25519_dalek_boundary_versions_scanned_against_patched(self):
        vulnerabilities, warnings, skipped, malformed = self.scan_crate(
            ["1.0.1", "2.0.0", "3.0.0"],
            "ed25519-dalek",
            advisory("RUSTSEC-2024-0001", "ed25519-dalek", patched=[">= 2"]),
        )
        self.assertEqual(malformed, [])
        self.assertEqual(skipped, 0)
        self.assertEqual(warnings, [])
        self.assertEqual(vulnerabilities, [
            "advisory id=RUSTSEC-2024-0001 package=ed25519-dalek "
            "version=1.0.1 kind=vulnerability",
        ])

    def test_libp2p_core_boundaries_across_patched_and_unaffected(self):
        vulnerabilities, warnings, skipped, malformed = self.scan_crate(
            ["0.2.0", "0.3.0", "0.7.0", "0.7.1", "0.8.0", "0.8.1", "0.9.0"],
            "libp2p-core",
            advisory(
                "RUSTSEC-2024-0002",
                "libp2p-core",
                patched=["^0.7.1", ">= 0.8.1"],
                unaffected=["< 0.3"],
            ),
        )
        self.assertEqual(malformed, [])
        self.assertEqual(skipped, 0)
        self.assertEqual(warnings, [])
        self.assertEqual(vulnerabilities, [
            "advisory id=RUSTSEC-2024-0002 package=libp2p-core "
            "version=0.3.0 kind=vulnerability",
            "advisory id=RUSTSEC-2024-0002 package=libp2p-core "
            "version=0.7.0 kind=vulnerability",
            "advisory id=RUSTSEC-2024-0002 package=libp2p-core "
            "version=0.8.0 kind=vulnerability",
        ])

    def test_ring_boundary_versions_scanned_against_patched(self):
        vulnerabilities, warnings, skipped, malformed = self.scan_crate(
            ["0.16.20", "0.17.0", "0.17.14"],
            "ring",
            advisory(
                "RUSTSEC-2024-0003",
                "ring",
                patched=(),
                unaffected=[">= 0.17"],
            ),
        )
        self.assertEqual(malformed, [])
        self.assertEqual(skipped, 0)
        self.assertEqual(warnings, [])
        self.assertEqual(vulnerabilities, [
            "advisory id=RUSTSEC-2024-0003 package=ring "
            "version=0.16.20 kind=vulnerability",
        ])

    def test_rustls_boundary_versions_scanned_against_patched(self):
        vulnerabilities, warnings, skipped, malformed = self.scan_crate(
            ["0.22.99", "0.23.12", "0.23.13", "0.23.15", "0.23.17", "0.23.18"],
            "rustls",
            advisory(
                "RUSTSEC-2024-0004",
                "rustls",
                patched=[">= 0.23.18"],
                unaffected=[">= 0.23, < 0.23.13", "< 0.23"],
            ),
        )
        self.assertEqual(malformed, [])
        self.assertEqual(skipped, 0)
        self.assertEqual(warnings, [])
        self.assertEqual(vulnerabilities, [
            "advisory id=RUSTSEC-2024-0004 package=rustls "
            "version=0.23.13 kind=vulnerability",
            "advisory id=RUSTSEC-2024-0004 package=rustls "
            "version=0.23.15 kind=vulnerability",
            "advisory id=RUSTSEC-2024-0004 package=rustls "
            "version=0.23.17 kind=vulnerability",
        ])

    def test_spin_any_version_is_unaffected_with_trailing_comment(self):
        text = "\n".join([
            "```toml",
            "[advisory]",
            'id = "RUSTSEC-2019-0031"',
            'package = "spin"',
            'date = "2019-08-11"',
            'informational = "unmaintained"',
            "",
            "[versions]",
            'unaffected = [">= 0"] # workaround for yanked = true not removing '
            'the advisory',
            "```",
            "",
        ])
        vulnerabilities, warnings, skipped, malformed = self.scan_crate(
            ["0.0.0", "0.5.2", "0.9.0", "1.0.0"], "spin", text.encode("utf-8"),
            filename="RUSTSEC-2019-0031.md",
        )
        self.assertEqual(malformed, [])
        self.assertEqual(skipped, 0)
        self.assertEqual(vulnerabilities, [])
        self.assertEqual(warnings, [])

    def test_tokio_rustls_boundaries_across_two_patched_ranges(self):
        vulnerabilities, warnings, skipped, malformed = self.scan_crate(
            ["0.12.2", "0.12.3", "0.13.0", "0.13.1"],
            "tokio-rustls",
            advisory(
                "RUSTSEC-2024-0005",
                "tokio-rustls",
                patched=[">= 0.12.3, < 0.13.0", ">= 0.13.1"],
            ),
        )
        self.assertEqual(malformed, [])
        self.assertEqual(skipped, 0)
        self.assertEqual(warnings, [])
        self.assertEqual(vulnerabilities, [
            "advisory id=RUSTSEC-2024-0005 package=tokio-rustls "
            "version=0.12.2 kind=vulnerability",
            "advisory id=RUSTSEC-2024-0005 package=tokio-rustls "
            "version=0.13.0 kind=vulnerability",
        ])

    def test_malformed_requirements_are_reported_as_unreadable(self):
        invalid = (">= ", "banana", "1.2.3.4", ">= <2.0.0")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "Cargo.lock"
            database = root / "db"
            lock.write_bytes(lockfile([("alpha", "1.0.0")]))
            package = database / "crates" / "alpha"
            package.mkdir(parents=True)
            for index, requirement in enumerate(invalid):
                identifier = f"RUSTSEC-2024-{index + 6:04d}"
                text = "\n".join([
                    "```toml",
                    "[advisory]",
                    f'id = "{identifier}"',
                    'package = "alpha"',
                    'date = "2024-01-02"',
                    "",
                    "[versions]",
                    f'patched = ["{requirement}"]',
                    "```",
                    "",
                ])
                (package / f"{identifier}.md").write_text(text, encoding="utf-8")
            vulnerabilities, warnings, skipped, malformed = AUDIT.scan(lock, database)
        self.assertEqual(vulnerabilities, [])
        self.assertEqual(warnings, [
            f"advisory id=RUSTSEC-2024-{number:04d} package=alpha version=1.0.0 "
            "kind=unreadable" for number in range(6, 10)
        ])
        self.assertEqual(skipped, len(invalid))
        self.assertEqual(len(malformed), len(invalid))
        for message in malformed:
            self.assertIn("invalid versions.patched requirement", message)


    def test_partial_gt_excludes_zero_filled_low_values(self):
        cases = (
            (">1.2", "1.2.99", False),
            (">1.2", "1.2.1", False),
            (">1.2", "1.3.0", True),
            (">1.2", "1.2.999", False),
            (">1", "1.99.99", False),
            (">1", "1.0.1", False),
            (">1", "2.0.0", True),
            (">1", "1.9.9", False),
        )
        for requirement, candidate, expected in cases:
            with self.subTest(requirement=requirement, candidate=candidate):
                self.assertEqual(
                    AUDIT.matches_requirement(candidate, requirement), expected
                )

    def test_partial_le_excludes_bumped_upper(self):
        cases = (
            ("<=1.2", "1.2.99", True),
            ("<=1.2", "1.2.0", True),
            ("<=1.2", "1.2.1", True),
            ("<=1.2", "1.3.0", False),
            ("<=1", "1.99.99", True),
            ("<=1", "1.0.0", True),
            ("<=1", "1.0.1", True),
            ("<=1", "2.0.0", False),
        )
        for requirement, candidate, expected in cases:
            with self.subTest(requirement=requirement, candidate=candidate):
                self.assertEqual(
                    AUDIT.matches_requirement(candidate, requirement), expected
                )

    def test_partial_eq_spans_the_component_interval(self):
        cases = (
            ("=1.2", "1.2.0", True),
            ("=1.2", "1.2.1", True),
            ("=1.2", "1.2.99", True),
            ("=1.2", "1.3.0", False),
            ("=1.2", "1.1.9", False),
            ("=1", "1.0.0", True),
            ("=1", "1.0.1", True),
            ("=1", "1.99.99", True),
            ("=1", "2.0.0", False),
            ("=1", "0.9.9", False),
        )
        for requirement, candidate, expected in cases:
            with self.subTest(requirement=requirement, candidate=candidate):
                self.assertEqual(
                    AUDIT.matches_requirement(candidate, requirement), expected
                )

    def test_caret_partial_ranges_bump_leftmost_specified_component(self):
        cases = (
            ("^1", "1.0.0", True),
            ("^1", "0.9.9", False),
            ("^1", "2.0.0", False),
            ("^1", "1.99.99", True),
            ("^1.2", "1.2.9", True),
            ("^1.2", "1.9.9", True),
            ("^1.2", "1.3.0", True),
            ("^1.2", "2.0.0", False),
            ("^1.2", "1.1.9", False),
            ("^0", "0.0.0", True),
            ("^0", "0.99.99", True),
            ("^0", "1.0.0", False),
            ("^0", "0.0.1", True),
            ("^0.0", "0.0.99", True),
            ("^0.0", "0.1.0", False),
            ("^0.0", "0.0.1", True),
            ("^0.2", "0.2.9", True),
            ("^0.2", "0.3.0", False),
            ("^0.2", "0.1.9", False),
            ("^0.0.3", "0.0.3", True),
            ("^0.0.3", "0.0.4", False),
            ("^0.0.3", "0.0.5", False),
            ("^0.0.3", "0.0.2", False),
        )
        for requirement, candidate, expected in cases:
            with self.subTest(requirement=requirement, candidate=candidate):
                self.assertEqual(
                    AUDIT.matches_requirement(candidate, requirement), expected
                )

    def test_tilde_partial_and_full_ranges_end_at_next_minor_or_major(self):
        cases = (
            ("~1", "1.0.0", True),
            ("~1", "1.9.9", True),
            ("~1", "2.0.0", False),
            ("~1", "0.9.9", False),
            ("~1.2", "1.2.0", True),
            ("~1.2", "1.2.99", True),
            ("~1.2", "1.3.0", False),
            ("~1.2", "1.1.9", False),
            ("~1.2.3", "1.2.3", True),
            ("~1.2.3", "1.2.99", True),
            ("~1.2.3", "1.3.0", False),
            ("~1.2.3", "1.2.2", False),
        )
        for requirement, candidate, expected in cases:
            with self.subTest(requirement=requirement, candidate=candidate):
                self.assertEqual(
                    AUDIT.matches_requirement(candidate, requirement), expected
                )

    def test_partial_prerelease_targets_are_rejected(self):
        for requirement in (
            ">1.2-beta",
            ">1.2-rc.1",
            "<=1-alpha",
            "=0.3-x.7",
            "^2-pre",
            "~1-b",
            "1.2-beta",
        ):
            with self.subTest(requirement=requirement):
                with self.assertRaises(ValueError):
                    AUDIT.matches_requirement("1.2.3", requirement)
        with self.assertRaises(ValueError):
            AUDIT.parse_requirement_target("1.2-beta")[0]
        with self.assertRaises(ValueError):
            AUDIT.parse_requirement_target("2-rc.1")

    def test_full_prerelease_targets_and_gating_still_match(self):
        self.assertTrue(AUDIT.matches_requirement("1.2.0-beta.1", ">=1.2.0-beta"))
        self.assertFalse(AUDIT.matches_requirement("1.2.0-beta.1", "=1.2.0"))
        self.assertTrue(AUDIT.matches_requirement("1.2.0-beta.1", ">1.2.0-beta"))
        self.assertFalse(AUDIT.matches_requirement("1.2.0-beta", ">1.2.0-beta"))
        self.assertTrue(AUDIT.matches_requirement("1.3.0", ">1.2.0"))

    def test_partial_bounds_combine_in_comma_clauses(self):
        self.assertTrue(AUDIT.matches_requirement("1.5.0", ">1.2, <2"))
        self.assertFalse(AUDIT.matches_requirement("1.2.5", ">1.2, <2"))
        self.assertFalse(AUDIT.matches_requirement("2.0.0", ">1.2, <2"))
        self.assertTrue(AUDIT.matches_requirement("0.23.5", ">=0.23, <=0.24"))
        self.assertFalse(AUDIT.matches_requirement("0.25.0", ">=0.23, <=0.24"))

    def test_exact_full_comparator_semantics_survive_bounds_representation(self):
        cases = (
            (">1.2.3", "1.2.3", False),
            (">1.2.3", "1.2.4", True),
            ("<=>1.2.3", None, None),
            ("<1.2.3", "1.2.3", False),
            ("<=1.2.3", "1.2.3", True),
            ("<=1.2.3", "1.2.4", False),
            ("=1.2.3", "1.2.3", True),
            ("=1.2.3", "1.2.4", False),
            ("^1.2.3", "2.0.0", False),
            ("~1.2.3", "1.3.0", False),
        )
        for requirement, candidate, expected in cases:
            if expected is None:
                with self.assertRaises(ValueError):
                    AUDIT.matches_requirement("1.2.3", requirement)
                continue
            with self.subTest(requirement=requirement, candidate=candidate):
                self.assertEqual(
                    AUDIT.matches_requirement(candidate, requirement), expected
                )


if __name__ == "__main__":
    unittest.main()
