# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Precise update routing, handoff, and evidence tests (synthetic, offline)."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sys
import tempfile
import tomllib
import types
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from precise import updates

REPOSITORY_ROOT = Path(__file__).resolve().parents[4]
ACTION_FILE = REPOSITORY_ROOT / ".github/actions/prepare-sources/action.yml"
YGG_MANIFEST = "crates/shaar-ygg-core/Cargo.toml"
YGG_ENTRY = f"{YGG_MANIFEST}|demo@1.0.0|1.0.1"
ROOT_ENTRY = "Cargo.toml|demo@1.0.0|1.0.1"
INTERMEDIATE_ROOT_LOCK = (
    b"version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n"
    b"checksum = \"i\"\n")
ORIGINAL_YGG_LOCK = (
    b"version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n"
    b"checksum = \"a\"\n")
ROOT_LOCK = b"version = 4\n"
FINAL_ROOT_LOCK = (
    b"version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.1\"\n"
    b"checksum = \"b\"\n")
UPDATED_YGG_LOCK = (
    b"version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.1\"\n"
    b"checksum = \"b\"\n")


class PreciseUpdatesTests(unittest.TestCase):
    def test_precise_updates_parse_argv_and_evidence_contract(self):
        good = {"manifest": "Cargo.toml", "name": "demo", "old": "1.0.0", "new": "1.0.1"}
        self.assertEqual(updates.parse_precise_updates("Cargo.toml|demo@1.0.0|1.0.1"), [good])
        self.assertEqual(updates.parse_precise_updates(
            "Cargo.toml|demo@1.0.0-rc.1|1.0.2+build.5")[0]["new"], "1.0.2+build.5")
        self.assertEqual(updates.precise_update_argv(good),
                         ["cargo", "update", "--manifest-path", "Cargo.toml",
                          "-p", "demo@1.0.0", "--precise", "1.0.1"])
        bad = [
            ("unknown-manifest", "crates/other/Cargo.toml|demo@1.0.0|1.0.1"),
            ("duplicate-package", "Cargo.toml|demo@1.0.0|1.0.1;Cargo.toml|demo@2.0.0|2.0.1"),
            ("traverse", "../Cargo.toml|demo@1.0.0|1.0.1"), ("range", "Cargo.toml|demo@1.0.0|1.x"),
            ("operator", "Cargo.toml|demo@>=1.0.0|1.0.1"), ("empty", "Cargo.toml|@1.0.0|1.0.1"),
            ("padded-manifest", " Cargo.toml|demo@1.0.0|1.0.1"),
            ("padded-version", "Cargo.toml|demo@1.0.0 |1.0.1"),
            ("nine-entries", ";".join(
                f"crates/shaar-ygg-core/Cargo.toml|p{i}@1.0.0|1.0.1" for i in range(9))),
            ("prerelease-zero", "Cargo.toml|demo@1.0.0-01.2|1.0.2"),
        ]
        for case, text in bad:
            with self.subTest(case=case), self.assertRaises(ValueError):
                updates.parse_precise_updates(text)
        lock = b'[[package]]\nname = "demo"\nversion = "1.0.0"\nchecksum = "a"\n'
        updated = lock.replace(b'"1.0.0"\nchecksum = "a"', b'"1.0.1"\nchecksum = "c"')
        entry = {"manifest": "Cargo.toml", "name": "demo", "old": "1.0.0", "new": "1.0.1"}
        record = dict(entry, index=0, argv=updates.precise_update_argv(entry),
                      exit_code=0, status="succeeded", log="precise-00-demo.log")
        with tempfile.TemporaryDirectory() as logs_dir:
            summary = updates.write_precise_evidence(
                Path(logs_dir), [entry], [record],
                {"Cargo.toml": lock}, lambda manifest: updated)
            report = json.loads((Path(logs_dir) / "precise-updates.json").read_text())
            self.assertEqual([item["status"] for item in report["entries"]], ["succeeded"])
            self.assertEqual(summary["workspace_deltas"], report["workspace_deltas"])
            delta = report["workspace_deltas"]["Cargo.toml"]
            self.assertEqual(delta["before_sha256"], hashlib.sha256(lock).hexdigest())
            self.assertEqual(delta["after_sha256"], hashlib.sha256(updated).hexdigest())
            self.assertEqual([(c["name"], c["version"], c["checksum"], c["status"])
                              for c in delta["changed"]],
                             [("demo", "1.0.0", "a", "removed"), ("demo", "1.0.1", "c", "added")])
            for item in report["entries"]:
                self.assertNotIn("changed", item)

    def test_checksum_only_identity_change_is_reported(self):
        before = (b"version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n"
                  b"checksum = \"a\"\n")
        after = before.replace(b"checksum = \"a\"", b"checksum = \"c\"")
        entry = {"manifest": "Cargo.toml", "name": "demo", "old": "1.0.0", "new": "1.0.0"}
        record = dict(entry, index=0, argv=updates.precise_update_argv(entry),
                      exit_code=0, status="succeeded", log="precise-00-demo.log")
        with tempfile.TemporaryDirectory() as logs_dir:
            summary = updates.write_precise_evidence(
                Path(logs_dir), [entry], [record],
                {"Cargo.toml": before}, lambda manifest: after)
            changed = summary["workspace_deltas"]["Cargo.toml"]["changed"]
            self.assertEqual([(c["name"], c["version"], c["checksum"], c["status"])
                              for c in changed],
                             [("demo", "1.0.0", "a", "removed"), ("demo", "1.0.0", "c", "added")])

    def _standalone_environment(self, temporary, runner, precise_updates=YGG_ENTRY):
        import ci
        root = Path(temporary)
        destination = root / "target/native-graph"
        destination.mkdir(parents=True)
        (root / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")
        (root / "Cargo.lock").write_bytes(ROOT_LOCK)
        ygg_dir = root / "crates/shaar-ygg-core"
        ygg_dir.mkdir(parents=True)
        ygg_lock = ygg_dir / "Cargo.lock"
        ygg_lock.write_bytes(ORIGINAL_YGG_LOCK)
        receipt_path = destination / "ci-receipt.json"
        commands = []
        return (ci, root, destination, ygg_lock, receipt_path, commands,
                patch.multiple(ci, ROOT=root, DESTINATION=destination,
                               LOGS=destination / "logs", RECEIPT=receipt_path,
                               COMMANDS=commands),
                patch.dict(os.environ, {"PRECISE_UPDATES": precise_updates}),
                patch.object(ci, "ensure_sources"),
                patch.object(ci.subprocess, "run", side_effect=runner))

    def test_resolver_hands_original_ygg_lock_bytes_to_apply(self):
        import ci
        seen = []
        apply_calls = []
        real_apply = ci.apply_precise_updates

        def spy(root_lock):
            apply_calls.append(root_lock)
            return real_apply(root_lock)

        expected_argv = updates.precise_update_argv(
            {"manifest": YGG_MANIFEST, "name": "demo",
             "old": "1.0.0", "new": "1.0.1"})

        def runner(argv, **kwargs):
            self.assertEqual(argv, expected_argv)
            seen.append(argv)
            ygg_lock_path = (ci.ROOT / YGG_MANIFEST).parent / "Cargo.lock"
            self.assertEqual(ygg_lock_path.read_bytes(), ORIGINAL_YGG_LOCK)
            ygg_lock_path.write_bytes(UPDATED_YGG_LOCK)
            return types.SimpleNamespace(stdout=b"", stderr=b"", returncode=0)

        with tempfile.TemporaryDirectory() as temporary:
            (ci, root, destination, ygg_lock, receipt_path, commands, *context) = \
                self._standalone_environment(temporary, runner)
            apply_spy = patch.object(ci, "apply_precise_updates", side_effect=spy)
            with contextlib.ExitStack() as stack:
                for manager in (*context, apply_spy):
                    stack.enter_context(manager)
                receipt = ci.resolve_candidate()
                self.assertEqual(apply_calls, [ROOT_LOCK])
                self.assertEqual(seen, [expected_argv])
                self.assertFalse(receipt["accepted"])
                self.assertEqual(receipt["scope"], "standalone-precise")
                self.assertEqual((destination / "Cargo.candidate.lock").read_bytes(), ROOT_LOCK)
                self.assertEqual((destination / "Cargo.before.lock").read_bytes(), ROOT_LOCK)
                precise = receipt["precise_updates"]
                delta = precise["workspace_deltas"][YGG_MANIFEST]
                self.assertEqual(delta["before_sha256"],
                                 hashlib.sha256(ORIGINAL_YGG_LOCK).hexdigest())
                self.assertEqual(delta["after_sha256"],
                                 hashlib.sha256(UPDATED_YGG_LOCK).hexdigest())
                self.assertEqual([(c["name"], c["version"], c["checksum"], c["status"])
                                  for c in delta["changed"]],
                                 [("demo", "1.0.0", "a", "removed"),
                                  ("demo", "1.0.1", "b", "added")])
                before_files = list((destination / "logs").glob("precise-*.before.lock"))
                self.assertEqual([path.read_bytes() for path in before_files], [ORIGINAL_YGG_LOCK])
                logs = destination / "logs"
                ygg_before = logs / "precise-crates__shaar-ygg-core__Cargo.before.lock"
                self.assertEqual(ygg_before.read_bytes(), ORIGINAL_YGG_LOCK)
                ygg_after = logs / "precise-crates__shaar-ygg-core__Cargo.after.lock"
                self.assertEqual(ygg_after.read_bytes(), UPDATED_YGG_LOCK)

    def test_standalone_request_skips_root_audit_and_metadata(self):
        def runner(argv, **kwargs):
            self.assertEqual(argv[:2], ["cargo", "update"])
            return types.SimpleNamespace(stdout=b"", stderr=b"", returncode=0)

        import graph
        with tempfile.TemporaryDirectory() as temporary:
            (ci, root, destination, ygg_lock, receipt_path, commands, *context) = \
                self._standalone_environment(temporary, runner)
            guards = [patch.object(graph, name, side_effect=AssertionError(
                f"root {name} must not run for standalone requests"))
                for name in ("audit_product_workspace", "audit_product_metadata",
                             "audit_candidate_metadata", "audit_lock_delta")]
            with contextlib.ExitStack() as stack:
                for manager in (*context, *guards):
                    stack.enter_context(manager)
                receipt = ci.resolve_candidate()
                self.assertFalse(receipt["accepted"])
                self.assertEqual(receipt["mode"], "candidate-resolution-not-acceptance")
                self.assertEqual(receipt["before_sha256"], receipt["after_sha256"])
                self.assertNotIn("delta", receipt)
                self.assertEqual((destination / "Cargo.before.lock").read_bytes(), ROOT_LOCK)
                self.assertEqual((destination / "Cargo.candidate.lock").read_bytes(), ROOT_LOCK)
                record = json.loads(receipt_path.read_text(encoding="utf-8"))
                self.assertFalse(record["accepted"])
                self.assertEqual([command["argv"] for command in record["commands"]],
                                 [["cargo", "update", "--manifest-path", YGG_MANIFEST,
                                   "-p", "demo@1.0.0", "--precise", "1.0.1"]])

    def test_failed_precise_update_persists_command_evidence(self):
        def runner(argv, **kwargs):
            return types.SimpleNamespace(stdout=b"boom-out", stderr=b"boom-err",
                                         returncode=1)

        with tempfile.TemporaryDirectory() as temporary:
            (ci, root, destination, ygg_lock, receipt_path, commands, *context) = \
                self._standalone_environment(temporary, runner)
            with contextlib.ExitStack() as stack:
                for manager in context:
                    stack.enter_context(manager)
                with self.assertRaises(RuntimeError):
                    ci.resolve_candidate()
                record = json.loads(receipt_path.read_text(encoding="utf-8"))
                self.assertFalse(record["accepted"])
                self.assertEqual(record["mode"], "candidate-resolution-failed")
                entry = record["precise_updates"]["entries"][0]
                self.assertEqual(entry["status"], "failed")
                self.assertEqual(entry["exit_code"], 1)
                self.assertEqual(entry["argv"],
                                 ["cargo", "update", "--manifest-path", YGG_MANIFEST,
                                  "-p", "demo@1.0.0", "--precise", "1.0.1"])
                self.assertEqual(entry["stdout_log"], "precise-00-demo.log")
                self.assertEqual(entry["stdout_sha256"], hashlib.sha256(b"boom-out").hexdigest())
                self.assertEqual(entry["stderr_sha256"], hashlib.sha256(b"boom-err").hexdigest())
                report = json.loads((destination / "logs" / "precise-updates.json")
                                    .read_text(encoding="utf-8"))
                self.assertEqual(report["entries"][0]["status"], "failed")
                self.assertEqual(report["entries"][0]["stdout_sha256"], entry["stdout_sha256"])

    def test_root_request_binds_after_snapshot_to_candidate_bytes(self):
        """Metadata rewrites the root lock; the precise after snapshot must match it."""
        def runner(argv, **kwargs):
            if argv[1] == "update":
                self.assertEqual(argv, ["cargo", "update", "--manifest-path", "Cargo.toml",
                                        "-p", "demo@1.0.0", "--precise", "1.0.1"])
                (ci.ROOT / "Cargo.lock").write_bytes(INTERMEDIATE_ROOT_LOCK)
                return types.SimpleNamespace(stdout=b"", stderr=b"", returncode=0)
            self.assertEqual(argv[:2], ["cargo", "metadata"])
            self.assertEqual((ci.ROOT / "Cargo.lock").read_bytes(), INTERMEDIATE_ROOT_LOCK)
            (ci.ROOT / "Cargo.lock").write_bytes(FINAL_ROOT_LOCK)
            metadata = json.dumps({"packages": [], "resolve": {"nodes": []}}).encode()
            return types.SimpleNamespace(stdout=metadata, stderr=b"", returncode=0)

        import graph
        with tempfile.TemporaryDirectory() as temporary:
            (ci, root, destination, ygg_lock, receipt_path, commands, *context) = \
                self._standalone_environment(temporary, runner, precise_updates=ROOT_ENTRY)
            guards = [patch.object(graph, name,
                                   return_value={} if name == "audit_lock_delta" else None)
                for name in ("audit_product_workspace", "audit_product_metadata",
                             "audit_candidate_metadata", "audit_lock_delta")]
            with contextlib.ExitStack() as stack:
                for manager in (*context, *guards):
                    stack.enter_context(manager)
                receipt = ci.resolve_candidate()
                candidate = (destination / "Cargo.candidate.lock").read_bytes()
                self.assertEqual(candidate, FINAL_ROOT_LOCK)
                self.assertEqual(receipt["after_sha256"],
                                 hashlib.sha256(candidate).hexdigest())
                precise = receipt["precise_updates"]
                self.assertEqual(sorted(precise["workspace_deltas"]), ["Cargo.toml"])
                delta = precise["workspace_deltas"]["Cargo.toml"]
                self.assertEqual(delta["after_sha256"],
                                 hashlib.sha256(candidate).hexdigest())
                self.assertEqual(delta["before_sha256"],
                                 hashlib.sha256(ROOT_LOCK).hexdigest())
                self.assertEqual(delta["delta"], receipt["delta"])
                after_snapshot = destination / "logs" / "precise-Cargo.after.lock"
                self.assertEqual(after_snapshot.read_bytes(), candidate)
                persisted = json.loads((destination / "logs" / "precise-updates.json")
                                       .read_text(encoding="utf-8"))
                self.assertEqual(
                    persisted["workspace_deltas"]["Cargo.toml"]["after_sha256"],
                    hashlib.sha256(candidate).hexdigest())
                self.assertEqual(
                    persisted["workspace_deltas"]["Cargo.toml"]["delta"], receipt["delta"])

    def test_malformed_root_candidate_keeps_hashes_and_reports_parse_error(self):
        """A malformed candidate must not break evidence: hashes bind exact bytes."""
        malformed = b"not valid toml {{{\n[[package\nname = \"demo\"\n"

        def runner(argv, **kwargs):
            if argv[1] == "update":
                (ci.ROOT / "Cargo.lock").write_bytes(INTERMEDIATE_ROOT_LOCK)
                return types.SimpleNamespace(stdout=b"", stderr=b"", returncode=0)
            self.assertEqual(argv[:2], ["cargo", "metadata"])
            (ci.ROOT / "Cargo.lock").write_bytes(malformed)
            metadata = json.dumps({"packages": [], "resolve": {"nodes": []}}).encode()
            return types.SimpleNamespace(stdout=metadata, stderr=b"", returncode=0)

        import graph
        with tempfile.TemporaryDirectory() as temporary:
            (ci, root, destination, ygg_lock, receipt_path, commands, *context) = \
                self._standalone_environment(temporary, runner, precise_updates=ROOT_ENTRY)
            guards = [patch.object(graph, name)
                      for name in ("audit_product_workspace", "audit_product_metadata",
                                   "audit_candidate_metadata")]
            with contextlib.ExitStack() as stack:
                for manager in (*context, *guards):
                    stack.enter_context(manager)
                with self.assertRaises(tomllib.TOMLDecodeError):
                    ci.resolve_candidate()
                record = json.loads(receipt_path.read_text(encoding="utf-8"))
                self.assertFalse(record["accepted"])
                candidate = (destination / "Cargo.candidate.lock").read_bytes()
                self.assertEqual(candidate, malformed)
                delta = record["precise_updates"]["workspace_deltas"]["Cargo.toml"]
                self.assertEqual(delta["after_sha256"],
                                 hashlib.sha256(malformed).hexdigest())
                self.assertEqual(delta["before_sha256"],
                                 hashlib.sha256(ROOT_LOCK).hexdigest())
                self.assertEqual(delta["changed"], [])
                self.assertEqual(delta["changed_error"], "TOMLDecodeError")

    def test_prepare_action_preserves_precise_lock_branch_contract(self):
        """The action's resolve-only lock step is a strict text-level contract."""
        text = ACTION_FILE.read_text(encoding="utf-8")
        self.assertTrue(text.strip())
        start = text.index('if [[ -n "$PRECISE_UPDATES_INPUT" ]]; then')
        end = text.index("\n        fi\n", start)
        branch = text[start:end]
        nonempty, empty = branch.split("else\n", 1)
        self.assertIn('cp crates/shaar-ygg-core/Cargo.lock "$lock"', nonempty)
        self.assertNotIn("generate-lockfile", nonempty)
        self.assertIn("cargo generate-lockfile --manifest-path "
                      "crates/shaar-ygg-core/Cargo.toml", empty)
        self.assertIn('cp crates/shaar-ygg-core/Cargo.lock "$lock"', empty)

    def test_apply_precise_empty_input_is_inert(self):
        import ci
        with tempfile.TemporaryDirectory() as temporary:
            logs = Path(temporary) / "logs"
            logs.mkdir(parents=True)
            with (patch.dict(os.environ, {"PRECISE_UPDATES": ""}),
                  patch.multiple(ci, LOGS=logs, COMMANDS=[]),
                  patch.object(ci.subprocess, "run",
                               side_effect=AssertionError("cargo must not run"))):
                self.assertIsNone(ci.apply_precise_updates(b""))
            self.assertEqual(list(logs.glob("*")), [])


if __name__ == "__main__":
    unittest.main()
