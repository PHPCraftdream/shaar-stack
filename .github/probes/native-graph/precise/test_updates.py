# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Precise update routing, handoff, evidence and pinned root lock tests."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from precise import updates
from precise import lock_audit
import graph

REPOSITORY_ROOT = Path(__file__).resolve().parents[4]
ACTION_FILE = REPOSITORY_ROOT / ".github/actions/prepare-sources/action.yml"
YGG_MANIFEST = "crates/shaar-ygg-core/Cargo.toml"
U3_AFTER_LOCK = "577db2f656f758841b7ebabedfb6b3b15213a358"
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


class U1RootLockDeltaGuardTests(unittest.TestCase):
    """The root lock delta guard must admit only the exact reviewed U1 delta."""

    @staticmethod
    def _records():
        base = {"name": "u1-base", "version": "1.0.0", "source": graph.REGISTRY,
                "checksum": "base", "dependencies": []}
        before, after = [dict(base)], [dict(base)]
        for record in updates.U1_ADDED_PACKAGES.values():
            after.append(dict(record))
        for record in updates.U1_REMOVED_PACKAGES.values():
            before.append(dict(record))
        for before_record, after_record in updates.U1_EDGE_RECORDS.values():
            before.append(dict(before_record))
            after.append(dict(after_record))
        return before, after

    @staticmethod
    def _lock_bytes(packages):
        lines = ["version = 4"]
        for package in packages:
            lines.extend(["", "[[package]]", f'name = "{package["name"]}"',
                          f'version = "{package["version"]}"'])
            if "source" in package:
                lines.append(f'source = "{package["source"]}"')
            if "checksum" in package:
                lines.append(f'checksum = "{package["checksum"]}"')
            if "dependencies" in package:
                deps = ", ".join(f'"{dep}"' for dep in package["dependencies"])
                lines.append(f"dependencies = [{deps}]")
        return ("\n".join(lines) + "\n").encode()

    def test_accepts_exact_reviewed_delta(self):
        before, after = self._records()
        report = graph.audit_lock_delta(self._lock_bytes(before), self._lock_bytes(after))
        self.assertEqual(len(report["added"]), 16)
        self.assertEqual(len(report["removed"]), 5)
        self.assertEqual(report["source_changed"], [])

    def test_fails_closed_on_mutations(self):
        before, after = self._records()
        mutations = (
            ("added-checksum", lambda data: next(p for p in data if p["name"] == "snow")
             .update(checksum="0" * 64)),
            ("added-dependencies", lambda data: next(p for p in data if p["name"] == "snow")
             ["dependencies"].append("zeroize")),
            ("added-extra-field", lambda data: next(p for p in data if p["name"] == "cpubits")
             .update(dependencies=["cmov"])),
            ("missing-expected-change", lambda data: next(p for p in data
                                                          if p["name"] == "argon2")
             .update(dependencies=["base64ct", "blake2 0.11.0", "cpufeatures 0.3.1",
                                   "zeroize"])),
            ("unexpected-edge-change", lambda data: next(p for p in data
                                                         if p["name"] == "argon2")
             ["dependencies"].append("zeroize")),
            ("retained-field-change", lambda data: next(p for p in data
                                                        if p["name"] == "quinn-udp")
             .update(checksum="changed")),
            ("unrelated-addition", lambda data: data.append(
                {"name": "unrelated", "version": "1.0.0", "dependencies": []})),
            ("unrelated-removal", lambda data: data.remove(
                next(p for p in data if p["name"] == "u1-base"))),
        )
        for label, mutate in mutations:
            changed = copy.deepcopy(after)
            mutate(changed)
            with self.subTest(mutation=label), self.assertRaises(ValueError):
                graph.audit_lock_delta(self._lock_bytes(before), self._lock_bytes(changed))
        changed_before = copy.deepcopy(before)
        next(p for p in changed_before if p["name"] == "ctutils"
             and p["version"] == "0.4.3").update(checksum="0" * 64)
        with self.assertRaisesRegex(ValueError, "U1 removed lock identity mismatch"):
            graph.audit_lock_delta(self._lock_bytes(changed_before), self._lock_bytes(after))
        changed_before = copy.deepcopy(before)
        changed_before.remove(next(p for p in changed_before if p["name"] == "blake2"))
        with self.assertRaisesRegex(ValueError, "must remove exactly the reviewed set"):
            graph.audit_lock_delta(self._lock_bytes(changed_before), self._lock_bytes(after))

    def test_fails_when_edge_change_checksum_mutated_on_both_sides(self):
        before, after = self._records()
        changed_before, changed_after = copy.deepcopy(before), copy.deepcopy(after)
        wrong = "1" * 64
        for data in (changed_before, changed_after):
            next(p for p in data if p["name"] == "aes-gcm"
                 and p["version"] == "0.10.3").update(checksum=wrong)
        with self.assertRaisesRegex(ValueError,
                                    "U1 retained lock record commitment mismatch"):
            graph.audit_lock_delta(self._lock_bytes(changed_before),
                                   self._lock_bytes(changed_after))


class KtavRootLockDeltaGuardTests(unittest.TestCase):
    """Root-lock KTAV approval is one exact package replacement."""

    _lock_bytes = staticmethod(U1RootLockDeltaGuardTests._lock_bytes)

    @staticmethod
    def _records():
        old = {"name": "ktav", "version": "0.8.1", "source": graph.REGISTRY,
               "checksum": "7140dfe2fa6c320e74768cd6a637828c2d26f81746254f4fcd805f3993bd3fd5",
               "dependencies": ["bumpalo", "compact_str", "indexmap", "itoa", "memchr",
                               "rustc-hash", "ryu", "serde"]}
        new = dict(old, version="0.9.0",
                   checksum="5ed1219a040fa93ca1071085fd6660c94912fa911de7125ae01e2a1ca8f51257")
        base = {"name": "ktav-base", "version": "1.0.0", "source": graph.REGISTRY,
                "checksum": "base", "dependencies": []}
        return [base, old], [base, new]

    def test_accepts_exact_ktav_transition(self):
        before, after = self._records()
        report = graph.audit_lock_delta(self._lock_bytes(before), self._lock_bytes(after))
        self.assertEqual(report["added"], [("ktav", "0.9.0", graph.REGISTRY)])
        self.assertEqual(report["removed"], [("ktav", "0.8.1", graph.REGISTRY)])
        self.assertEqual(report["source_changed"], [])

    def test_rejects_ktav_transition_mutations(self):
        before, after = self._records()
        mutations = (
            ("wrong-version", "after", lambda d: next(p for p in d if p["name"] == "ktav")
             .update(version="0.9.1")),
            ("wrong-checksum", "after", lambda d: next(p for p in d if p["name"] == "ktav")
             .update(checksum="0" * 64)),
            ("extra-package", "after", lambda d: d.append(
                {"name": "extra", "version": "1.0.0", "dependencies": []})),
            ("missing-package", "before", lambda d: d.remove(
                next(p for p in d if p["name"] == "ktav"))),
            ("changed-dependencies", "after", lambda d: next(p for p in d if p["name"] == "ktav")
             ["dependencies"].append("serde_json")),
            ("second-unreviewed-change", "after", lambda d: next(
                p for p in d if p["name"] == "ktav-base").update(checksum="drift")),
        )
        for label, side, mutate in mutations:
            changed = copy.deepcopy(before if side == "before" else after)
            mutate(changed)
            first, second = (changed, after) if side == "before" else (before, changed)
            with self.subTest(mutation=label), self.assertRaises(ValueError):
                graph.audit_lock_delta(self._lock_bytes(first), self._lock_bytes(second))


class PqS1RetainedPinTests(unittest.TestCase):
    """PQ-S1 pins the hybrid-exchange route to exact reviewed lock checksums."""

    _lock_bytes = staticmethod(U1RootLockDeltaGuardTests._lock_bytes)

    @staticmethod
    def _expected_pins():
        return {
            ("aws-lc-rs", "1.18.2", graph.REGISTRY):
                {"name": "aws-lc-rs", "version": "1.18.2", "source": graph.REGISTRY,
                 "checksum":
                     "faac5829c2b74c28f830747e7818ccfb684261b5f48a1118b1e2a13d36dfab13",
                 "dependencies": ["aws-lc-sys", "zeroize"]},
            ("aws-lc-sys", "0.46.0", graph.REGISTRY):
                {"name": "aws-lc-sys", "version": "0.46.0", "source": graph.REGISTRY,
                 "checksum":
                     "f1622d8446a2d4b2ce0c7eefc73dd43a99779028d5ee5c2dd8073a658ba8a2bc",
                 "dependencies": ["cc", "cmake", "dunce", "fs_extra", "pkg-config"]},
            ("rustls", "0.23.46", graph.REGISTRY):
                {"name": "rustls", "version": "0.23.46", "source": graph.REGISTRY,
                 "checksum":
                     "48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf",
                 "dependencies": ["aws-lc-rs", "log", "once_cell", "ring",
                                  "rustls-pki-types", "rustls-webpki", "subtle",
                                  "zeroize"]},
        }

    def _records(self, broken=None):
        """Lock records carrying the exact pins; `broken` corrupts one checksum."""
        base = {"name": "pq-base", "version": "1.0.0", "source": graph.REGISTRY,
                "checksum": "base", "dependencies": []}
        pins = lock_audit.pq_s1_lock_records(graph.REGISTRY)
        before = [dict(base)] + [dict(record) for record in pins.values()]
        after = copy.deepcopy(before)
        if broken is not None:
            name, version = broken
            stale = next(record for record in after
                         if record["name"] == name and record["version"] == version)
            stale["checksum"] = "0" * 64
        return before, after

    def test_the_pin_table_holds_the_exact_reviewed_lock_records(self):
        # Copied by hand from the reviewed root Cargo.lock bytes; a wrong byte here
        # must fail this assert, not silently pass.
        self.assertEqual(lock_audit.pq_s1_lock_records(graph.REGISTRY),
                         self._expected_pins())

    def test_an_unchanged_lock_with_the_pins_passes(self):
        before, after = self._records()
        report = graph.audit_lock_delta(self._lock_bytes(before),
                                        self._lock_bytes(after))
        self.assertEqual(report["added"], [])
        self.assertEqual(report["removed"], [])

    def test_a_wrong_aws_lc_sys_checksum_fails_specifically(self):
        before, after = self._records(broken=("aws-lc-sys", "0.46.0"))
        with self.assertRaisesRegex(ValueError, "retained PQ-S1 pinned lock "
                                               "checksum mismatch: aws-lc-sys@0.46.0"):
            graph.audit_lock_delta(self._lock_bytes(before), self._lock_bytes(after))

    def test_a_wrong_aws_lc_rs_checksum_fails(self):
        before, after = self._records(broken=("aws-lc-rs", "1.18.2"))
        with self.assertRaisesRegex(ValueError, "retained PQ-S1 pinned lock "
                                               "checksum mismatch: aws-lc-rs@1.18.2"):
            graph.audit_lock_delta(self._lock_bytes(before), self._lock_bytes(after))

    def test_a_wrong_rustls_checksum_fails(self):
        before, after = self._records(broken=("rustls", "0.23.46"))
        with self.assertRaisesRegex(ValueError, "retained PQ-S1 pinned lock "
                                               "checksum mismatch: rustls@0.23.46"):
            graph.audit_lock_delta(self._lock_bytes(before), self._lock_bytes(after))

    def test_an_after_lock_without_the_pins_passes(self):
        base = {"name": "pq-base", "version": "1.0.0", "source": graph.REGISTRY,
                "checksum": "base", "dependencies": []}
        report = graph.audit_lock_delta(self._lock_bytes([dict(base)]),
                                        self._lock_bytes([dict(base)]))
        self.assertEqual(report["added"], [])
        self.assertEqual(report["removed"], [])


class IsolatedLoaderTests(unittest.TestCase):
    """graph.py loaded by file path must audit the U1 delta without sys.path help."""

    _records = staticmethod(U1RootLockDeltaGuardTests._records)
    _lock_bytes = staticmethod(U1RootLockDeltaGuardTests._lock_bytes)

    @staticmethod
    def _load_graph_by_path():
        path = Path(__file__).resolve().parents[1] / "graph.py"
        spec = importlib.util.spec_from_file_location("publisher_lock_graph", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_file_loaded_graph_audits_lock_delta_and_rejects_mutation(self):
        # Emulate .github/ci/ci_tests/test_workflow.py's isolated caller without path masking:
        # strip any pre-seeded path/module state (including the native-graph directory
        # that precise/updates.py inserts and the cached `precise.updates`), then load
        # graph.py by file path and audit while still isolated.
        saved_path = list(sys.path)
        module_names = ("graph", "precise", "precise.updates")
        saved_modules = {name: sys.modules[name]
                         for name in module_names if name in sys.modules}
        for name in module_names:
            sys.modules.pop(name, None)
        native_graph = Path(__file__).resolve().parents[1]
        try:
            sys.path[:] = [entry for entry in sys.path
                           if Path(entry).resolve() != native_graph]
            module = self._load_graph_by_path()
            before, after = self._records()
            report = module.audit_lock_delta(self._lock_bytes(before),
                                             self._lock_bytes(after))
            self.assertEqual(len(report["added"]), 16)
            self.assertEqual(len(report["removed"]), 5)
            mutated = copy.deepcopy(after)
            next(p for p in mutated if p["name"] == "snow")["dependencies"].append("zeroize")
            with self.assertRaises(ValueError):
                module.audit_lock_delta(self._lock_bytes(before), self._lock_bytes(mutated))
        finally:
            # Drop test-created entries (including publisher_lock_* and any modules
            # re-imported during the call), then restore only names actually present.
            for name in module_names:
                sys.modules.pop(name, None)
            sys.modules.update(saved_modules)
            sys.path[:] = saved_path


class U3RootLockTests(unittest.TestCase):
    @staticmethod
    def _canonical_lock(raw: bytes) -> bytes:
        """A uniform CRLF checkout holds the same reviewed lock; only the fixture canonicalizes."""
        if raw.count(b"\r\n") != raw.count(b"\n"):
            return raw
        return raw.replace(b"\r\n", b"\n")

    @classmethod
    def setUpClass(cls):
        cls.before = subprocess.check_output(
            ["git", "show", f"{lock_audit.U3_BASE}:Cargo.lock"], cwd=REPOSITORY_ROOT)
        cls.after = subprocess.check_output(
            ["git", "show", f"{U3_AFTER_LOCK}:Cargo.lock"], cwd=REPOSITORY_ROOT)

    def test_pinned_root_transition(self):
        self.assertEqual(hashlib.sha256(self.before).hexdigest(), lock_audit.U3_BEFORE)
        self.assertEqual(hashlib.sha256(self.after).hexdigest(), lock_audit.U3_AFTER)
        result = graph.audit_lock_delta(self.before, self.after)
        self.assertEqual((len(result["added"]), len(result["removed"]),
                          result["source_changed"]), (15, 22, []))
        self.assertIn(("noq-proto", "1.7.0", "path"), result["added"])
        self.assertIn(("iroh-base", "1.3.0", graph.REGISTRY), result["removed"])
        old = graph.lock_packages(tomllib.loads(self.before.decode()))
        new = graph.lock_packages(tomllib.loads(self.after.decode()))
        self.assertEqual(result["added"], sorted(new.keys() - old.keys()))
        self.assertEqual(result["removed"], sorted(old.keys() - new.keys()))
        self.assertEqual(sum(old[k] != new[k] for k in old.keys() & new.keys()), 11)

    def test_crlf_checkout_canonicalizes_to_the_pinned_snapshot(self):
        crlf = self.after.replace(b"\n", b"\r\n")
        self.assertNotEqual(crlf, self.after)
        self.assertEqual(self._canonical_lock(crlf), self.after)
        self.assertEqual(hashlib.sha256(self._canonical_lock(crlf)).hexdigest(),
                         lock_audit.U3_AFTER)
        with self.assertRaisesRegex(ValueError, "U3"):
            graph.audit_lock_delta(self.before, crlf)
        mixed = self.after.replace(b"\n", b"\r\n", 1)
        self.assertEqual(self._canonical_lock(mixed), mixed)

    def test_rejects_unpinned_snapshots_and_reverse_transition(self):
        for before, after in ((self.before + b"\n", self.after),
                              (self.before, self.after + b"\n"),
                              (self.after, self.before)):
            with self.subTest(digest=hashlib.sha256(before).hexdigest()):
                with self.assertRaisesRegex(ValueError, "U3"):
                    graph.audit_lock_delta(before, after)

    def test_rejects_record_and_edge_drift(self):
        for historical, name, old, new in (
                (True, "aes", b'checksum = "', b'checksum = "0'),
                (False, "slotmap", b'checksum = "', b'checksum = "0'),
                (False, "netdev", b'source = "', b'source = "other-'),
                (False, "iroh", b'"backon",', b'"backon", "backon",'),
                (False, "iroh-base", b'"tracing",', b''),
                (False, "snow", b'"aes-gcm"', b'"aes-gcm 0.11.1"'),
                (False, "n0-mainline", b'"lru 0.18.5"', b'"lru 0.19.2"'),
                (False, "data-encoding-macro-internal", b'"syn 3.0.9"', b'"syn 2.0.119"'),
                (False, "chrono", b'"js-sys",', b'"js-sys", "js-sys",'),
                (False, "reqwest", b'"h2",\n "http",', b'"http",\n "h2",'),
                (False, "rustls", b'checksum = "', b'checksum = "0')):
            with self.subTest(package=name):
                snapshot = self.before if historical else self.after
                marker = f'[[package]]\nname = "{name}"\n'.encode()
                prefix, rest = snapshot.split(marker, 1)
                body, suffix = rest.split(b'[[package]]', 1)
                self.assertIn(old, body)
                changed = prefix + marker + body.replace(old, new, 1) + b'[[package]]' + suffix
                with self.assertRaisesRegex(ValueError, "U3"):
                    graph.audit_lock_delta(changed if historical else self.before,
                                           self.after if historical else changed)


def load_tests(loader, tests, pattern):
    """Selector contract: PRECISE_U3_ONLY runs only U3RootLockTests."""
    return loader.loadTestsFromTestCase(U3RootLockTests) if os.environ.get("PRECISE_U3_ONLY") else tests


if __name__ == "__main__":
    unittest.main()
