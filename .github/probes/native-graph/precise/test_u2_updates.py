# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""U2 precise-update lock delta tests (synthetic, offline)."""
from __future__ import annotations

import copy
import unittest

from precise import updates
import graph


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
        for key, value in package.items():
            if key not in ("name", "version", "source", "checksum", "dependencies"):
                lines.append(f'{key} = "{value}"')
    return ("\n".join(lines) + "\n").encode()


def _edge_record(key, checksum, dependencies):
    record = {"name": key[0], "version": key[1], "source": key[2]}
    if checksum is not None:
        record["checksum"] = checksum
    record["dependencies"] = list(dependencies)
    return record


def _edge_checksum(key):
    return (updates.U1_EDGE_CHECKSUMS.get(key)
            or updates.U1_ADDED_PACKAGES.get(key, {}).get("checksum")
            or "synthetic-dem-checksum")


class U2RootLockDeltaGuardTests(unittest.TestCase):
    """The root lock delta guard must admit only the exact reviewed U2 delta."""

    @staticmethod
    def _records(u1_active=False):
        base = {"name": "u2-base", "version": "1.0.0", "source": graph.REGISTRY,
                "checksum": "base", "dependencies": []}
        before, after = [dict(base)], [dict(base)]
        for table, side in ((updates.U2_REMOVED_PACKAGES, before),
                            (updates.U2_ADDED_PACKAGES, after)):
            side.extend(dict(record) for record in table.values())
        if u1_active:
            before.extend(dict(record) for record in updates.U1_REMOVED_PACKAGES.values())
            for key, record in updates.U1_ADDED_PACKAGES.items():
                expected = dict(record)
                if key in updates.U2_EDGE_CHANGES:
                    expected["dependencies"] = list(updates.U2_EDGE_CHANGES[key][1])
                after.append(expected)
            for key, (before_record, after_record) in updates.U1_EDGE_RECORDS.items():
                before.append(dict(before_record))
                if key in updates.U2_EDGE_CHANGES:
                    after.append(dict(before_record,
                                      dependencies=list(updates.U2_EDGE_CHANGES[key][1])))
                else:
                    after.append(dict(after_record))
        for key, (old_deps, new_deps) in updates.U2_EDGE_CHANGES.items():
            if u1_active and (key in updates.U1_EDGE_RECORDS
                              or key in updates.U1_ADDED_PACKAGES):
                continue
            checksum = _edge_checksum(key)
            before.append(_edge_record(key, checksum, old_deps))
            after.append(_edge_record(key, checksum, new_deps))
        return before, after

    def test_accepts_exact_u2_only_delta(self):
        before, after = self._records()
        report = graph.audit_lock_delta(_lock_bytes(before), _lock_bytes(after))
        self.assertEqual((len(report["added"]), len(report["removed"]),
                          report["source_changed"]), (3, 3, []))

    def test_accepts_combined_u1_and_u2_delta(self):
        before, after = self._records(u1_active=True)
        report = graph.audit_lock_delta(_lock_bytes(before), _lock_bytes(after))
        self.assertEqual((len(report["added"]), len(report["removed"])), (19, 8))

    def test_u1_only_delta_activates_without_u2_sets(self):
        base = {"name": "u1-base", "version": "1.0.0", "source": graph.REGISTRY,
                "checksum": "base", "dependencies": []}
        before, after = [dict(base)], [dict(base)]
        before.extend(dict(record) for record in updates.U1_REMOVED_PACKAGES.values())
        after.extend(dict(record) for record in updates.U1_ADDED_PACKAGES.values())
        for before_record, after_record in updates.U1_EDGE_RECORDS.values():
            before.append(dict(before_record))
            after.append(dict(after_record))
        report = graph.audit_lock_delta(_lock_bytes(before), _lock_bytes(after))
        self.assertEqual((len(report["added"]), len(report["removed"])), (16, 5))
        contaminated = copy.deepcopy(before)
        contaminated.extend(dict(record) for record in updates.U2_REMOVED_PACKAGES.values())
        with self.assertRaisesRegex(
                ValueError, "U2 retained lock changes must match the reviewed edge set"):
            graph.audit_lock_delta(_lock_bytes(contaminated), _lock_bytes(after))
        unrelated = copy.deepcopy(after)
        unrelated.append({"name": "u2-extra", "version": "1.0.0", "dependencies": []})
        with self.assertRaisesRegex(ValueError, "must add exactly the reviewed set"):
            graph.audit_lock_delta(_lock_bytes(before), _lock_bytes(unrelated))

    def test_fails_closed_on_u2_mutations(self):
        before, after = self._records()

        def pick(data, name, version=None):
            return next(p for p in data
                        if p["name"] == name and version in (None, p["version"]))

        mutations = (
            ("wrong-removed-checksum", "before",
             lambda d: pick(d, "url", "2.5.8").update(checksum="0" * 64),
             "U2 removed lock identity mismatch before removal"),
            ("wrong-added-checksum", "after",
             lambda d: pick(d, "serde_json", "1.0.157").update(checksum="1" * 64),
             "U2 added lock package fields mismatch"),
            ("missing-one-move", "before",
             lambda d: d.remove(pick(d, "form_urlencoded", "1.2.2")),
             "must remove exactly the reviewed set"),
            ("extra-added-identity", "after",
             lambda d: d.append({"name": "unrelated", "version": "1.0.0",
                                 "dependencies": []}),
             "must add exactly the reviewed set"),
            ("extra-field-added-record", "after",
             lambda d: pick(d, "form_urlencoded", "1.2.3").update(features=["default"]),
             "U2 added lock package fields mismatch"),
            ("drift-unchanged-identity", "after",
             lambda d: pick(d, "u2-base").update(checksum="drift"),
             "U2 retained lock changes must match the reviewed edge set"),
            ("wrong-before-array", "before",
             lambda d: pick(d, "errno").update(
                 dependencies=["libc", "windows-sys 0.61.2"]),
             "U2 retained lock changes must match the reviewed edge set"),
            ("wrong-after-array", "after",
             lambda d: pick(d, "winapi-util").update(
                 dependencies=["windows-sys 0.52.0"]),
             "U2 retained lock changes must match the reviewed edge set"),
            ("seventh-retained-change", "after",
             lambda d: pick(d, "u2-base").update(dependencies=["extra"]),
             "U2 retained lock changes must match the reviewed edge set"),
            ("uncommitted-edge-deps", "after",
             lambda d: pick(d, "data-encoding-macro-internal").update(
                 dependencies=["data-encoding", "syn 2.0.118"]),
             "U2 reviewed dependency-edge change mismatch"),
            # Checksum-known retained rows are committed whole, and the audited
            # dependency arrays still match, so the commitment check fires after
            # the edge-array check rather than the generic edge-set mismatch.
            ("retained-record-checksum", "after",
             lambda d: pick(d, "quinn-udp").update(checksum="2" * 64),
             "U2 retained lock record commitment mismatch"),
        )
        for label, side, mutate, message in mutations:
            changed = copy.deepcopy(before if side == "before" else after)
            mutate(changed)
            first = changed if side == "before" else before
            second = after if side == "before" else changed
            with (self.subTest(mutation=label),
                  self.assertRaisesRegex(ValueError, message)):
                graph.audit_lock_delta(_lock_bytes(first), _lock_bytes(second))

    def test_missing_reviewed_retained_identity_is_refused(self):
        before, after = self._records()
        name = "data-encoding-macro-internal"
        before = [p for p in before if p["name"] != name]
        after = [p for p in after if p["name"] != name]
        with self.assertRaisesRegex(ValueError, "U2 reviewed retained identity missing"):
            graph.audit_lock_delta(_lock_bytes(before), _lock_bytes(after))

    def test_one_u1_record_on_a_u2_only_lock_is_refused(self):
        before, after = self._records()
        key = next(iter(updates.U1_REMOVED_PACKAGES))
        before.append(dict(updates.U1_REMOVED_PACKAGES[key]))
        with self.assertRaises(ValueError):
            graph.audit_lock_delta(_lock_bytes(before), _lock_bytes(after))

    def test_combined_delta_rejects_composition_drift(self):
        before, after = self._records(u1_active=True)
        drifted = copy.deepcopy(after)
        next(p for p in drifted if p["name"] == "errno").update(
            dependencies=["libc", "windows-sys 0.52.0"])
        with self.assertRaisesRegex(
                ValueError, "U2 retained lock changes must match the reviewed edge set"):
            graph.audit_lock_delta(_lock_bytes(before), _lock_bytes(drifted))
        drifted = copy.deepcopy(after)
        next(p for p in drifted if p["name"] == "rustix").update(
            dependencies=["bitflags", "errno", "libc", "linux-raw-sys",
                          "windows-sys 0.52.0"])
        with self.assertRaisesRegex(ValueError, "U1 added lock package fields mismatch"):
            graph.audit_lock_delta(_lock_bytes(before), _lock_bytes(drifted))
        drifted = copy.deepcopy(after)
        next(p for p in drifted if p["name"] == "winapi-util").update(checksum="mutated")
        with self.assertRaisesRegex(
                ValueError, "U2 retained lock changes must match the reviewed edge set"):
            graph.audit_lock_delta(_lock_bytes(before), _lock_bytes(drifted))
        drifted = copy.deepcopy(after)
        next(p for p in drifted if p["name"] == "url" and p["version"] == "2.5.9")[
            "dependencies"].remove("serde_derive")
        with self.assertRaisesRegex(ValueError, "U2 added lock package fields mismatch"):
            graph.audit_lock_delta(_lock_bytes(before), _lock_bytes(drifted))


class U2StandaloneVariantTests(unittest.TestCase):
    """Per-lock U2 tables and the strict standalone audit (declared, not wired)."""

    _URL_YGG = ("form_urlencoded", "idna", "percent-encoding", "serde")
    _SJ_IROH = ("foldhash", "indexmap", "itoa", "memchr", "serde", "serde_core", "zmij")
    _OVERRIDES = {"root": {}, "ygg": {("url", "2.5.8"): _URL_YGG,
                                      ("url", "2.5.9"): _URL_YGG},
                  "iroh": {("serde_json", "1.0.154"): _SJ_IROH,
                           ("serde_json", "1.0.157"): _SJ_IROH}}
    _EDGES = {"root": 6, "ygg": 0, "iroh": 1}

    @staticmethod
    def _records(variant):
        added, removed, edges = updates.u2_standalone_tables(variant)
        base = {"name": "u2-standalone-base", "version": "1.0.0",
                "source": graph.REGISTRY, "checksum": "base", "dependencies": []}
        before, after = [dict(base)], [dict(base)]
        before.extend(dict(record) for record in removed.values())
        after.extend(dict(record) for record in added.values())
        names = {key[0] for key in updates.U2_EDGE_CHANGES if key[0] in edges}
        for key, (old_deps, new_deps) in updates.U2_EDGE_CHANGES.items():
            if key[0] not in names:
                continue
            checksum = _edge_checksum(key)
            before.append(_edge_record(key, checksum, old_deps))
            after.append(_edge_record(key, checksum, new_deps))
        return before, after, names

    def test_variant_tables_bind_exact_records(self):
        self.assertEqual(
            {(key[0], key[1]): (record["checksum"], tuple(record["dependencies"]))
             for key, record in updates.U2_ADDED_PACKAGES.items()},
            {("form_urlencoded", "1.2.3"): (
                 "afa489199eaffb1211795df1c6236ce1ad0d41a6fa45250add73e3b02420f06e",
                 ("percent-encoding",)),
             ("serde_json", "1.0.157"): (
                 "debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc",
                 ("itoa", "memchr", "serde", "serde_core", "zmij")),
             ("url", "2.5.9"): (
                 "f00cd2407bb42c0ef17be88d4cf020f5cceffd121665bac9b8b9493a369b3b1a",
                 ("form_urlencoded", "idna", "percent-encoding", "serde", "serde_derive"))})
        self.assertEqual(
            {(key[0], key[1]): (record["checksum"], tuple(record["dependencies"]))
             for key, record in updates.U2_REMOVED_PACKAGES.items()},
            {("form_urlencoded", "1.2.2"): (
                 "cb4cb245038516f5f85277875cdaa4f7d2c9a0fa0468de06ed190163b1581fcf",
                 ("percent-encoding",)),
             ("serde_json", "1.0.154"): (
                 "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6",
                 ("itoa", "memchr", "serde", "serde_core", "zmij")),
             ("url", "2.5.8"): (
                 "ff67a8a4397373c3ef660812acab3268222035010ab8680ec4215f38ba3d0eed",
                 ("form_urlencoded", "idna", "percent-encoding", "serde", "serde_derive"))})
        for variant in ("root", "ygg", "iroh"):
            added, removed, edges = updates.u2_standalone_tables(variant)
            before, after, _ = self._records(variant)
            report = updates.audit_u2_lock_delta(_lock_bytes(before),
                                                 _lock_bytes(after), variant=variant)
            with self.subTest(variant=variant):
                self.assertEqual((len(report["added"]), len(report["removed"])), (3, 3))
                for table, base in ((added, updates.U2_ADDED_PACKAGES),
                                    (removed, updates.U2_REMOVED_PACKAGES)):
                    self.assertEqual(set(table), set(base))
                    for key, record in table.items():
                        deps = self._OVERRIDES[variant].get(
                            (key[0], key[1]), base[key]["dependencies"])
                        self.assertEqual(record, dict(base[key], dependencies=list(deps)))
                self.assertEqual(len(edges), self._EDGES[variant])
        with self.assertRaises(ValueError):
            updates.u2_standalone_tables("unknown")

    def test_strict_audit_rejects_variant_drift(self):
        for variant in ("root", "ygg", "iroh"):
            before, after, _ = self._records(variant)
            drifted = copy.deepcopy(after)
            next(p for p in drifted if p["name"] == "url"
                 and p["version"] == "2.5.9")["dependencies"] = ["form_urlencoded"]
            with (self.subTest(variant=variant),
                  self.assertRaisesRegex(
                      ValueError, f"U2 {variant} added lock package fields mismatch")):
                updates.audit_u2_lock_delta(_lock_bytes(before),
                                            _lock_bytes(drifted), variant=variant)
            missing = copy.deepcopy(before)
            missing.remove(next(p for p in missing if p["name"] == "form_urlencoded"
                                and p["version"] == "1.2.2"))
            with (self.subTest(variant=variant),
                  self.assertRaisesRegex(
                      ValueError, f"U2 {variant} lock delta must remove exactly")):
                updates.audit_u2_lock_delta(_lock_bytes(missing),
                                            _lock_bytes(after), variant=variant)

    def test_strict_audit_pins_retained_changes_per_variant(self):
        before, after, names = self._records("root")
        self.assertEqual(names, {"data-encoding-macro-internal", "errno", "quinn-udp",
                                 "rustix", "rustls-platform-verifier", "winapi-util"})
        drifted = copy.deepcopy(after)
        next(p for p in drifted if p["name"] == "quinn-udp").update(checksum="mutated")
        with self.assertRaisesRegex(
                ValueError, "U2 root retained lock record commitment mismatch"):
            updates.audit_u2_lock_delta(_lock_bytes(before),
                                        _lock_bytes(drifted), variant="root")
        iroh_before, iroh_after, iroh_names = self._records("iroh")
        self.assertEqual(iroh_names, {"data-encoding-macro-internal"})
        drifted = copy.deepcopy(iroh_before)
        next(p for p in drifted
             if p["name"] == "data-encoding-macro-internal").update(checksum="mutated")
        with self.assertRaisesRegex(
                ValueError, "U2 iroh retained lock fields changed beyond dependency"):
            updates.audit_u2_lock_delta(_lock_bytes(drifted),
                                        _lock_bytes(iroh_after), variant="iroh")
        ygg_before, ygg_after, ygg_names = self._records("ygg")
        self.assertEqual(ygg_names, set())
        report = updates.audit_u2_lock_delta(_lock_bytes(ygg_before),
                                             _lock_bytes(ygg_after), variant="ygg")
        self.assertEqual(len(report["added"]), 3)


if __name__ == "__main__":
    unittest.main()
