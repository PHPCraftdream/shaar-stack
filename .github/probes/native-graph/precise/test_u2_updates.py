# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""U2 precise-update lock delta tests (synthetic, offline)."""
from __future__ import annotations

import copy
import re
import unittest

from precise import updates
import graph
from baseline import ygg_closure as ygg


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
        with self.assertRaisesRegex(ValueError, "U2 reviewed retained identity missing"):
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


class U2ClosureBindingTests(unittest.TestCase):
    """The Yggdrasil closure admits only the exact precise U2 identity pairs."""

    @staticmethod
    def _parsed(feats):
        return (None, {}, {}, None, dict(feats), {}, {}, "")

    def _inputs(self):
        old, new = ygg.U2_OLD_KEYS, ygg.U2_NEW_KEYS
        return ({"approved_route": self._parsed({old["url"]: ("default",), old["form_urlencoded"]: ()}),
                 "candidate": self._parsed({new["url"]: ("default",), new["form_urlencoded"]: (),
                                            new["serde_json"]: ()})},
                {"approved_route": [], "candidate": []})

    def test_pairs_are_exactly_the_precise_u2_identities(self):
        def identities(table):
            return {key[0]: key[:2] + (key[2] + ":" + record["checksum"],)
                    for key, record in table.items()}
        removed, added = identities(updates.U2_REMOVED_PACKAGES), identities(updates.U2_ADDED_PACKAGES)
        self.assertEqual(ygg.U2_PAIRS, {name: (removed[name], added[name]) for name in removed})

    def test_reviewed_u2_identities_are_canonicalized_onto_the_control(self):
        parsed, units = self._inputs()
        normalized, normalized_units = ygg.comparison_inputs(parsed, units)
        control = parsed["approved_route"][4]
        self.assertEqual(normalized["candidate"][4], {**control, ygg.U2_OLD_KEYS["serde_json"]: ()})
        self.assertEqual(normalized_units, units)

    def test_u2_checksum_partial_and_control_drift_are_rejected(self):
        old, new = ygg.U2_OLD_KEYS, ygg.U2_NEW_KEYS

        def wrong_checksum(feats):
            feats.pop(new["url"])
            feats[new["url"][:2] + (graph.REGISTRY + ":" + "0" * 64,)] = ()

        for mutate, message in (
                (wrong_checksum, "U2 candidate identity set is not the reviewed new identity set"),
                (lambda feats: feats.pop(new["form_urlencoded"]),
                 "U2 candidate identity set is not the reviewed new identity set"),
                (lambda feats: feats.update({old["url"]: ()}),
                 "U2 candidate identity set is not the reviewed new identity set")):
            parsed, units = self._inputs()
            mutate(parsed["candidate"][4])
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                ygg.comparison_inputs(parsed, units)
        parsed, units = self._inputs()
        parsed["approved_route"][4][new["url"]] = ()
        with self.assertRaisesRegex(ValueError, "U2 control identity set is not the reviewed old identity set"):
            ygg.comparison_inputs(parsed, units)

    def test_u2_edge_retarget_is_canonicalized_only_with_the_exact_identity(self):
        old, new = ygg.U2_OLD_KEYS, ygg.U2_NEW_KEYS

        def parsed(version, feats):
            packages = {"shaar": {"name": "shaar", "version": "0.1.0"},
                        "url": {"name": "url", "version": version}}
            nodes = {"shaar": {"deps": [{"pkg": "url", "dep_kinds": [{"kind": None}]}]},
                     "url": {"deps": []}}
            return (None, packages, nodes, {"id": "shaar"}, dict(feats), {}, {}, "")

        control, candidate = parsed("2.5.8", {old["url"]: ()}), parsed("2.5.9", {new["url"]: ()})
        ygg.check_edges(control, candidate)
        with self.assertRaisesRegex(ValueError, "unapproved dependency edge removal: shaar -> url"):
            ygg.check_edges(control, parsed("2.5.9", {}))

    def test_control_comparison_checks_raw_edges_before_u2_normalization(self):
        import features

        old, new, registry = ygg.U2_OLD_KEYS, ygg.U2_NEW_KEYS, graph.REGISTRY
        closure = {key + (registry + ":" + checksum,): () for key, checksum in ygg.REG.items()}
        closure.update({key + ("path:prepared:" + key[0] + "@" + key[1] + ":archive="
                               + ygg.PREPARED_ARCHIVE + ":recipe=" + ygg.PREPARED_RECIPE,): ()
                        for key in ygg.PREPARED.items()})
        closure[ygg.WORKSPACE + ("path:workspace:" + "@".join(ygg.WORKSPACE),)] = ()
        # The candidate carries the NEW identity of a moved package, never the old one.
        moved = {key[:2] for key in old.values()}
        closure = {key: value for key, value in closure.items() if key[:2] not in moved}

        def parsed(feats, syn):
            packages = {"shaar": {"name": "shaar", "version": "0.1.0"},
                        "stable": {"name": "syn", "version": "2.0.118"},
                        "helper": {"name": "data-encoding-macro-internal", "version": "0.1.19"},
                        "target": {"name": "syn", "version": syn}}
            nodes = {"shaar": {"deps": [{"pkg": "stable", "dep_kinds": [{"kind": None}]},
                                        {"pkg": "helper", "dep_kinds": [{"kind": None}]}]},
                     "stable": {"deps": []},
                     "helper": {"deps": [{"pkg": "target", "dep_kinds": [{"kind": None}]}]},
                     "target": {"deps": []}}
            return (None, packages, nodes, {"id": "shaar"}, dict(feats), {}, {}, "")

        # The exact reviewed sets: every old identity in the control, every new one in the candidate.
        old_set = {key: () for key, _ in ygg.U2_PAIRS.values() if key[:2] not in ygg.CLOSURE}
        control = parsed({**old_set, old["url"]: ("default",)}, "3.0.9")
        candidate = parsed({**{key: () for key in new.values()}, new["url"]: ("default",),
                            **closure}, "2.0.119")
        units = {"approved_route": [], "candidate": []}
        features._candidate_matches_control(
            {"approved_route": control, "candidate": candidate}, units)
        wrong = copy.deepcopy(({"approved_route": control, "candidate": candidate}, units))
        wrong[0]["candidate"][1]["target"]["version"] = "2.0.118"
        with self.assertRaisesRegex(ValueError, "unapproved dependency edge removal: "
                                                "data-encoding-macro-internal -> syn"):
            features._candidate_matches_control(*wrong)

    @staticmethod
    def _rustix_parsed(rustix, windows_sys, feats):
        packages = {("shaar", "0.1.0"): {"name": "shaar", "version": "0.1.0"},
                    ("async-io", "2.6.0"): {"name": "async-io", "version": "2.6.0"},
                    ("rustix", rustix): {"name": "rustix", "version": rustix},
                    ("windows-sys", windows_sys): {"name": "windows-sys",
                                                   "version": windows_sys}}
        nodes = {
            ("shaar", "0.1.0"): {"deps": [{"pkg": ("async-io", "2.6.0"),
                                          "dep_kinds": [{"kind": None}]}]},
            ("async-io", "2.6.0"): {"deps": [{"pkg": ("rustix", rustix),
                                             "dep_kinds": [{"kind": None}]}]},
            ("rustix", rustix): {"deps": [{"pkg": ("windows-sys", windows_sys),
                                          "dep_kinds": [{"kind": None}]}]},
            ("windows-sys", windows_sys): {"deps": []},
        }
        return (None, packages, nodes, {"id": ("shaar", "0.1.0")},
                dict(feats), {}, {}, "")

    def test_u2_rustix_target_edge_is_admitted_only_with_exact_identity(self):
        u2 = {key: () for key in ygg.U2_NEW_KEYS.values()}
        control = self._rustix_parsed("1.1.5", "0.61.2", {})
        candidate = self._rustix_parsed("1.1.6", "0.61.2", u2)
        ygg.check_edges(control, candidate)
        wrong_version = self._rustix_parsed("1.1.6", "0.61.3", u2)
        with self.assertRaisesRegex(ValueError,
                                    "unapproved dependency edge: rustix -> windows-sys"):
            ygg.check_edges(control, wrong_version)
        missing_u2 = self._rustix_parsed("1.1.6", "0.61.2", {})
        with self.assertRaisesRegex(ValueError,
                                    "unapproved dependency edge: rustix -> windows-sys"):
            ygg.check_edges(control, missing_u2)
        wrong_owner = copy.deepcopy(candidate)
        wrong_owner[2][("async-io", "2.6.0")]["deps"].append(
            {"pkg": ("windows-sys", "0.61.2"), "dep_kinds": [{"kind": None}]})
        with self.assertRaisesRegex(
                ValueError, "unapproved dependency edge: async-io -> windows-sys"):
            ygg.check_edges(control, wrong_owner)

    def test_u1_added_rustix_unit_uses_only_exact_u2_target_edge(self):
        key, record = next((key, record) for key, record in updates.U1_ADDED_PACKAGES.items()
                           if key[0] == "rustix")
        identity = key[:2] + (key[2] + ":" + record["checksum"],)

        def unit(target):
            return {"package": identity, "target": "rustix", "context": "target",
                    "dependencies": [{"unit": {"package": ("windows-sys", target)}}]}

        problems = []
        ygg._u1_added_unit_edges(unit("0.61.2"), problems, u2=True)
        self.assertEqual(problems, [])
        ygg._u1_added_unit_edges(unit("0.52.0"), problems, u2=False)
        self.assertEqual(problems, [])
        for target, u2 in (("0.52.0", True), ("0.61.2", False), ("0.61.3", True)):
            problems = []
            with self.subTest(target=target, u2=u2):
                ygg._u1_added_unit_edges(unit(target), problems, u2=u2)
                self.assertEqual(len(problems), 1)
                self.assertIn("unapproved U1 added unit dependency: rustix@1.1.6", problems[0])


class U2ConsumerLockGuardTests(unittest.TestCase):
    """The candidate product audit pins the exact U2 lock records."""

    def _audit(self, records):
        base = {"name": "u2-base", "version": "1.0.0", "source": graph.REGISTRY,
                "checksum": "base", "dependencies": []}
        product = [dict(base)] + [dict(record) for record in records]
        product.append({"name": "shaar", "version": "0.1.0", "dependencies": []})
        consumer = [dict(package) for package in product]
        consumer.append({"name": "native-graph-normal-consumer", "version": "0.0.0",
                         "dependencies": ["shaar"]})
        product_bytes = _lock_bytes(product)
        graph.audit_u2_product_lock(product_bytes)
        return graph.audit_consumer_lock(product_bytes, _lock_bytes(consumer))

    def test_exact_product_and_consumer_locks_pass(self):
        report = self._audit(updates.U2_ADDED_PACKAGES.values())
        self.assertEqual(report["consumer_only"],
                         [("native-graph-normal-consumer", "0.0.0", "path")])

    def test_simultaneous_product_and_consumer_drift_is_rejected(self):
        def records():
            return [dict(record) for record in updates.U2_ADDED_PACKAGES.values()]

        cases = {
            "checksum": (lambda items: items[0].update(checksum="0" * 64),
                         "U2 product lock record mismatch"),
            "dependencies": (lambda items: items[0].update(dependencies=[]),
                             "U2 product lock record mismatch"),
            "version": (lambda items: items[0].update(version="9.9.9"),
                        "U2 product lock must carry exactly the reviewed added identity set"),
            "extra-old": (lambda items: items.append(
                dict(updates.U2_REMOVED_PACKAGES[("url", "2.5.8", graph.REGISTRY)])),
                "U2 removed identity still in the product lock"),
            "partial-set": (lambda items: items.pop(),
                            "U2 product lock must carry exactly the reviewed added identity set"),
            # Every moved package keeps its name but loses its reviewed version,
            # so no exact triple matches and name-based presence must reject it.
            "every-version": (lambda items: [item.update(version="9.9.9") for item in items],
                              "U2 product lock must carry exactly the reviewed added identity set"),
            "old-only": (lambda items: (items.clear(), items.extend(
                dict(record) for record in updates.U2_REMOVED_PACKAGES.values())),
                "U2 product lock must carry exactly the reviewed added identity set"),
        }
        for label, (mutate, message) in cases.items():
            items = records()
            mutate(items)
            with self.subTest(label), self.assertRaisesRegex(ValueError, message):
                self._audit(items)


class U2HistoricalLockProjectionTests(unittest.TestCase):
    """Old-only U2 locks (baseline/control) must project normally."""

    @staticmethod
    def _old_only_locks():
        base = {"name": "u2-base", "version": "1.0.0", "source": graph.REGISTRY,
                "checksum": "base", "dependencies": []}
        product = [dict(base)] + [dict(record) for record in updates.U2_REMOVED_PACKAGES.values()]
        product.append({"name": "shaar", "version": "0.1.0", "dependencies": []})
        consumer = [dict(package) for package in product]
        consumer.append({"name": "native-graph-normal-consumer", "version": "0.0.0",
                         "dependencies": ["shaar"]})
        return product, consumer

    def test_old_only_baseline_control_projection_succeeds_without_candidate_audit(self):
        product, consumer = self._old_only_locks()
        report = graph.audit_consumer_lock(_lock_bytes(product), _lock_bytes(consumer))
        self.assertEqual(report["consumer_only"],
                         [("native-graph-normal-consumer", "0.0.0", "path")])
        self.assertEqual(report["removed_projection_packages"], [])
        self.assertEqual(report["proven_projection_edges"], [])
        self.assertEqual(report["metadata_sha256"], {})
        with self.assertRaisesRegex(ValueError, "U2 product lock must carry exactly the reviewed "
                                                "added identity set"):
            graph.audit_u2_product_lock(_lock_bytes(product))


class U2RustlsPqFeatureTests(unittest.TestCase):
    """PQ-S1 admits aws_lc_rs only on the exact observed rustls lock identity."""

    _RUSTLS = ("rustls", "0.23.46", graph.REGISTRY + ":"
               + "48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf")
    _CHANGED = _RUSTLS[:2] + (graph.REGISTRY + ":" + "0" * 64,)
    _CONTROL = ("ring", "std", "tls12")

    @classmethod
    def _unit(cls, feats, identity=None):
        return {"package": identity or cls._RUSTLS, "target": "rustls", "kind": ["lib"],
                "crate_types": ["lib"], "context": "target",
                "triple": "x86_64-unknown-linux-gnu", "features": list(feats),
                "dependencies": [], "owner": "shaar-ygg"}

    @staticmethod
    def _closure():
        closure = {key + (graph.REGISTRY + ":" + checksum,): ()
                   for key, checksum in ygg.REG.items()}
        for name, version in ygg.PREPARED.items():
            closure[(name, version, "path:prepared:" + name + "@" + version + ":archive="
                     + ygg.PREPARED_ARCHIVE + ":recipe=" + ygg.PREPARED_RECIPE)] = ()
        closure[ygg.WORKSPACE + ("path:workspace:" + "@".join(ygg.WORKSPACE),)] = ()
        return closure

    @staticmethod
    def _source_message(identity):
        return ("unapproved rustls aws_lc_rs source identity: " + re.escape(identity[2]))

    def test_aws_lc_rs_addition_passes_metadata_and_units(self):
        control = {self._RUSTLS: self._CONTROL}
        candidate = {**self._closure(), self._RUSTLS: ("aws_lc_rs",) + self._CONTROL}
        self.assertEqual(ygg.reduce_metadata(control, candidate), control)
        ygg.check_units([self._unit(self._CONTROL)],
                        [self._unit(("aws_lc_rs",) + self._CONTROL)])

    def test_unapproved_rustls_feature_fails_metadata_and_units(self):
        control = {self._RUSTLS: self._CONTROL}
        feats = ("prefer-post-quantum",) + self._CONTROL
        candidate = {**self._closure(), self._RUSTLS: feats}
        with self.assertRaisesRegex(
                ValueError, r"unapproved feature change: rustls \+prefer-post-quantum -"):
            ygg.reduce_metadata(control, candidate)
        with self.assertRaisesRegex(
                ValueError, r"unapproved unit feature change: rustls@0.23.46 rustls target "
                            r"\+prefer-post-quantum -"):
            ygg.check_units([self._unit(self._CONTROL)], [self._unit(feats)])

    def test_aws_lc_rs_on_another_checksum_fails_specifically(self):
        # Same name/version, changed checksum: the allowance must not generalize.
        control = {self._CHANGED: self._CONTROL}
        candidate = {**self._closure(), self._CHANGED: ("aws_lc_rs",) + self._CONTROL}
        with self.assertRaisesRegex(ValueError, self._source_message(self._CHANGED)):
            ygg.reduce_metadata(control, candidate)
        with self.assertRaisesRegex(ValueError, self._source_message(self._CHANGED)):
            ygg.check_units([self._unit(self._CONTROL, self._CHANGED)],
                            [self._unit(("aws_lc_rs",) + self._CONTROL, self._CHANGED)])


class U2PqUnitIndexTests(unittest.TestCase):
    """A repeated unit identity is told apart by its features, never merged or guessed."""

    @staticmethod
    def _form(features, name="libc", version="0.2.191", sha="0", deps=()):
        return {"package": (name, version, graph.REGISTRY + ":" + "1" * 64),
                "target": "build-script-build", "kind": ["custom-build"],
                "crate_types": ["bin"], "context": "host", "triple": "x86_64-unknown-linux-gnu",
                "features": list(features), "dependencies": list(deps), "owner": "shaar", "sha256": sha}

    def test_an_approved_second_feature_instance_is_admitted(self):
        control = [self._form(("default", "extra_traits", "std"))]
        candidate = [self._form(("default", "extra_traits", "std")), self._form(("default", "std"))]
        ygg.check_units(control, candidate)

    def test_a_second_instance_with_the_same_features_still_collides(self):
        two = [self._form(("default", "std"), sha="a"), self._form(("default", "std"), sha="b")]
        with self.assertRaisesRegex(ValueError, "candidate units share one identity: libc@0.2.191"):
            ygg.check_units([self._form(("default", "std"))], two)

    def test_an_unapproved_second_instance_is_refused(self):
        control = [self._form(("a",), name="zzz", version="1.0.0")]
        candidate = [self._form(("a",), name="zzz", version="1.0.0"),
                     self._form(("b",), name="zzz", version="1.0.0")]
        with self.assertRaisesRegex(ValueError, "unapproved candidate unit: zzz@1.0.0"):
            ygg.check_units(control, candidate)


    @staticmethod
    def _dep(name, version):
        return {"alias": name, "kind": ["lib"],
                "unit": {"package": (name, version, graph.REGISTRY + ":" + "2" * 64),
                         "target": name}}

    def test_the_reviewed_syn_retarget_is_a_unit_edge_only_under_u2(self):
        name, version = "data-encoding-macro-internal", "0.1.19"
        control = [self._form((), name, version, deps=[self._dep("syn", "3.0.9")])]
        candidate = [self._form((), name, version, deps=[self._dep("syn", "2.0.119")])]
        ygg.check_units(control, candidate, u2=True)
        with self.assertRaisesRegex(ValueError, "control dependency missing from candidate"):
            ygg.check_units(control, candidate)

    def test_the_reviewed_pq_s1_features_and_unit_edges_are_admitted(self):
        before = self._form((), "cc", "1.9.0")
        after = self._form(("parallel",), "cc", "1.9.0",
                           deps=[self._dep("jobserver", "0.1.35"), self._dep("libc", "0.2.191")])
        ygg.check_units([before], [after])
        wrong = self._form(("parallel", "unknown"), "cc", "1.9.0")
        with self.assertRaisesRegex(ValueError, "unapproved unit feature change: cc@1.9.0"):
            ygg.check_units([before], [wrong])


if __name__ == "__main__":
    unittest.main()
