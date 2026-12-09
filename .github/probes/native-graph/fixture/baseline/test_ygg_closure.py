# SPDX-License-Identifier: MIT OR Apache-2.0
"""Contract tests for the declared Yggdrasil closure; synthetic data only."""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import features
from baseline import backend_sources as b
from baseline import ygg_closure as y
from features import AuditError

_REG = "registry+https://github.com/rust-lang/crates.io-index"
_TOKIO = ("tokio", "1.54.1", _REG + ":" + "a" * 64)
_HEX = ("hex", "0.4.3", _REG + ":" + "b" * 64)
_SHAAR = ("shaar", "0.1.0", "path:workspace:shaar@0.1.0")


def _closure():
    keys = {(n, v, _REG + ":" + c): () for (n, v), c in y.REG.items()}
    for name, version in y.PREPARED.items():
        source = (f"path:prepared:{name}@{version}:archive={y.PREPARED_ARCHIVE}:tree={'t' * 64}"
                  f":recipe={y.PREPARED_RECIPE}")
        keys[(name, version, source)] = ("default",)
    keys[(*y.WORKSPACE, "path:workspace:shaar-ygg-core@0.1.0")] = ()
    return keys


def _control():
    return {_TOKIO: ("rt", "time"), _HEX: ("alloc", "std"), _SHAAR: ()}


def _candidate():
    keys = dict(_control())
    keys[_TOKIO] = ("full", "parking_lot", "rt", "time")
    keys[_HEX] = ("alloc", "default", "std")
    keys.update(_closure())
    return keys


class ReduceMetadataTests(unittest.TestCase):
    def test_absent_closure_is_returned_unchanged(self):
        control = _control()
        self.assertFalse(y.present(control))
        self.assertIs(y.reduce_metadata(control, control), control)

    def test_declared_closure_and_growth_reduce_to_the_control(self):
        candidate = _candidate()
        self.assertTrue(y.present(candidate))
        self.assertEqual(y.reduce_metadata(_control(), candidate), _control())

    def test_every_missing_closure_identity_is_rejected(self):
        for key in _closure():
            candidate = _candidate()
            del candidate[key]
            with self.subTest(package=key[0]), self.assertRaisesRegex(AuditError, "closure identities"):
                y.reduce_metadata(_control(), candidate)

    def test_forged_closure_sources_are_rejected(self):
        for key in _closure():
            candidate = _candidate()
            del candidate[key]
            forged = key[:2] + (key[2].replace(key[2][-8:], "0" * 8),)
            candidate[forged] = ()
            with self.subTest(package=key[0]), self.assertRaisesRegex(AuditError, "closure source"):
                y.reduce_metadata(_control(), candidate)

    def test_closure_already_in_the_control_is_rejected(self):
        control = _control()
        control[(*y.WORKSPACE, "path:workspace:shaar-ygg-core@0.1.0")] = ()
        with self.assertRaisesRegex(AuditError, "already present"):
            y.reduce_metadata(control, _candidate())

    def test_unlisted_package_stays_visible_to_the_strict_comparison(self):
        candidate = _candidate()
        candidate[("evil", "1.0.0", _REG + ":" + "c" * 64)] = ()
        self.assertNotEqual(y.reduce_metadata(_control(), candidate), _control())

    def test_sealed_address_aead_admits_only_the_alloc_feature(self):
        key = ("chacha20poly1305", "0.10.1", _REG + ":" + "d" * 64)
        control = {**_control(), key: ()}
        candidate = {**_candidate(), key: ("alloc",)}
        self.assertEqual(y.reduce_metadata(control, candidate), control)
        candidate[key] = ("alloc", "std")
        with self.assertRaisesRegex(AuditError, "unapproved feature change: chacha20poly1305 \\+alloc,std"):
            y.reduce_metadata(control, candidate)

    def test_undeclared_feature_changes_are_rejected(self):
        mutations = (
            (_TOKIO, ("full", "parking_lot", "rt", "test-util", "time")),
            (_TOKIO, ("rt",)),
            (_SHAAR, ("extra",)),
        )
        for key, features_ in mutations:
            candidate = _candidate()
            candidate[key] = features_
            with self.subTest(package=key[0], features=features_), self.assertRaisesRegex(
                    AuditError, "unapproved feature change"):
                y.reduce_metadata(_control(), candidate)


def _graph(edges):
    packages, nodes = {}, {}
    for source, target in edges:
        for ident in (source, target):
            packages[ident] = {"name": ident[0], "version": ident[1]}
            nodes.setdefault(ident, {"deps": []})
        nodes[source]["deps"].append({"pkg": target, "dep_kinds": [{"kind": None}]})
    return packages, nodes


def _parsed(edges, feats):
    packages, nodes = _graph([(("root", "0.0.0"), ("shaar", "0.1.0"))] + list(edges))
    return (None, packages, nodes, {"id": ("root", "0.0.0")}, feats, {}, {}, "")


_BASE_EDGES = [(("shaar", "0.1.0"), ("tokio", "1.54.1")), (("shaar", "0.1.0"), ("hex", "0.4.3")),
               (("base256emoji", "1.0.2"), ("const-str", "0.4.3")), (("shaar", "0.1.0"), ("base256emoji", "1.0.2")),
               (("multibase", "0.9.3"), ("base45", "3.2.0")),
               (("shaar", "0.1.0"), ("shaar-ygg", "0.1.0"))]


class CheckEdgesTests(unittest.TestCase):
    def check(self, added=(), removed=()):
        before = _parsed(_BASE_EDGES, {})
        kept = [edge for edge in _BASE_EDGES if edge not in removed]
        y.check_edges(before, _parsed(kept + list(added), {}))

    def test_closure_declared_and_multibase_drop_changes_are_admitted(self):
        self.check(added=[(("shaar", "0.1.0"), ("shaar-ygg-core", "0.1.0")),
                          (("tokio", "1.54.1"), ("parking_lot", "0.12.5")),
                          (("shaar-ygg", "0.1.0"), ("tokio", "1.54.1"))],
                   removed=[(("base256emoji", "1.0.2"), ("const-str", "0.4.3")),
                            (("multibase", "0.9.3"), ("base45", "3.2.0"))])

    def test_undeclared_edge_between_existing_packages_is_rejected(self):
        with self.assertRaisesRegex(AuditError, "unapproved dependency edge: hex"):
            self.check(added=[(("hex", "0.4.3"), ("tokio", "1.54.1"))])

    def test_a_vacuous_graph_has_no_edges_and_still_rejects_an_unapproved_one(self):
        vacuous = (None, {}, {}, None, {}, {}, {}, "")
        y.check_edges(vacuous, vacuous)
        grown = _parsed([(("shaar", "0.1.0"), ("hex", "0.4.3")),
                         (("hex", "0.4.3"), ("tokio", "1.54.1"))], {})
        with self.assertRaisesRegex(AuditError, "unapproved dependency edge: hex"):
            y.check_edges(vacuous, grown)

    def test_only_declared_shaar_ygg_direct_edges_are_admitted(self):
        declared = [(("shaar-ygg", "0.1.0"), (name, version)) for name, version in (
            ("iroh", "1.3.0"),
            ("iroh-base", "1.3.0"),
            ("n0-watcher", "1.0.0"),
            ("noq-udp", "1.3.0"),
        )]
        for edge in declared:
            with self.subTest(edge=edge):
                self.check(added=[edge])
        with self.assertRaisesRegex(AuditError, "unapproved dependency edge: shaar-ygg"):
            self.check(added=[(("shaar-ygg", "0.1.0"), ("evil", "1.0.0"))])

    def test_only_the_three_sealed_address_direct_edges_are_admitted(self):
        for name, version in (("chacha20poly1305", "0.10.1"), ("hkdf", "0.13.0"), ("sha2", "0.11.1")):
            with self.subTest(name=name):
                self.check(added=[(("shaar", "0.1.0"), (name, version))])
        for name, version in (("chacha20poly1305", "0.10.2"), ("aead", "0.5.2")):
            with self.subTest(refused=name), self.assertRaisesRegex(
                    AuditError, "unapproved dependency edge: shaar -> " + name):
                self.check(added=[(("shaar", "0.1.0"), (name, version))])
        self.assertEqual(set(y.SEALED_ADDRESS_EDGES) - y.METADATA_EDGES, set())
        self.assertEqual(set(y.SEALED_ADDRESS_EDGES) - y.UNIT_EDGES, set())

    def test_every_unapproved_edge_is_reported_in_one_error(self):
        with self.assertRaises(AuditError) as caught:
            self.check(added=[(("hex", "0.4.3"), ("tokio", "1.54.1")), (("tokio", "1.54.1"), ("hex", "0.4.3")),
                              (("shaar", "0.1.0"), ("sha2", "0.11.1"))],
                       removed=[(("shaar", "0.1.0"), ("hex", "0.4.3"))])
        message = str(caught.exception)
        self.assertIn("unapproved dependency edge: hex -> tokio", message)
        self.assertIn("unapproved dependency edge: tokio -> hex", message)
        self.assertIn("unapproved dependency edge removal: shaar -> hex", message)
        self.assertNotIn("sha2", message, "an approved edge is not reported")

    def test_native_observer_admits_only_the_exact_existing_futures_edge(self):
        self.check(added=[(("shaar", "0.1.0"), ("futures", "0.3.34"))])
        for owner, version in (("shaar", "0.3.35"), ("hex", "0.3.34")):
            owner_version = "0.1.0" if owner == "shaar" else "0.4.3"
            with self.subTest(owner=owner, version=version), self.assertRaisesRegex(
                    AuditError, "unapproved dependency edge"):
                self.check(added=[((owner, owner_version), ("futures", version))])
        edge = (("shaar", "0.1.0"), ("futures", "0.3.34"))
        with self.assertRaisesRegex(AuditError, "edge removal"):
            y.check_edges(_parsed(_BASE_EDGES + [edge], {}), _parsed(_BASE_EDGES, {}))

    def test_removal_outside_the_emoji_chain_is_rejected(self):
        with self.assertRaisesRegex(AuditError, "edge removal"):
            self.check(removed=[(("shaar", "0.1.0"), ("hex", "0.4.3"))])


def _form(name, version="1.0.0", feats=(), deps=(), context="target", owner="o"):
    return {"package": (name, version, _REG + ":" + "0" * 64), "target": name, "kind": ["lib"],
            "crate_types": ["lib"], "context": context, "triple": "x86_64-unknown-linux-gnu",
            "features": list(feats), "dependencies": list(deps), "owner": owner}


def _dep(alias, form):
    fields = ("package", "target", "kind", "crate_types", "context", "triple", "features")
    return {"alias": alias, "kind": ["normal"], "unit": {key: form[key] for key in fields}}


class CheckUnitsTests(unittest.TestCase):
    def setUp(self):
        self.tokio = _form("tokio", "1.54.1", ("rt",))
        self.pool = _form("parking_lot", "0.12.5")
        self.hex = _form("hex", "0.4.3", ("std",))
        self.control = [self.tokio, self.pool, self.hex]

    def candidate(self):
        return copy.deepcopy(self.control)

    def test_identical_units_pass_and_owner_hashes_are_ignored(self):
        candidate = self.candidate()
        candidate[0]["owner"] = "other"
        y.check_units(self.control, candidate)

    def test_declared_growth_edges_and_new_units_pass(self):
        added = _form("rand_core", "0.6.4")
        candidate = self.candidate()
        candidate[0] = _form("tokio", "1.54.1", ("full", "parking_lot", "rt"),
                             (_dep("parking_lot", self.pool), _dep("rand_core", added)))
        candidate.append(added)
        candidate.append(_form("winnow", "1.0.4"))
        y.check_units(self.control, candidate)

    def test_sealed_address_aead_units_are_first_units_and_nothing_else_is(self):
        aead = _form("chacha20poly1305", "0.10.1", ("alloc",))
        stream = _form("chacha20", "0.9.1")
        control = [_form("shaar", "0.1.0")]
        candidate = copy.deepcopy(control)
        candidate[0]["dependencies"].append(_dep("chacha20poly1305", aead))
        candidate += [aead, stream]
        y.check_units(control, candidate)
        with self.assertRaisesRegex(AuditError, "unapproved candidate unit: chacha20@0.10.2"):
            y.check_units(control, candidate + [_form("chacha20", "0.10.2")])

    def test_sdk_growth_units_and_shaar_unit_edges_are_admitted_and_nothing_else(self):
        self.assertEqual({edge[1][0] for edge in y.SDK_UNIT_EDGES},
                         {"bs58", "http", "netwatch", "reqwest", "rustls", "tokio-rustls",
                          "tracing", "webpki-roots"})
        tracing = _form("tracing", "0.1.44", ("std",))
        argon, tool = _form("argon2", "0.6.0"), _form("rtoolbox", "0.0.6")
        control = [_form("shaar", "0.1.0"), tracing]
        candidate = copy.deepcopy(control)
        candidate[0]["dependencies"] += [_dep("tracing", tracing), _dep("argon2", argon)]
        candidate += [argon, tool]
        y.check_units(control, candidate)
        with self.assertRaisesRegex(AuditError, "unapproved candidate unit: argon2@0.6.1"):
            y.check_units(control, candidate + [_form("argon2", "0.6.1")])
        other = [_form("hex", "0.4.3"), tracing]
        changed = copy.deepcopy(other)
        changed[0]["dependencies"].append(_dep("tracing", tracing))
        with self.assertRaisesRegex(AuditError, "unapproved unit dependency"):
            y.check_units(other, changed)

    def test_declared_product_edge_to_tokio_passes(self):
        product = _form("shaar-ygg", "0.1.0")
        control = [product, self.tokio]
        candidate = copy.deepcopy(control)
        candidate[0]["dependencies"].append(_dep("tokio", self.tokio))
        y.check_units(control, candidate)

    def test_native_observer_unit_edge_preserves_version_owner_and_features(self):
        product = _form("shaar", "0.1.0")
        stream = _form("futures", "0.3.34", ("std",))
        control = [product, stream]
        candidate = copy.deepcopy(control)
        candidate[0]["dependencies"].append(_dep("futures", stream))
        y.check_units(control, candidate)
        changed = copy.deepcopy(candidate)
        changed[0]["dependencies"][0]["unit"]["package"] = ("futures", "0.3.35", stream["package"][2])
        with self.assertRaisesRegex(AuditError, "unapproved unit dependency"):
            y.check_units(control, changed)
        changed = copy.deepcopy(candidate)
        changed[1]["features"].append("thread-pool")
        with self.assertRaisesRegex(AuditError, "unapproved unit feature change"):
            y.check_units(control, changed)
        other = [_form("hex", "0.4.3"), stream]
        changed = copy.deepcopy(other)
        changed[0]["dependencies"].append(_dep("futures", stream))
        with self.assertRaisesRegex(AuditError, "unapproved unit dependency"):
            y.check_units(other, changed)

    def test_undeclared_units_edges_and_features_are_rejected(self):
        extra = {
            "unit": lambda c: c.append(_form("evil")),
            "host-unit-of-declared-shared-package": lambda c: c.append(_form("winnow", "1.0.4", context="host")),
            "feature": lambda c: c[2].update(features=["std", "serde"]),
            "feature-loss": lambda c: c[0].update(features=[]),
            "edge": lambda c: c[2]["dependencies"].append(_dep("tokio", self.tokio)),
            "missing-unit": lambda c: c.pop(),
            "duplicate": lambda c: c.append(copy.deepcopy(c[0])),
        }
        for label, mutate in extra.items():
            candidate = self.candidate()
            mutate(candidate)
            with self.subTest(label), self.assertRaises(AuditError):
                y.check_units(self.control, candidate)

    def test_missing_control_dependency_is_rejected(self):
        control = self.candidate()
        control[0]["dependencies"].append(_dep("parking_lot", self.pool))
        with self.assertRaisesRegex(AuditError, "dependency missing"):
            y.check_units(control, self.candidate())


class WiringTests(unittest.TestCase):
    def run_case(self, candidate_units, closure=True):
        control_feats = _control()
        candidate_feats = _candidate() if closure else _control()
        edges = [(("shaar", "0.1.0"), ("tokio", "1.54.1"))]
        extra = [(("shaar", "0.1.0"), ("shaar-ygg-core", "0.1.0"))] if closure else []
        parsed = {"approved_route": _parsed(edges, control_feats),
                  "candidate": _parsed(edges + extra, candidate_feats)}
        tokio = _form("tokio", "1.54.1", ("rt",))
        units = {"approved_route": [tokio], "candidate": candidate_units(tokio)}
        features._candidate_matches_control(parsed, units)

    def test_declared_closure_passes_through_the_control_comparison(self):
        self.run_case(lambda tokio: [_form("tokio", "1.54.1", ("full", "rt")), _form("rand_core", "0.6.4")])

    def test_absent_closure_keeps_the_strict_unit_equality(self):
        self.run_case(lambda tokio: [dict(tokio)], closure=False)
        with self.assertRaisesRegex(AuditError, "compiler units differ"):
            self.run_case(lambda tokio: [dict(tokio, features=["rt", "full"])], closure=False)

    def test_undeclared_unit_fails_with_the_closure_present(self):
        with self.assertRaisesRegex(AuditError, "unapproved candidate unit"):
            self.run_case(lambda tokio: [tokio, _form("evil")])


class BackendSourceTests(unittest.TestCase):
    def inputs(self):
        from baseline import backend_sources as b
        bindings = {}
        feats = {}
        units = {}
        for side, role in (("old", "approved_route"), ("new", "candidate")):
            bindings[role] = {}
            feats[role] = {}
            units[role] = []
            for name, source in b.SOURCES.items():
                key = b.key(name, side)
                feats[role][key] = ()
                bindings[role][name] = {
                    "package": name, "version": b.version(name), "identity": "prepared",
                    "archive_sha256": source["archive"], "tree_sha256": source[side + "_tree"],
                    "manifest_sha256": source[side + "_manifest"],
                    "recipe_sha256": b.recipe(name, side),
                }
                unit = _form(name, b.version(name))
                unit["package"] = key
                units[role].append(unit)
            units[role].append(_form("shaar", "0.1.0", deps=(_dep("iroh", units[role][0]),)))
        parsed = {}
        for role, values in feats.items():
            values.update(_control() if role == "approved_route" else _candidate())
            fields = list(_parsed([], values))
            fields[6] = bindings[role]
            parsed[role] = tuple(fields)
        return parsed, units

    def test_exact_transition_is_wired_into_metadata_and_unit_comparison_without_mutation(self):
        from baseline import backend_sources as b
        parsed, units = self.inputs()
        original = copy.deepcopy((parsed, units))
        normalized, normalized_units = b.comparison_inputs(parsed, units)
        self.assertEqual(normalized_units["candidate"], units["approved_route"])
        self.assertEqual((parsed, units), original)
        self.assertNotEqual(normalized["candidate"][4], parsed["candidate"][4])
        features._candidate_matches_control(parsed, units)

    def test_source_identity_drift_and_partial_transition_are_rejected(self):
        from baseline import backend_sources as b
        for name in b.SOURCES:
            for field in ("version", "source", "missing", "unchanged"):
                with self.subTest(name=name, field=field):
                    parsed, units = self.inputs()
                    values = parsed["candidate"][4]
                    key = b.key(name, "new")
                    value = values.pop(key)
                    if field == "version":
                        values[(name, key[1] + "-drift", key[2])] = value
                    elif field == "source":
                        values[(name, key[1], key[2] + "-drift")] = value
                    elif field == "unchanged":
                        values[b.key(name, "old")] = value
                    with self.assertRaisesRegex(AuditError, "backend source transition"):
                        b.comparison_inputs(parsed, units)

    def test_every_frozen_binding_field_is_checked_on_both_sides(self):
        from baseline import backend_sources as b
        for role in ("approved_route", "candidate"):
            for name in b.SOURCES:
                for field in ("identity", "version", "archive_sha256", "tree_sha256",
                              "manifest_sha256", "recipe_sha256"):
                    with self.subTest(role=role, name=name, field=field):
                        parsed, units = self.inputs()
                        parsed[role][6][name][field] = "forged"
                        with self.assertRaisesRegex(AuditError, "backend source binding"):
                            b.comparison_inputs(parsed, units)

    def test_test_gate_and_other_feature_growth_are_not_normalized_away(self):
        from baseline import backend_sources as b
        for feature in ("shaar-native-gate", "unreviewed-feature"):
            with self.subTest(feature=feature):
                parsed, units = self.inputs()
                parsed["candidate"][4][b.key("iroh", "new")] = (feature,)
                with self.assertRaises(AuditError):
                    features._candidate_matches_control(parsed, units)

    def test_unit_source_and_feature_drift_are_not_normalized_away(self):
        for field in ("package", "dependency", "features"):
            with self.subTest(field=field):
                parsed, units = self.inputs()
                candidate = units["candidate"]
                if field == "package":
                    key = candidate[0]["package"]
                    candidate[0]["package"] = key[:2] + (key[2] + "-drift",)
                elif field == "dependency":
                    owner = candidate[-1]["dependencies"][0]["unit"]
                    key = owner["package"]
                    owner["package"] = key[:2] + (key[2] + "-drift",)
                else:
                    candidate[0]["features"].append("unreviewed-feature")
                with self.assertRaises(AuditError):
                    features._candidate_matches_control(parsed, units)

    def test_unchanged_graph_is_returned_without_copies(self):
        from baseline import backend_sources as b
        parsed, units = self.inputs()
        parsed["candidate"] = parsed["approved_route"]
        units["candidate"] = units["approved_route"]
        same_parsed, same_units = b.comparison_inputs(parsed, units)
        self.assertIs(same_parsed, parsed)
        self.assertIs(same_units, units)

    def test_sources_keep_their_own_version_and_recipe_digests(self):
        from baseline import backend_sources as b
        self.assertEqual((b.version("iroh"), b.version("hickory-resolver")), ("1.3.0", "0.26.3"))
        self.assertTrue(b.key("iroh", "new")[2].endswith(":recipe=" + b.NEW_RECIPE))
        for side in ("old", "new"):
            with self.subTest(side=side):
                self.assertTrue(b.key("hickory-resolver", side)[2].endswith(
                    ":recipe=" + b.SOURCES["hickory-resolver"][side + "_recipe"]))
                self.assertNotIn(b.recipe("hickory-resolver", side), (b.OLD_RECIPE, b.NEW_RECIPE))

    def test_hickory_resolver_is_part_of_the_exact_transition(self):
        from baseline import backend_sources as b
        parsed, units = self.inputs()
        parsed["candidate"][4].pop(b.key("hickory-resolver", "new"))
        parsed["candidate"][4][b.key("hickory-resolver", "old")] = ()
        with self.assertRaisesRegex(AuditError, "backend source transition: hickory-resolver"):
            b.comparison_inputs(parsed, units)


    def kad_inputs(self, candidate_side):
        parsed, units = self.inputs()
        for role, side in (("approved_route", "old"), ("candidate", candidate_side)):
            fields = list(parsed[role])
            fields[4], fields[6] = {**fields[4], b.kad_key(side): ()}, {**fields[6], "kad": b.kad_binding(side)}
            parsed[role] = tuple(fields)
            units[role].append(dict(_form(b.KAD["name"], b.KAD["version"]), package=b.kad_key(side)))
        return parsed, units

    def test_kad_transition_and_retained_identity_pass(self):
        for side in ("old", "new"):
            parsed, units = self.kad_inputs(side)
            normalized, normalized_units = b.comparison_inputs(parsed, units)
            self.assertIn(b.kad_key("old"), normalized["candidate"][4], side)
            self.assertEqual(normalized_units["candidate"], units["approved_route"], side)
            features._candidate_matches_control(parsed, units)

    def test_kad_drift_one_sided_and_wrong_old_identity_are_rejected(self):
        old, new = b.kad_key("old"), b.kad_key("new")
        def swap(role, gone, came):
            return lambda p: (p[role][4].pop(gone), p[role][4].update({came: ()}))
        cases = {
            "version": swap("candidate", new, (new[0], "0.0.0", new[2])),
            "candidate-only": lambda p: p["approved_route"][4].pop(old),
            "control-new": swap("approved_route", old, new),
            "both-in-candidate": lambda p: p["candidate"][4].update({old: ()}),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                parsed, units = self.kad_inputs("new")
                mutate(parsed)
                with self.assertRaisesRegex(AuditError, "libp2p-kad source transition"):
                    b.comparison_inputs(parsed, units)

    def test_kad_binding_fields_are_checked_on_both_sides(self):
        for role in ("approved_route", "candidate"):
            for field in b.kad_binding("old"):
                with self.subTest(role=role, field=field):
                    parsed, units = self.kad_inputs("new")
                    parsed[role][6]["kad"][field] = "forged"
                    with self.assertRaisesRegex(AuditError, "libp2p-kad source binding"):
                        b.comparison_inputs(parsed, units)


_KTAV_OLD = ("ktav", "0.8.0", _REG + ":" + "961a8932a06e7f2c02a301b70978c190b746925d615f20035a3e07c584282655")
_KTAV_NEW = ("ktav", "0.8.1", _REG + ":" + "7140dfe2fa6c320e74768cd6a637828c2d26f81746254f4fcd805f3993bd3fd5")


def _growth_feats():
    return {(n, v, _REG + ":" + c): () for (n, v), c in y.SDK_GROWTH.items()}


def _ktav_edges(version, deps):
    ktav = ("ktav", version)
    return [(("shaar", "0.1.0"), ktav)] + [(ktav, dep) for dep in deps]


def _scenario(added=(), omitted=(), control_omitted=(), removed=(), omitted_growth=(),
              ktav_checksum=None, growth_checksums=None, ktav_features=("serde",)):
    """Build parsed/unitsets for the declared ktav transition plus SDK growth."""
    old_ktav = _ktav_edges("0.8.0", y.KTAV_DEPS)
    control_edges = [e for e in old_ktav + list(_BASE_EDGES) if e not in control_omitted]
    control = _parsed(control_edges, {**_control(), _KTAV_OLD: ("serde",)})
    kept = [e for e in control_edges if e not in old_ktav and e not in removed and e not in omitted]
    kept += list(added) + _ktav_edges("0.8.1", y.KTAV_DEPS) + \
        [e for e in y.SDK_GROWTH_EDGES if e not in omitted_growth]
    feats = {**_control(), _KTAV_NEW: tuple(ktav_features), **_growth_feats()}
    if ktav_checksum is not None:
        del feats[_KTAV_NEW]
        feats[_KTAV_NEW[:2] + (_REG + ":" + ktav_checksum,)] = ("serde",)
    if growth_checksums is not None:
        for (n, v), c in y.SDK_GROWTH.items():
            del feats[(n, v, _REG + ":" + c)]
            checksum = growth_checksums.get(n, c)
            feats[(n, v, _REG + ":" + checksum)] = ()
    candidate = _parsed(kept, feats)
    old_unit = _form("ktav", "0.8.0")
    old_unit["package"] = _KTAV_OLD
    new_unit = _form("ktav", "0.8.1")
    new_unit["package"] = ktav_checksum and _KTAV_NEW[:2] + (_REG + ":" + ktav_checksum,) or _KTAV_NEW
    return ({"approved_route": control, "candidate": candidate},
            {"approved_route": [old_unit], "candidate": [new_unit]})


class GrowthLaneTests(unittest.TestCase):
    def run_lane(self, **kwargs):
        parsed, units = _scenario(**kwargs)
        original = copy.deepcopy((parsed, units))
        y.check_edges(parsed["approved_route"], parsed["candidate"])
        parsed, units = y.comparison_inputs(parsed, units)
        return parsed, units, original

    def test_declared_growth_and_ktav_replacement_pass_with_untouched_proofs(self):
        raw_parsed, raw_units = _scenario()
        original = copy.deepcopy((raw_parsed, raw_units))
        y.check_edges(raw_parsed["approved_route"], raw_parsed["candidate"])
        parsed, units = y.comparison_inputs(raw_parsed, raw_units)
        cf, xf = parsed["approved_route"][4], parsed["candidate"][4]
        self.assertEqual(xf, cf)
        self.assertEqual(y.reduce_metadata(cf, xf), cf)
        y.check_units(units["approved_route"], units["candidate"])
        self.assertNotIn(_KTAV_NEW, xf)
        self.assertFalse([k for k in xf if k[:2] in y.SDK_GROWTH])
        self.assertEqual((raw_parsed, raw_units), original)

    def test_simultaneous_emoji_and_ktav_removals_pass(self):
        self.run_lane(removed=[(("base256emoji", "1.0.2"), ("const-str", "0.4.3"))])

    def test_extra_undeclared_edge_is_rejected(self):
        with self.assertRaisesRegex(AuditError, "unapproved dependency edge: argon2"):
            self.run_lane(added=[(("argon2", "0.6.0"), ("libc", "0.2.191"))])

    def test_wrong_version_of_an_approved_edge_is_rejected(self):
        drop = (("rtoolbox", "0.0.6"), ("libc", "0.2.191"))
        with self.assertRaisesRegex(AuditError, "unapproved dependency edge: rtoolbox"):
            self.run_lane(added=[(("rtoolbox", "0.0.6"), ("libc", "0.2.190"))],
                          omitted_growth=[drop])

    def test_missing_ktav_edge_on_one_side_is_rejected(self):
        missing = (("ktav", "0.8.0"), ("memchr", "2.8.3"))
        with self.assertRaisesRegex(AuditError, "edge removal"):
            self.run_lane(control_omitted=[missing])

    def test_wrong_ktav_checksum_is_rejected_by_check_edges(self):
        parsed, units = _scenario(ktav_checksum="0" * 64)
        with self.assertRaisesRegex(AuditError, "unapproved dependency edge: ktav"):
            y.check_edges(parsed["approved_route"], parsed["candidate"])

    def test_matching_ktav_identity_without_growth_is_returned_unchanged(self):
        feats = {**_control(), _KTAV_OLD: ("serde",)}
        parsed = {"approved_route": _parsed([], dict(feats)),
                  "candidate": _parsed([], dict(feats))}
        units = {"approved_route": [], "candidate": []}
        same_parsed, same_units = y.comparison_inputs(parsed, units)
        self.assertIs(same_parsed, parsed)
        self.assertIs(same_units, units)

    def test_one_unrelated_removed_edge_is_rejected(self):
        with self.assertRaisesRegex(AuditError, "edge removal"):
            self.run_lane(removed=[(("shaar", "0.1.0"), ("hex", "0.4.3"))])

    def test_two_unrelated_removals_are_reported(self):
        with self.assertRaises(AuditError) as caught:
            self.run_lane(removed=[(("shaar", "0.1.0"), ("hex", "0.4.3")),
                                   (("shaar", "0.1.0"), ("tokio", "1.54.1"))])
        message = str(caught.exception)
        self.assertIn("shaar -> hex", message)
        self.assertIn("shaar -> tokio", message)

    def test_sdk_packages_are_never_admitted_through_the_closure(self):
        self.assertEqual({k[:2] for k in y.CLOSURE} & set(y.SDK_GROWTH), set())
        self.assertFalse(any(a in y.CLOSURE or b in y.CLOSURE
                             for a, b in y.SDK_GROWTH_EDGES))
        parsed, units = _scenario()
        exact_argon = ("argon2", "0.6.0", _REG + ":" + y.SDK_GROWTH[("argon2", "0.6.0")])
        self.assertIn(exact_argon, parsed["candidate"][4])
        parsed, units = y.comparison_inputs(parsed, units)
        xf = parsed["candidate"][4]
        self.assertNotIn(exact_argon, xf)
        # reduce_metadata only strips closure identities: a forged growth key stays visible.
        forged = ("argon2", "0.6.0", _REG + ":" + "e" * 64)
        xf[forged] = ()
        self.assertIs(y.reduce_metadata(parsed["approved_route"][4], xf), xf)
        self.assertIn(forged, xf)
        self.assertNotEqual(xf, parsed["approved_route"][4])

    def test_growth_normalization_is_checksum_and_version_bound(self):
        for kwargs in ({"growth_checksums": {"argon2": "0" * 64}},
                       {"growth_checksums": {"rpassword": "1" * 64}},
                       {"growth_checksums": {"rtoolbox": "2" * 64}}):
            with self.subTest(**kwargs), self.assertRaisesRegex(
                    AuditError, "unapproved SDK growth registry identity"):
                self.run_lane(**kwargs)

    def test_full_transition_passes_the_production_control_comparison(self):
        removed = [(("base256emoji", "1.0.2"), ("const-str", "0.4.3")),
                   (("multibase", "0.9.3"), ("base45", "3.2.0"))]
        parsed, units = _scenario(removed=removed)
        chain = {(name, version, features._REVIEWED_SOURCE + ":" + checksum): ()
                 for name, (version, checksum) in features._EMOJI_DROPS.items()}
        registry_key = ("multibase", "0.9.3",
                        features._REVIEWED_SOURCE + ":" + features._MULTIBASE_CHECKSUM)
        prepared_key = ("multibase", "0.9.3",
                        "path:prepared:multibase@0.9.3:archive="
                        + features._APPROVED_ARCHIVES["multibase"] + ":tree=" + "t" * 64)
        control = parsed["approved_route"]
        fields = list(control)
        fields[4] = {**control[4], **chain, registry_key: ("default",)}
        parsed["approved_route"] = tuple(fields)
        fields = list(parsed["candidate"])
        fields[1] = {**parsed["candidate"][1], ("multibase", "0.9.3"):
                     {"name": "multibase", "version": "0.9.3"}}
        fields[4] = {**parsed["candidate"][4], prepared_key: ("default",)}
        fields[6] = {("multibase", "0.9.3"):
                     {"identity": "prepared", "package": "multibase", "version": "0.9.3",
                      "archive_sha256": features._APPROVED_ARCHIVES["multibase"]}}
        parsed["candidate"] = tuple(fields)
        features._candidate_matches_control(parsed, units)

    def test_partial_growth_identity_set_is_rejected(self):
        parsed, units = _scenario()
        feats = parsed["candidate"][4]
        del feats[next(k for k in feats if k[0] == "rtoolbox")]
        with self.assertRaisesRegex(AuditError, "unapproved SDK growth registry identity"):
            y.comparison_inputs(parsed, units)

    def test_ktav_feature_delta_survives_normalization(self):
        parsed, units, _ = self.run_lane(ktav_features=("serde", "unreviewed"))
        cf, xf = parsed["approved_route"][4], parsed["candidate"][4]
        self.assertEqual(xf[_KTAV_OLD], ("serde", "unreviewed"))
        self.assertEqual(cf[_KTAV_OLD], ("serde",))
        self.assertNotEqual(xf, cf)

    def test_inactive_lane_is_returned_without_copies(self):
        parsed = {"approved_route": _parsed([], _control()), "candidate": _parsed([], _control())}
        units = {"approved_route": [], "candidate": []}
        same_parsed, same_units = y.comparison_inputs(parsed, units)
        self.assertIs(same_parsed, parsed)
        self.assertIs(same_units, units)

    def test_unit_ktav_identity_and_dependency_targets_are_normalized(self):
        parsed, units = _scenario()
        shaar = _form("shaar", "0.1.0", deps=(_dep("ktav", units["candidate"][0]),))
        units["approved_route"].append(_form("shaar", "0.1.0",
                                             deps=(_dep("ktav", units["approved_route"][0]),)))
        units["candidate"].append(shaar)
        original = copy.deepcopy(units)
        normalized, normalized_units = y.comparison_inputs(parsed, units)
        self.assertEqual(normalized_units["candidate"], units["approved_route"])
        self.assertEqual(units, original)


if __name__ == "__main__":
    unittest.main()
