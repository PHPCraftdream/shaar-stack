# SPDX-License-Identifier: MIT OR Apache-2.0
import copy
import unittest

from baseline import ygg_closure as y
from features import AuditError
from baseline.test_control_lock import _dep, _form, _parsed
from baseline.test_ygg_closure import _REG, _TOKIO, _HEX, _SHAAR, _BASE_EDGES, _closure, _control, _candidate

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

