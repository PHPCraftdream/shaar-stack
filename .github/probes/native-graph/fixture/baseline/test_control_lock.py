# SPDX-License-Identifier: MIT OR Apache-2.0
"""Keep the three-role control independent of candidate dev-lock changes."""
import copy
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

import baseline

ROOT = Path(__file__).resolve().parents[5]
# No sys.path insertion here: baseline inserts its own sibling native-graph
# path from baseline/__init__.py, so isolated imports stay unmasked.
import features
import graph
from baseline import ygg_closure as y
from features import AuditError
from precise import updates

class ControlLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.argv = ["git", "show", baseline.APPROVED_LOCK_REVISION + ":Cargo.lock"]
        cls.accepted = subprocess.check_output(cls.argv, cwd=ROOT)

    def test_control_uses_exact_accepted_git_bytes_not_candidate_lock(self):
        calls = []

        def run(argv):
            calls.append(argv)
            return self.accepted

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old, candidate = root / "baseline", root / "candidate"
            old.mkdir()
            candidate.mkdir()
            (old / "Cargo.lock").write_bytes(b"historical baseline lock")
            for changed in (b"candidate dev edge", b"unreviewed normal drift", b""):
                (candidate / "Cargo.lock").write_bytes(changed)
                control = baseline.projection_lock("approved_route", old, candidate, run)
                self.assertEqual(control, self.accepted)
                self.assertEqual(hashlib.sha256(control).hexdigest(), baseline.APPROVED_LOCK_SHA256)
                self.assertEqual((candidate / "Cargo.lock").read_bytes(), changed)
            self.assertEqual(calls, [self.argv] * 3)

    def test_baseline_and_candidate_keep_their_own_raw_lock_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old, candidate = root / "baseline", root / "candidate"
            old.mkdir()
            candidate.mkdir()
            (old / "Cargo.lock").write_bytes(b"historical\r\n")
            (candidate / "Cargo.lock").write_bytes(b"candidate\n")

            def forbidden(argv):
                self.fail(f"non-control role must not read Git: {argv}")

            for role, expected in (("baseline", b"historical\r\n"), ("candidate", b"candidate\n")):
                self.assertEqual(baseline.projection_lock(role, old, candidate, forbidden), expected)
            with self.assertRaisesRegex(ValueError, "unknown projection lock role"):
                baseline.projection_lock("other", old, candidate, forbidden)

    def test_control_rejects_wrong_lock_bytes_without_normalizing_them(self):
        for raw in (b"", self.accepted + b"\n", self.accepted.replace(b"\n", b"\r\n"),
                    self.accepted.decode("utf-8"), None):
            with self.subTest(kind=type(raw).__name__), self.assertRaisesRegex(ValueError, "lock identity mismatch"):
                baseline.projection_lock("approved_route", ROOT, ROOT, lambda argv: raw)

class MultibasePruneLockTests(unittest.TestCase):
    """The adopted prepared multibase may drop exactly the base45 edge and package."""

    SUM = "240e56f4d3c453c36faacb695c535a4d5f8c7d23dac175014f32eb0a71012a03"

    def lock(self, base45=True, deps=("base-x", "base45", "data-encoding", "data-encoding-macro")):
        text = "version = 4" + chr(10)
        if base45:
            text += f'[[package]]{chr(10)}name = "base45"{chr(10)}version = "3.2.0"{chr(10)}'
            text += f'source = "{graph.REGISTRY}"{chr(10)}checksum = "{self.SUM}"{chr(10)}'
        listed = "".join(f' "{dep}",{chr(10)}' for dep in deps)
        text += f'[[package]]{chr(10)}name = "multibase"{chr(10)}version = "0.9.3"{chr(10)}dependencies = [{chr(10)}{listed}]{chr(10)}'
        return text.encode()

    def test_base45_prune_is_exact_and_rejects_partial_or_wider_drops(self):
        pruned = self.lock(base45=False, deps=("base-x", "data-encoding", "data-encoding-macro"))
        report = graph.audit_lock_delta(self.lock(), pruned)
        self.assertEqual(report["removed"], [("base45", "3.2.0", graph.REGISTRY)])
        for label, after in (("edge kept", self.lock(base45=False)),
                             ("wider drop", self.lock(base45=False, deps=("data-encoding", "data-encoding-macro")))):
            with self.subTest(label), self.assertRaises(ValueError):
                graph.audit_lock_delta(self.lock(), after)

_U1_REG = graph.REGISTRY

def _graph(edges):
    packages, nodes = {}, {}
    for source, target in edges:
        packages[source] = {"name": source[0], "version": source[1]}
        packages[target] = {"name": target[0], "version": target[1]}
        nodes.setdefault(source, {"deps": []})
        nodes.setdefault(target, {"deps": []})
        nodes[source]["deps"].append({"pkg": target, "dep_kinds": [{"kind": None}]})
    return packages, nodes

def _parsed(edges, feats):
    packages, nodes = _graph([(("root", "0.0.0"), ("shaar", "0.1.0"))] + list(edges))
    return (None, packages, nodes, {"id": ("root", "0.0.0")}, feats, {}, {}, "")

def _form(name, version="1.0.0", feats=(), deps=(), context="target", owner="o"):
    return {"package": (name, version, _U1_REG + ":" + "0" * 64), "target": name, "kind": ["lib"],
            "crate_types": ["lib"], "context": context, "triple": "x86_64-unknown-linux-gnu",
            "features": list(feats), "dependencies": list(deps), "owner": owner}

def _dep(alias, form):
    fields = ("package", "target", "kind", "crate_types", "context", "triple", "features")
    return {"alias": alias, "kind": ["normal"], "unit": {key: form[key] for key in fields}}

def _u1_key(name, version, checksum):
    if checksum:
        return (name, version, _U1_REG + ":" + checksum)
    return (name, version, "path:u1:" + name)

def _closure_feats():
    """The declared Yggdrasil closure with its approved sources."""
    keys = {(n, v, _U1_REG + ":" + c): () for (n, v), c in y.REG.items()}
    for name, version in y.PREPARED.items():
        keys[(name, version, f"path:prepared:{name}@{version}:archive={y.PREPARED_ARCHIVE}"
                             f":tree={'t' * 64}:recipe={y.PREPARED_RECIPE}")] = ()
    keys[(*y.WORKSPACE, "path:workspace:shaar-ygg-core@0.1.0")] = ()
    return keys

def _u1_feats(side):
    """Retained changed U1 identities plus the exact removed (control) or added (candidate) set.

    The pinned control lock predates the Yggdrasil closure, so the closure identities
    exist on the candidate side only, exactly as in the real three-role graphs."""
    feats = {_u1_key(name, version, checksum): ()
             for (name, version, _), checksum in updates.U1_EDGE_CHECKSUMS.items()
             if (name, version) not in y.CLOSURE}
    records = updates.U1_REMOVED_PACKAGES if side == "control" else updates.U1_ADDED_PACKAGES
    for (name, version, _), record in records.items():
        feats[_u1_key(name, version, record["checksum"])] = ()
    digest = next(key for key in feats if key[:2] == ("digest", "0.10.7"))
    feats[digest] = ("mac", "subtle") if side == "control" else ()
    if side == "candidate":
        feats.update(_closure_feats())
    return feats

_U1_BASE_EDGES = (
    (("shaar", "0.1.0"), ("noq-proto", "1.3.0")),
    (("shaar", "0.1.0"), ("yggdrasil", "0.3.1")),
    (("shaar", "0.1.0"), ("chacha20poly1305", "0.10.1")),
    (("yggdrasil", "0.3.1"), ("argon2", "0.6.0")),
    (("argon2", "0.6.0"), ("blake2", "0.11.0")),
)

# Old/new snow children mirror the lock records of the removed snow 0.10.0 and the added
# snow 0.10.2. Pinned lock specs are copied exactly; unversioned ones (ring, rustc_version,
# subtle) carry the identities resolved in the local root Cargo.lock. The real compiled
# snow 0.10.2 unit uses only ring and subtle, which the subset rule admits.
_U1_OLD_SNOW_CHILDREN = (
    ("aes-gcm", "0.10.3"), ("blake2", "0.10.6"), ("chacha20poly1305", "0.10.1"),
    ("curve25519-dalek", "4.1.3"), ("getrandom", "0.3.4"), ("ring", "0.17.14"),
    ("rustc_version", "0.4.1"), ("sha2", "0.10.9"), ("subtle", "2.6.1"),
)
_U1_NEW_SNOW_CHILDREN = (
    ("aes-gcm", "0.11.1"), ("blake2", "0.11.0"), ("chacha20poly1305", "0.11.0"),
    ("curve25519-dalek", "5.1.0"), ("getrandom", "0.4.3"), ("ring", "0.17.14"),
    ("rustc_version", "0.4.1"), ("sha2", "0.11.1"), ("subtle", "2.6.1"),
)
# Curve 5.0.0 and 5.1.0 share the same ten lock-record dependency targets; unversioned
# specs carry the identities resolved in the local root Cargo.lock.
_U1_NEW_CURVE_CHILDREN = (
    ("cfg-if", "1.0.5"), ("cpufeatures", "0.3.1"), ("curve25519-dalek-derive", "0.1.1"),
    ("digest", "0.11.3"), ("fiat-crypto", "0.3.0"), ("rand_core", "0.10.1"),
    ("rustc_version", "0.4.1"), ("serde", "1.0.229"), ("subtle", "2.6.1"),
    ("zeroize", "1.9.1"),
)

def _u1_parsed(side, extra=()):
    """Synthetic metadata graph whose edge deltas use only U1 table-backed edges."""
    old = side == "control"
    snow = ("snow", "0.10.0") if old else ("snow", "0.10.2")
    children = _U1_OLD_SNOW_CHILDREN if old else _U1_NEW_SNOW_CHILDREN
    edges = list(_U1_BASE_EDGES)
    edges.append((("noq-proto", "1.3.0"), ("aes-gcm", "0.10.3")))
    edges.append((("aes-gcm", "0.10.3"), ("ghash", "0.5.1")))
    edges.append((("ironwood", "0.2.1"), ("curve25519-dalek", "5.0.0" if old else "5.1.0")))
    for owner, (before, after) in updates.U1_EDGE_RETARGETS.items():
        edges.extend(((("shaar", "0.1.0"), owner), (owner, before if old else after)))
    edges.append((("shaar", "0.1.0"), ("libp2p", "0.1.0")))
    edges.append((("libp2p", "0.1.0"), ("libp2p-noise", "0.47.0")))
    edges.append((("libp2p-noise", "0.47.0"), snow))
    edges.extend((snow, child) for child in children)
    if old:
        edges.append((("ctutils", "0.4.3"), ("cmov", "1.0.0")))
    else:
        edges.append((("ctutils", "0.4.8"), ("cmov", "1.0.0")))
        edges.append((("aes", "0.9.4"), ("cipher", "0.5.2")))
    return _parsed(edges + list(extra), _u1_feats(side))

def _u1_units():
    """Control units plus the exact candidate replacements for removed identities."""
    control_feats = _u1_feats("control")
    candidate_feats = _u1_feats("candidate")

    def owned(name, version, feats):
        unit = _form(name, version)
        unit["package"] = next(key for key in feats if key[:2] == (name, version))
        return unit

    old_curve = owned("curve25519-dalek", "5.0.0", control_feats)
    old_snow = owned("snow", "0.10.0", control_feats)
    old_snow["features"] = ["blake2", "getrandom", "ring", "ring-resolver", "sha2", "std"]
    old_snow["dependencies"] = [_dep(name, _form(name, version))
                                for name, version in _U1_OLD_SNOW_CHILDREN]
    ironwood = _form("ironwood", "0.2.1", deps=(_dep("curve25519-dalek", old_curve),))
    ironwood["package"] = next(key for key in candidate_feats if key[0] == "ironwood")
    shaar = _form("shaar", "0.1.0", deps=(_dep("ironwood", ironwood),))
    shaar["package"] = next(key for key in control_feats if key[0] == "shaar")
    subtle = _form("subtle", "2.6.1")
    digest = owned("digest", "0.10.7", control_feats)
    digest.update(features=["mac", "subtle"], dependencies=[_dep("subtle", subtle)])
    getrandom = _form("getrandom", "0.3.4")
    control = [shaar, ironwood, old_curve, old_snow, owned("blake2", "0.10.6", control_feats),
               digest, getrandom]
    dropped = (("blake2", "0.10.6"), ("curve25519-dalek", "5.0.0"), ("snow", "0.10.0"),
               ("getrandom", "0.3.4"))
    candidate = [copy.deepcopy(unit) for unit in control if unit["package"][:2] not in dropped]
    candidate[-1].update(features=[], dependencies=[])
    candidate[1]["dependencies"] = [_dep("curve25519-dalek",
                                         owned("curve25519-dalek", "5.1.0", candidate_feats))]
    snow = owned("snow", "0.10.2", candidate_feats)
    snow["features"] = ["ring", "ring-resolver"]
    snow["dependencies"] = [_dep(name, _form(name, version))
                            for name, version in _U1_NEW_SNOW_CHILDREN]
    aes = owned("aes", "0.9.4", candidate_feats)
    aes["dependencies"] = [_dep("cipher", _form("cipher", "0.5.2")),
                           _dep("cpubits", _form("cpubits", "0.1.1")),
                           _dep("cpufeatures", _form("cpufeatures", "0.3.1"))]
    curve = owned("curve25519-dalek", "5.1.0", candidate_feats)
    curve["dependencies"] = [_dep(name, _form(name, version))
                             for name, version in _U1_NEW_CURVE_CHILDREN]
    candidate.extend((snow, aes, curve))
    # cpubits 0.1.1 has no lock dependencies: its unit carries no dependency targets.
    candidate.append(owned("cpubits", "0.1.1", candidate_feats))
    return control, candidate

class U1TransitionTests(unittest.TestCase):
    """Task #530 U1 lane: only the exact checksum-bound table transition is admitted."""

    def run_u1(self, mutate=None, mutate_units=None, extra=()):
        parsed = {"approved_route": _u1_parsed("control"),
                  "candidate": _u1_parsed("candidate", extra)}
        control_units, candidate_units = _u1_units()
        if mutate_units:
            mutate_units(candidate_units)
        if mutate:
            mutate(parsed)
        return parsed, {"approved_route": control_units, "candidate": candidate_units}

    def feats_key(self, feats, name, version):
        return next(key for key in feats if key[:2] == (name, version))

    def test_exact_u1_transition_is_admitted_by_bind_u1(self):
        # The full control comparison (ktav and SDK growth normalization first) is covered
        # by KtavGrowthU1Tests; this fixture has no ktav identity.
        parsed, unitsets = self.run_u1()
        self.assertTrue(y.bind_u1(parsed, unitsets))

    def test_graphs_without_u1_identities_are_reported_inactive(self):
        parsed = {"approved_route": _parsed([], {}), "candidate": _parsed([], {})}
        unitsets = {"approved_route": [], "candidate": []}
        self.assertFalse(y.bind_u1(parsed, unitsets))

    def test_unchanged_graphs_keep_the_transition_inactive_and_partial_deltas_fail(self):
        """No lock change is inactive; dropping a removed identity without an addition is partial."""
        units, _ = _u1_units()
        unitsets = {"approved_route": units, "candidate": units}
        unchanged = {"approved_route": _u1_parsed("control"), "candidate": _u1_parsed("control")}
        self.assertFalse(y.bind_u1(unchanged, unitsets))
        record = updates.U1_REMOVED_PACKAGES[("snow", "0.10.0", graph.REGISTRY)]
        del unchanged["candidate"][4][_u1_key("snow", "0.10.0", record["checksum"])]
        with self.assertRaisesRegex(AuditError, "U1 added candidate identities mismatch"):
            y.bind_u1(unchanged, unitsets)

    def test_retained_identity_changes_are_limited_to_the_proven_facts(self):
        digest = self.feats_key(_u1_feats("candidate"), "digest", "0.10.7")

        def metadata_extra(parsed):
            parsed["candidate"][4][digest] = ("x",)

        def unit_extra(candidate_units):
            unit = next(u for u in candidate_units if u["package"][:2] == ("digest", "0.10.7"))
            unit["features"] = ["x"]

        for label, kwargs, message in (
                ("metadata", {"mutate": metadata_extra}, "unapproved feature change: digest"),
                ("unit", {"mutate_units": unit_extra}, "unapproved unit feature change: digest")):
            with self.subTest(case=label):
                parsed, unitsets = self.run_u1(**kwargs)
                with self.assertRaisesRegex(AuditError, message):
                    y.bind_u1(parsed, unitsets)

    def test_accepted_transition_returns_inputs_with_it_undone(self):
        windows = _form("windows-sys", "0.52.0")  # first compiled by the Windows graph
        parsed, unitsets = self.run_u1(mutate_units=lambda units: units.append(windows))
        undone_parsed, undone = y.bind_u1(parsed, unitsets)
        features = {k: v for k, v in undone_parsed["candidate"][4].items()
                    if k[:2] not in y.CLOSURE}
        self.assertEqual(features, parsed["approved_route"][4])
        self.assertEqual(sorted(u["package"] for u in undone["candidate"]),
                         sorted(u["package"] for u in unitsets["approved_route"]))

    def test_closure_identities_exist_only_in_the_candidate(self):
        """The control predates the closure: one in the control or a partial one is rejected."""
        key = next(k for k in _closure_feats() if k[0] == "crypto_box")
        cases = {"in-control": (lambda parsed: parsed["approved_route"][4].__setitem__(key, ()),
                                "yggdrasil closure already present in the control"),
                 "incomplete": (lambda parsed: parsed["candidate"][4].pop(key),
                                "yggdrasil closure identities differ from the declaration")}
        for label, (mutate, message) in cases.items():
            with self.subTest(case=label):
                parsed, unitsets = self.run_u1(mutate=mutate)
                with self.assertRaisesRegex(AuditError, message):
                    y.bind_u1(parsed, unitsets)

    def test_wrong_checksums_and_missing_unrelated_or_drifted_deltas_fail(self):
        added = self.feats_key(_u1_feats("candidate"), "snow", "0.10.2")
        retained = self.feats_key(_u1_feats("candidate"), "aes-gcm", "0.10.3")
        shaar = self.feats_key(_u1_feats("candidate"), "shaar", "0.1.0")

        def forged(key):
            return key[:2] + (_U1_REG + ":" + "0" * 64,)

        def swap(candidate_key):
            def mutate(parsed):
                feats = parsed["candidate"][4]
                feats[forged(candidate_key)] = feats.pop(candidate_key)
            return mutate

        drift = "candidate package features differ across the U1 transition"
        cases = {
            "wrong-added-checksum": (swap(added), "U1 added candidate identities mismatch"),
            "wrong-retained-checksum": (swap(retained), "U1 retained candidate checksum mismatch"),
            "missing-added-package": (
                lambda parsed: parsed["candidate"][4].pop(added),
                "U1 added candidate identities mismatch"),
            "unrelated-package-addition": (
                lambda parsed: parsed["candidate"][4].update(
                    {("evil", "1.0.0", _U1_REG + ":" + "9" * 64): ()}),
                drift),
            "unapproved-feature-drift": (
                lambda parsed: parsed["candidate"][4].__setitem__(shaar, ("x",)),
                "unapproved feature change: shaar"),
        }
        for label, (mutate, message) in cases.items():
            with self.subTest(case=label):
                parsed, unitsets = self.run_u1(mutate=mutate)
                with self.assertRaisesRegex(AuditError, message):
                    y.bind_u1(parsed, unitsets)

    def test_stale_removed_identity_in_candidate_features_fails(self):
        record = updates.U1_REMOVED_PACKAGES[("snow", "0.10.0", graph.REGISTRY)]

        def mutate(parsed):
            parsed["candidate"][4][_u1_key("snow", "0.10.0", record["checksum"])] = ()

        parsed, unitsets = self.run_u1(mutate=mutate)
        with self.assertRaisesRegex(AuditError,
                                    "U1 removed identity still in candidate features: snow"):
            y.bind_u1(parsed, unitsets)

    def test_premature_added_identity_in_control_features_fails(self):
        record = updates.U1_ADDED_PACKAGES[("snow", "0.10.2", graph.REGISTRY)]

        def mutate(parsed):
            parsed["approved_route"][4][_u1_key("snow", "0.10.2", record["checksum"])] = ()

        parsed, unitsets = self.run_u1(mutate=mutate)
        with self.assertRaisesRegex(AuditError,
                                    "U1 added identity already in control features: snow"):
            y.bind_u1(parsed, unitsets)

    def test_unapproved_edges_units_and_dependencies_and_stale_removals_fail(self):
        def stale_removed_unit(candidate_units):
            unit = _form("snow", "0.10.0")
            unit["package"] = self.feats_key(_u1_feats("control"), "snow", "0.10.0")
            candidate_units.append(unit)

        def stale_removed_dependency(candidate_units):
            target = _form("blake2", "0.10.6")
            target["package"] = self.feats_key(_u1_feats("control"), "blake2", "0.10.6")
            candidate_units[0]["dependencies"].append(_dep("blake2", target))

        def unapproved_unit(candidate_units):
            candidate_units.append(_form("evil"))

        def unapproved_unit_dependency(candidate_units):
            owner = _form("zeroize", "1.9.1")
            owner["package"] = ("zeroize", "1.9.1", _U1_REG + ":" + "d" * 64)
            candidate_units[0]["dependencies"].append(_dep("zeroize", owner))

        cases = {
            "unapproved-edge": (None, ((("argon2", "0.6.0"), ("libc", "0.2.191")),),
                                "unapproved dependency edge: argon2"),
            "endpoint-only-incoming-edge": (None, ((("shaar", "0.1.0"), ("snow", "0.10.2")),),
                                            "unapproved dependency edge: shaar"),
            "stale-removed-unit": (stale_removed_unit, (), "U1 removed package still compiles"),
            "stale-removed-dependency": (stale_removed_dependency, (),
                                         "still depends on a removed package"),
            "unapproved-unit": (unapproved_unit, (), "unapproved candidate unit"),
            "unapproved-unit-dependency": (unapproved_unit_dependency, (),
                                           "unapproved unit dependency"),
        }
        for label, (mutate_units, extra, message) in cases.items():
            with self.subTest(case=label):
                parsed, unitsets = self.run_u1(mutate_units=mutate_units, extra=extra)
                with self.assertRaisesRegex(AuditError, message):
                    y.bind_u1(parsed, unitsets)

    def test_noise_incoming_edge_must_transition_exactly(self):
        """The libp2p-noise -> snow resolver edge is admitted only as old/new pair."""

        def drop_edge(parsed):
            node = parsed["candidate"][2][("libp2p-noise", "0.47.0")]
            node["deps"] = [dep for dep in node["deps"] if dep["pkg"] != ("snow", "0.10.2")]

        def retarget_edge(parsed):
            # Retarget to an already-existing graph target: a nonexistent node
            # would fail graph traversal with KeyError instead of producing
            # the expected guard AuditError.
            node = parsed["candidate"][2][("libp2p-noise", "0.47.0")]
            node["deps"][0]["pkg"] = ("libp2p", "0.1.0")

        cases = {"missing": drop_edge, "wrong-target": retarget_edge}
        for label, mutate in cases.items():
            with self.subTest(case=label):
                parsed, unitsets = self.run_u1(mutate=mutate)
                with self.assertRaisesRegex(AuditError, "libp2p-noise"):
                    y.bind_u1(parsed, unitsets)

    def test_noise_edge_absent_on_both_sides_fails_specifically(self):
        """The noise edge is mandatory: with neither edge present check_edges passes silently."""

        def drop_both(parsed):
            for side, snow in (("approved_route", ("snow", "0.10.0")),
                               ("candidate", ("snow", "0.10.2"))):
                node = parsed[side][2][("libp2p-noise", "0.47.0")]
                node["deps"] = [dep for dep in node["deps"] if dep["pkg"] != snow]

        parsed, unitsets = self.run_u1(mutate=drop_both)
        with self.assertRaisesRegex(AuditError, "libp2p-noise"):
            y.bind_u1(parsed, unitsets)

    def test_extra_incoming_snow_edge_from_other_owner_fails(self):
        def extra_owner(parsed):
            node = parsed["candidate"][2][("shaar", "0.1.0")]
            node["deps"].append({"pkg": ("snow", "0.10.2"), "dep_kinds": [{"kind": None}]})

        parsed, unitsets = self.run_u1(mutate=extra_owner)
        with self.assertRaisesRegex(AuditError,
                                    "unapproved dependency edge: shaar -> snow"):
            y.bind_u1(parsed, unitsets)

    def test_wrong_snow_metadata_child_edge_fails(self):
        def wrong_child(parsed):
            # An existing graph target that is not already a snow child: a
            # package absent from the graph would fail traversal with KeyError,
            # not with the expected guard AuditError.
            parsed["candidate"][2][("snow", "0.10.2")]["deps"].append(
                {"pkg": ("shaar", "0.1.0"), "dep_kinds": [{"kind": None}]})

        parsed, unitsets = self.run_u1(mutate=wrong_child)
        with self.assertRaisesRegex(AuditError, "unapproved dependency edge: snow"):
            y.bind_u1(parsed, unitsets)

    def test_snow_resolver_unit_dependency_mutations_fail(self):
        def snow_unit(candidate_units):
            return next(unit for unit in candidate_units if unit["package"][0] == "snow")

        def drop_optional(candidate_units):
            unit = snow_unit(candidate_units)
            unit["dependencies"] = [dep for dep in unit["dependencies"]
                                    if dep["unit"]["package"][0] in ("ring", "subtle")]

        def swap_getrandom(candidate_units):
            snow_unit(candidate_units)["dependencies"][4]["unit"]["package"] = \
                ("getrandom", "0.3.4", _U1_REG + ":" + "0" * 64)

        def add_zeroize(candidate_units):
            snow_unit(candidate_units)["dependencies"].append(
                _dep("zeroize", _form("zeroize", "1.9.1")))

        cases = {"wrong-pinned-version": swap_getrandom, "extra-child": add_zeroize}
        for label, mutate_units in cases.items():
            with self.subTest(case=label):
                parsed, unitsets = self.run_u1(mutate_units=mutate_units)
                with self.assertRaisesRegex(AuditError, "snow"):
                    y.bind_u1(parsed, unitsets)
        parsed, unitsets = self.run_u1(mutate_units=drop_optional)
        self.assertTrue(y.bind_u1(parsed, unitsets))

    def test_added_units_may_leave_declared_dependencies_off_but_not_add_others(self):
        def leave_off(candidate_units):
            aes = next(unit for unit in candidate_units if unit["package"][0] == "aes")
            aes["dependencies"] = aes["dependencies"][:2]

        def add_undeclared(candidate_units):
            aes = next(unit for unit in candidate_units if unit["package"][0] == "aes")
            aes["dependencies"].append(_dep("zeroize", _form("zeroize", "1.9.1")))

        parsed, unitsets = self.run_u1(mutate_units=leave_off)
        self.assertTrue(y.bind_u1(parsed, unitsets))
        parsed, unitsets = self.run_u1(mutate_units=add_undeclared)
        with self.assertRaisesRegex(AuditError,
                                    r"unapproved U1 added unit dependency: aes@0\.9\.4"):
            y.bind_u1(parsed, unitsets)

    def test_cpubits_none_dependency_record_admits_only_the_empty_unit(self):
        """cpubits 0.1.1 has dependencies=None in the exact lock record: the
        guard must treat that as an empty declared set, so the unit compiles
        only when it declares no dependency targets."""

        def add_dependency(candidate_units):
            cpubits = next(u for u in candidate_units
                           if u["package"][:2] == ("cpubits", "0.1.1"))
            cpubits["dependencies"].append(
                _dep("cpufeatures", _form("cpufeatures", "0.3.1")))

        parsed, unitsets = self.run_u1()
        self.assertTrue(y.bind_u1(parsed, unitsets))
        with self.assertRaisesRegex(AuditError,
                                    r"unapproved U1 added unit dependency: cpubits@0\.1\.1"):
            parsed, unitsets = self.run_u1(mutate_units=add_dependency)
            y.bind_u1(parsed, unitsets)

    def test_unpaired_removed_blake2_needs_no_replacement_but_snow_does(self):
        """blake2 0.10.6 has no added identity and its candidate unit is already gone."""
        parsed, unitsets = self.run_u1()
        self.assertNotIn(("blake2", "0.10.6"), [u["package"][:2] for u in unitsets["candidate"]])
        self.assertTrue(y.bind_u1(parsed, unitsets))

    def test_multibase_transition_is_neutralized_for_the_unit_comparison(self):
        old, new, helper = _form("multibase", "0.9.3"), _form("multibase", "0.9.3"), _form("base45")
        old["dependencies"] = [_dep("base45", helper)]
        new["package"] = ("multibase", "0.9.3", "path:prepared:multibase@0.9.3:x")
        self.assertEqual(y._multibase_neutral([old, helper]), y._multibase_neutral([new]))

    def test_snow_replacement_unit_feature_drift_fails(self):
        """The snow 0.10.2 compiler feature vector cannot drift from 0.10.0."""

        def add_feature(candidate_units):
            snow = next(u for u in candidate_units
                        if u["package"][:2] == ("snow", "0.10.2"))
            snow["features"] = list(snow["features"]) + ["std"]

        parsed, unitsets = self.run_u1(mutate_units=add_feature)
        with self.assertRaisesRegex(AuditError, "unapproved unit feature change: snow"):
            y.bind_u1(parsed, unitsets)

    def test_missing_snow_replacement_unit_fails(self):
        """The added snow identity must still compile: dropping its unit alone
        must not be excused by the removed control snow 0.10.0 identity."""

        def drop_snow(candidate_units):
            candidate_units[:] = [u for u in candidate_units
                                  if u["package"][:2] != ("snow", "0.10.2")]

        parsed, unitsets = self.run_u1(mutate_units=drop_snow)
        with self.assertRaisesRegex(AuditError,
                                    "replacement unit is missing: snow"):
            y.bind_u1(parsed, unitsets)

def _ktav_growth_parsed(side):
    """The U1 graph plus the checksum-bound ktav transition and, on the candidate only, the
    SDK-growth lane. argon2 is stripped on both sides like in the pinned control, so bind_u1
    must excuse that known SDK_GROWTH identity when it is absent from both."""
    old = side == "control"
    parsed = _u1_parsed(side)
    ktav = y.KTAV_OLD if old else y.KTAV_NEW
    feats = {key: v for key, v in parsed[4].items()
             if key[:2] != ("argon2", "0.6.0")}
    feats[ktav] = ()
    edges = [(("shaar", "0.1.0"), ktav[:2])]
    edges.extend((ktav[:2], dep) for dep in y.KTAV_DEPS)
    if not old:
        edges.extend(sorted(y.SDK_GROWTH_EDGES,
                            key=lambda edge: edge[0][0] + " " + edge[1][0]))
        for (name, version), checksum in y.SDK_GROWTH.items():
            feats[(name, version, _U1_REG + ":" + checksum)] = ()
    packages, nodes = parsed[1], parsed[2]
    packages.pop(("argon2", "0.6.0"), None)
    nodes.pop(("argon2", "0.6.0"), None)
    for node in nodes.values():
        node["deps"] = [dep for dep in node["deps"]
                        if dep["pkg"] != ("argon2", "0.6.0")]
    for source, target in edges:
        packages[source] = {"name": source[0], "version": source[1]}
        packages[target] = {"name": target[0], "version": target[1]}
        nodes.setdefault(source, {"deps": []})["deps"].append(
            {"pkg": target, "dep_kinds": [{"kind": None}]})
        nodes.setdefault(target, {"deps": []})
    return (parsed[0], packages, nodes, parsed[3], feats,
            parsed[5], parsed[6], parsed[7])

class KtavGrowthU1Tests(unittest.TestCase):
    """The ktav transition plus SDK growth must still be bound on the raw
    graphs before the comparison normalization remaps the ktav identity."""

    def parsed(self):
        return {"approved_route": _ktav_growth_parsed("control"),
                "candidate": _ktav_growth_parsed("candidate")}

    def unitsets(self):
        control_units, candidate_units = _u1_units()
        return {"approved_route": control_units, "candidate": candidate_units}

    def test_candidate_matches_control_accepts_ktav_growth_over_u1(self):
        features._candidate_matches_control(self.parsed(), self.unitsets())

    def test_mutated_ktav_edge_fails_on_raw_edges(self):
        parsed = self.parsed()
        node = parsed["candidate"][2][y.KTAV_NEW[:2]]
        node["deps"] = [dep for dep in node["deps"] if dep["pkg"] != ("itoa", "1.0.18")]
        # Swap to an existing graph target that is not already a ktav child, so
        # a guard-generated unapproved-edge AuditError is the failure reason,
        # not a malformed graph (added package with no metadata node).
        node["deps"].append({"pkg": ("shaar", "0.1.0"), "dep_kinds": [{"kind": None}]})
        with self.assertRaisesRegex(AuditError, "unapproved dependency edge"):
            features._candidate_matches_control(parsed, self.unitsets())

    def test_wrong_sdk_growth_identity_fails(self):
        parsed = self.parsed()
        feats = parsed["candidate"][4]
        key = ("rtoolbox", "0.0.6", _U1_REG + ":" + y.SDK_GROWTH[("rtoolbox", "0.0.6")])
        feats[key[:2] + (_U1_REG + ":" + "1" * 64,)] = feats.pop(key)
        with self.assertRaisesRegex(AuditError, "unapproved SDK growth registry identity"):
            features._candidate_matches_control(parsed, self.unitsets())

    def test_bind_u1_proves_the_raw_normalization_and_excuses_absent_argon2(self):
        """The normalized inputs are admitted only when they are exactly what
        comparison_inputs derives from raw; the argon2 identity, absent from
        both sides like in the pinned b2f1d5f control, is excused."""
        raw_parsed, raw_units = self.parsed(), self.unitsets()
        bound, bound_units = y.comparison_inputs(raw_parsed, raw_units)
        self.assertTrue(y.bind_u1(bound, bound_units, raw=(raw_parsed, raw_units)))

        tampered = {"approved_route": bound["approved_route"],
                    "candidate": bound["candidate"][:4]
                    + (dict(bound["candidate"][4]),) + bound["candidate"][5:]}
        tampered["candidate"][4][("evil", "1.0.0", _U1_REG + ":" + "9" * 64)] = ()
        with self.assertRaisesRegex(AuditError, "comparison inputs do not match"):
            y.bind_u1(tampered, bound_units, raw=(raw_parsed, raw_units))

    def test_sdk_growth_identity_present_on_one_side_only_fails(self):
        bound, bound_units = y.comparison_inputs(self.parsed(), self.unitsets())
        checksum = y.SDK_GROWTH[("argon2", "0.6.0")]
        bound["candidate"][4][("argon2", "0.6.0", _U1_REG + ":" + checksum)] = ()
        with self.assertRaisesRegex(AuditError,
                                    "U1 retained identity missing or duplicated: argon2"):
            y.bind_u1(bound, bound_units)


class WiringTests(unittest.TestCase):
    def run_case(self, candidate_units, closure=True):
        from baseline.test_ygg_closure import _candidate, _control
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


if __name__ == "__main__":
    unittest.main()
