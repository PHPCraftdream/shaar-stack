# SPDX-License-Identifier: MIT OR Apache-2.0
"""Keep the three-role control independent of candidate dev-lock changes."""
import copy
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import baseline

ROOT = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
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


def _u1_feats(side):
    """Retained changed U1 identities plus the exact removed (control) or added (candidate) set."""
    feats = {_u1_key(name, version, checksum): ()
             for (name, version, _), checksum in updates.U1_EDGE_CHECKSUMS.items()}
    records = updates.U1_REMOVED_PACKAGES if side == "control" else updates.U1_ADDED_PACKAGES
    for (name, version, _), record in records.items():
        feats[_u1_key(name, version, record["checksum"])] = ()
    return feats


_U1_BASE_EDGES = (
    (("shaar", "0.1.0"), ("noq-proto", "1.3.0")),
    (("shaar", "0.1.0"), ("yggdrasil", "0.3.1")),
    (("shaar", "0.1.0"), ("chacha20poly1305", "0.10.1")),
    (("yggdrasil", "0.3.1"), ("argon2", "0.6.0")),
    (("argon2", "0.6.0"), ("blake2", "0.11.0")),
)


def _u1_parsed(side, extra=()):
    """Synthetic metadata graph whose edge deltas use only U1 table-backed edges."""
    old = side == "control"
    edges = list(_U1_BASE_EDGES)
    edges.append((("noq-proto", "1.3.0"), ("aes-gcm", "0.10.3" if old else "0.11.1")))
    edges.append((("ironwood", "0.2.1"), ("curve25519-dalek", "5.0.0" if old else "5.1.0")))
    edges.append((("aes-gcm", "0.10.3" if old else "0.11.1"),
                  ("ghash", "0.5.1" if old else "0.6.0")))
    if old:
        edges.append((("ctutils", "0.4.3"), ("cmov", "1.0.0")))
        edges.append((("snow", "0.10.0"), ("blake2", "0.10.6")))
    else:
        edges.append((("ctutils", "0.4.8"), ("cmov", "1.0.0")))
        edges.append((("aes", "0.9.4"), ("cipher", "0.5.2")))
    return _parsed(edges + list(extra), _u1_feats(side))


def _u1_units():
    """Control units plus the exact candidate replacement for the removed curve25519-dalek."""
    feats = _u1_feats("control")
    old_curve = _form("curve25519-dalek", "5.0.0")
    old_curve["package"] = next(key for key in feats if key[:2] == ("curve25519-dalek", "5.0.0"))
    ironwood = _form("ironwood", "0.2.1", deps=(_dep("curve25519-dalek", old_curve),))
    ironwood["package"] = next(key for key in feats if key[0] == "ironwood")
    blake2 = _form("blake2", "0.10.6")
    blake2["package"] = next(key for key in feats if key[:2] == ("blake2", "0.10.6"))
    shaar = _form("shaar", "0.1.0", deps=(_dep("ironwood", ironwood),))
    shaar["package"] = next(key for key in feats if key[0] == "shaar")
    control = [shaar, ironwood, old_curve, blake2]
    candidate_feats = _u1_feats("candidate")
    dropped = (("blake2", "0.10.6"), ("curve25519-dalek", "5.0.0"))
    candidate = [copy.deepcopy(unit) for unit in control if unit["package"][:2] not in dropped]
    candidate[1]["dependencies"] = [_dep("curve25519-dalek", dict(
        old_curve, package=next(key for key in candidate_feats
                                if key[:2] == ("curve25519-dalek", "5.1.0"))))]
    for name, version in (("snow", "0.10.2"), ("aes", "0.9.4")):
        unit = _form(name, version)
        unit["package"] = next(key for key in candidate_feats if key[:2] == (name, version))
        candidate.append(unit)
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

    def test_exact_u1_transition_passes_the_full_control_comparison(self):
        parsed, unitsets = self.run_u1()
        self.assertTrue(y.bind_u1(parsed, unitsets))
        features._candidate_matches_control(parsed, unitsets)

    def test_graphs_without_u1_identities_are_reported_inactive(self):
        parsed = {"approved_route": _parsed([], {}), "candidate": _parsed([], {})}
        unitsets = {"approved_route": [], "candidate": []}
        self.assertFalse(y.bind_u1(parsed, unitsets))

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
                drift),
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
            "unapproved-edge": (None, (("argon2", "0.6.0"), ("libc", "0.2.191")),
                                "unapproved dependency edge: argon2"),
            "endpoint-only-incoming-edge": (None, (("shaar", "0.1.0"), ("snow", "0.10.2")),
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


if __name__ == "__main__":
    unittest.main()
