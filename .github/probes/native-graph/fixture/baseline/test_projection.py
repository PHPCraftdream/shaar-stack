# SPDX-License-Identifier: MIT OR Apache-2.0
"""Historical input bindings and prepared-source projection proofs."""
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import baseline
import graph
import prepare
import features
from features import AuditError
from baseline import backend_sources, ygg_closure as y
from baseline.test_ygg_closure import _BASE_EDGES, _REG, _control, _dep, _form, _parsed
ROOT = Path(__file__).resolve().parents[5]

def _manifests(directory):
    root = Path(directory).resolve()
    for name in ("Cargo.toml", "crates/shaar/Cargo.toml"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, root / name)
    return root, root / "Cargo.toml", root / "crates/shaar/Cargo.toml"

class PatchedCodecProjectionTests(unittest.TestCase):
    def check_case(self, mutation=None):
        with tempfile.TemporaryDirectory() as directory:
            root, manifest, sdk_manifest = _manifests(directory)
            relative = Path(graph.GENERATED_PATHS["serde_bencode"])
            prepared = root / relative
            shutil.copytree(ROOT / relative, prepared)
            receipt = prepared.parent / "serde_bencode-0.2.4.provenance.json"
            shutil.copyfile((ROOT / relative).parent / receipt.name, receipt)
            target = {"id": "codec", "name": "serde_bencode", "version": "0.2.4",
                      "source": None, "manifest_path": str(prepared / "Cargo.toml")}
            declaration = {"name": "serde_bencode", "rename": None, "req": "=0.2.4",
                           "kind": "dev", "source": graph.REGISTRY, "target": None}
            owner = {"id": "sdk", "name": "shaar", "version": "0.1.0", "source": None,
                     "manifest_path": str(sdk_manifest), "dependencies": [declaration]}
            edge = {"name": "serde_bencode", "pkg": "codec",
                    "dep_kinds": [{"kind": "dev", "target": None}]}
            product = {"workspace_root": str(root), "packages": [owner, target],
                       "resolve": {"nodes": [{"id": "sdk", "deps": [edge]}, {"id": "codec", "deps": []}]}}
            consumer = copy.deepcopy(product)
            consumer["resolve"]["nodes"][0]["deps"] = []
            context = {"product": product, "consumer": consumer,
                       "product_root_manifest": {"path": str(manifest),
                            "sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()},
                       "bencode_archive": str(ROOT / "target/native-graph-archives/serde_bencode-0.2.4.crate")}
            if mutation == "normal":
                declaration["kind"] = None
                edge["dep_kinds"][0]["kind"] = None
            elif mutation == "condition":
                declaration["target"] = 'cfg(windows)'
            elif mutation == "requirement":
                declaration["req"] = "^0.2.4"
            elif mutation == "source":
                declaration["source"] = "git+https://invalid.example/codec"
            elif mutation == "root_snapshot":
                context["product_root_manifest"]["sha256"] = "0" * 64
            elif mutation == "missing_archive":
                del context["bencode_archive"]
            elif mutation == "archive":
                bad = root / "bad.crate"
                bad.write_bytes(b"not the approved archive")
                context["bencode_archive"] = str(bad)
            elif mutation == "prepared_source":
                with (prepared / "Cargo.toml").open("ab") as stream:
                    stream.write(b"\n# unreviewed source\n")
            elif mutation == "receipt":
                doc = json.loads(receipt.read_text())
                doc["package"] = "forged"
                receipt.write_text(json.dumps(doc))
            elif mutation == "consumer_edge":
                consumer["resolve"]["nodes"][0]["deps"] = [copy.deepcopy(edge)]
            elif mutation == "patch":
                text = manifest.read_text()
                old = 'serde_bencode = { path = "target/native-graph/serde_bencode-0.2.4" }'
                self.assertIn(old, text)
                manifest.write_text(text.replace(old, old.replace('serde_bencode-0.2.4', 'other-0.2.4'), 1))
                context["product_root_manifest"]["sha256"] = hashlib.sha256(manifest.read_bytes()).hexdigest()
            return graph._prove_dev_projection(("shaar", "0.1.0", "path"),
                       ("serde_bencode", "0.2.4", "path"), context, target_retained=True)

    def test_exact_patched_codec_edge_has_full_source_and_root_provenance(self):
        proof = self.check_case()
        self.assertEqual(proof["ground"], "dev-only")
        self.assertEqual(proof["archive_sha256"], "a70dfc7b7438b99896e7f8992363ab8e2c4ba26aa5ec675d32d1c3c2c33d413e")
        self.assertEqual(proof["alias"], "serde_bencode")
        self.assertEqual(proof["target_conditions"], [""])
        self.assertTrue(proof["prepared_manifest_sha256"])
        self.assertTrue(proof["prepared_receipt_sha256"])
        self.assertTrue(proof["root_manifest_sha256"])

    def test_projection_rejects_kind_condition_source_and_provenance_forgery(self):
        for mutation in ("normal", "condition", "requirement", "source", "root_snapshot",
                         "missing_archive", "archive", "prepared_source", "receipt", "consumer_edge", "patch"):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.check_case(mutation)

class PreparedNoqProjectionTests(unittest.TestCase):
    def check_case(self, mutation=None):
        with tempfile.TemporaryDirectory() as directory:
            root, manifest, sdk_manifest = _manifests(directory)
            for name in ("target/backend", ".github/scripts/backend"):
                shutil.copytree(ROOT / name, root / name)
            prepared = root / graph.GENERATED_PATHS["noq"]
            declaration = {"name": "noq", "rename": None, "req": "=1.7.0", "kind": "dev",
                           "source": graph.REGISTRY, "target": None, "features": ["rustls"],
                           "uses_default_features": False}
            target = {"id": "runtime", "name": "noq", "version": "1.7.0",
                      "source": None, "manifest_path": str(prepared / "Cargo.toml")}
            owner = {"id": "sdk", "name": "shaar", "version": "0.1.0", "source": None,
                     "manifest_path": str(sdk_manifest), "dependencies": [declaration]}
            edge = {"name": "noq", "pkg": "runtime", "dep_kinds": [{"kind": "dev", "target": None}]}
            product = {"workspace_root": str(root), "packages": [owner, target],
                       "resolve": {"nodes": [{"id": "sdk", "deps": [edge]}, {"id": "runtime", "deps": []}]}}
            receipt = root / "target/backend/provenance.json"
            if mutation == "version":
                target["version"] = declaration["req"] = "1.7.1"
            elif mutation == "registry_target":
                target["source"] = graph.REGISTRY
            elif mutation == "feature":
                declaration["features"] = ["rustls", "std"]
            elif mutation == "patch":
                text = manifest.read_text()
                old = 'noq = { path = "target/backend/noq/noq-1.7.0" }'
                self.assertIn(old, text)
                manifest.write_text(text.replace(old, old.replace("noq-1.7.0", "other-1.7.0"), 1))
            elif mutation == "unpatched_registry":
                text = manifest.read_text()
                old = 'noq = { path = "target/backend/noq/noq-1.7.0" }\n'
                self.assertIn(old, text)
                manifest.write_text(text.replace(old, "", 1))
                target["source"] = graph.REGISTRY
            elif mutation == "tree":
                (prepared / "src/unreviewed.rs").write_text("// unreviewed source\n")
            elif mutation == "receipt":
                document = json.loads(receipt.read_text())
                document["archives"]["noq"] = "0" * 64
                receipt.write_text(json.dumps(document))
            elif mutation == "missing_receipt":
                receipt.unlink()
            elif mutation == "duplicate_dev_edge":
                # Only the one-edge-per-target check distinguishes this duplicate.
                product["resolve"]["nodes"][0]["deps"].append(copy.deepcopy(edge))
            consumer = copy.deepcopy(product)
            consumer["resolve"]["nodes"][0]["deps"] = []
            context = {"product": product, "consumer": consumer,
                       "product_root_manifest": {"path": str(manifest),
                            "sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()}}
            identity = ("noq", target["version"], target.get("source") or "path")
            return graph._prove_dev_projection(("shaar", "0.1.0", "path"), identity,
                                               context, target_retained=True)

    def test_exact_patched_noq_edge_has_backend_source_provenance(self):
        proof = self.check_case()
        self.assertEqual(proof["archive_sha256"],
                         "89e91d0e85b20fd0d66cada5764e57c072812060005b731d4aa9513a11027753")
        self.assertEqual(proof["alias"], "noq")
        self.assertEqual(proof["target_conditions"], [""])
        self.assertTrue(proof["prepared_manifest_sha256"])
        self.assertTrue(proof["root_manifest_sha256"])

    def test_noq_projection_rejects_version_registry_feature_patch_and_source_forgery(self):
        cases = {
            # The declaration loop (projection.py: metadata declaration corroboration) runs
            # before the registry/patch branch, so a target version outside
            # SOURCE_LESS_PATCHES is refused there, not by the registry source message.
            "version": "metadata declaration does not corroborate dev projection",
            "registry_target": "approved patched target resolved to the plain registry package",
            "feature": "noq rustls feature declaration mismatch",
            "patch": "approved patch path mismatch",
            "tree": "prepared noq source tree mismatch",
            "receipt": "noq provenance archive mismatch",
            "missing_receipt": "noq provenance receipt missing or linked",
        }
        for mutation, message in cases.items():
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError) as raised:
                    self.check_case(mutation)
                self.assertEqual(str(raised.exception), message)
        proof = self.check_case("unpatched_registry")
        self.assertNotIn("prepared_manifest_path", proof, "an unpatched baseline role needs no prepared proof")

    def test_noq_projection_rejects_extraneous_dev_resolve_edge(self):
        with self.assertRaises(ValueError) as raised:
            self.check_case("duplicate_dev_edge")
        self.assertEqual(str(raised.exception), "product projection edge is not exclusively dev")

def _lock(packages):
    lines = ["version = 4"]
    for name, version, dependencies in packages:
        lines += ["[[package]]", f'name = "{name}"', f'version = "{version}"']
        if name not in ("shaar", "native-graph-normal-consumer"):
            lines.append(f'source = "{graph.REGISTRY}"')
        lines.append(f"dependencies = {json.dumps(dependencies)}")
    return "\n".join(lines).encode()

class FeatureGatedProjectionTests(unittest.TestCase):
    """A loader whose optional helper is on only in the product, plus a re-spelled edge."""

    def audit(self, mutate=None):
        def package(name, dependencies=(), features=None):
            return {"id": name, "name": name, "version": "1.0.0", "source": graph.REGISTRY,
                    "manifest_path": f"/fixture/{name}/Cargo.toml",
                    "dependencies": list(dependencies), "features": features or {}}

        declaration = {"name": "helper", "rename": None, "kind": None, "optional": True,
                       "source": graph.REGISTRY}
        features = {"default": ["derive"], "derive": ["helper"], "helper": ["dep:helper"],
                    "weak": ["helper?/std"]}
        product = {"packages": [package("loader", [declaration], features), package("helper")],
                   "resolve": {"nodes": [
                       {"id": "loader", "features": ["default", "derive", "helper"],
                        "deps": [{"name": "helper", "pkg": "helper",
                                  "dep_kinds": [{"kind": None, "target": None}]}]},
                       {"id": "helper", "features": [], "deps": []}]}}
        consumer = {"packages": [copy.deepcopy(product["packages"][0])],
                    "resolve": {"nodes": [{"id": "loader", "features": [], "deps": []}]}}
        product_lock = [("shaar", "0.1.0", ["loader", "asn"]),
                        ("loader", "1.0.0", ["helper"]), ("helper", "1.0.0", []),
                        ("asn", "1.0.0", ["bits 0.9.1"]), ("bits", "0.9.1", []), ("bits", "0.10.2", [])]
        consumer_lock = [("native-graph-normal-consumer", "0.0.0", ["shaar"]),
                         ("shaar", "0.1.0", ["loader", "asn"]), ("loader", "1.0.0", []),
                         ("asn", "1.0.0", ["bits"]), ("bits", "0.9.1", [])]
        if mutate:
            mutate({"declaration": declaration, "features": features,
                    "product": product["resolve"]["nodes"][0], "consumer": consumer["resolve"]["nodes"][0],
                    "packages": consumer["packages"], "nodes": consumer["resolve"]["nodes"], "helper": product["packages"][1],
                    "product_lock": product_lock, "consumer_lock": consumer_lock})
        return graph.audit_consumer_lock(_lock(product_lock), _lock(consumer_lock),
                                         projection_context={"product": product, "consumer": consumer})

    def test_optional_edge_and_respelled_edge_are_accepted_with_their_ground(self):
        cases = {
            "implicit": (None, ["default", "derive", "helper"]),
            "explicit": (lambda case: (case["features"].update(derive=["dep:helper"]),
                                       case["product"].update(features=["derive"])), ["derive"]),
            "strong": (lambda case: (case["features"].update(derive=["helper/std"]),
                                     case["product"].update(features=["derive"])), ["derive"]),
        }
        for label, (mutate, activators) in cases.items():
            with self.subTest(label):
                edges = self.audit(mutate)["proven_projection_edges"]
                self.assertEqual(len(edges), 1)
                self.assertEqual(edges[0]["ground"], "feature-gated")
                self.assertEqual(edges[0]["target"], ["helper", "1.0.0", graph.REGISTRY])
                self.assertEqual(edges[0]["product_only_activators"], activators)

    def test_feature_gated_refusals(self):
        def retain(case):
            case["packages"].append(case["helper"])
            case["nodes"].append({"id": "helper", "deps": []})
            case["consumer_lock"].append(("helper", "1.0.0", []))
            case["consumer"]["deps"] = [{"name": "helper", "pkg": "helper"}]

        cases = {
            "not optional": (lambda case: case["declaration"].update(optional=False),
                             "not exclusively dev"),
            "active in consumer": (lambda case: case["consumer"].update(features=["derive"]),
                                   "consumer features activate"),
            "consumer edge": (retain, "retains an edge"),
            "no product-only activator": (lambda case: case["product"].update(features=[]),
                                          "no product-only feature"),
            "weak reference only": (lambda case: case["product"].update(features=["weak"]),
                                    "no product-only feature"),
            "added edge": (lambda case: case["consumer_lock"].__setitem__(4, ("bits", "0.9.1", ["loader"])),
                           "adds dependency edges"),
            "ambiguous edge": (lambda case: (case["product_lock"].__setitem__(3, ("asn", "1.0.0", ["bits"])),
                                             case["consumer_lock"].__setitem__(3, ("asn", "1.0.0", ["bits 0.9.1"]))),
                               "not uniquely identified"),
            "unresolvable edge": (lambda case: case["consumer_lock"].__setitem__(3, ("asn", "1.0.0", ["bits 9.0.0"])),
                                  "not uniquely identified"),
        }
        for label, (mutate, message) in cases.items():
            with self.subTest(label), self.assertRaisesRegex(ValueError, message) as raised:
                self.audit(mutate)
            if label in ("not optional", "active in consumer", "consumer edge", "added edge"):
                self.assertIn("('loader', '1.0.0', ", str(raised.exception))
                self.assertIn("-> [('loader'" if label == "added edge" else "-> ('helper', '1.0.0', ",
                              str(raised.exception))

class SerdeMoveInputTests(unittest.TestCase):
    def inputs(self, mutate=None):
        parsed, units = {}, {}
        for role, side in (("approved_route", 0), ("candidate", 1)):
            keys = {name: backend_sources.serde_key(name, side) for name in backend_sources.SERDE_MOVE}
            packages = {name: {"name": name, "version": key[1]} for name, key in keys.items()}
            parsed[role] = (None, packages, {}, None, {key: ("std",) for key in keys.values()}, {}, {}, "")
            units[role] = [{"package": keys["serde"],
                            "dependencies": [{"unit": {"package": keys["serde_core"]}}]}]
        if mutate:
            mutate(parsed)
        return backend_sources.serde_inputs(parsed, units)

    def test_the_reviewed_move_compares_as_the_control_identity(self):
        parsed, units = self.inputs()
        control, candidate = parsed["approved_route"], parsed["candidate"]
        self.assertEqual(candidate[1], control[1])
        self.assertEqual(candidate[4], control[4])
        self.assertEqual(units["candidate"], units["approved_route"])

    def test_foreign_partial_or_mixed_moves_fail(self):
        new = backend_sources.serde_key("serde_core", 1)
        old = backend_sources.serde_key("serde_core", 0)

        def forged(parsed):
            parsed["candidate"][4].pop(new)
            parsed["candidate"][4][new[:2] + ("forged",)] = ("std",)

        for label, mutate in (
                ("checksum", forged),
                ("partial", lambda p: p["candidate"][4].pop(new)),
                ("both versions", lambda p: p["candidate"][4].update({old: ("std",)})),
                ("control", lambda p: p["approved_route"][4].pop(old))):
            with self.subTest(label), self.assertRaisesRegex(AuditError, "unapproved serde"):
                self.inputs(mutate)

class DnsComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = {(n, s): baseline.dns_binding(n, s) for n in backend_sources.DNS_NAMES for s in ("old", "new")}

    def inputs(self):
        parsed, units = {}, {}
        for role, side in (("approved_route", "old"), ("candidate", "new")):
            packages, feats, ids, bindings = {}, {}, {}, {}
            units[role] = []
            for name in backend_sources.DNS_NAMES:
                binding = self.expected[name, side]
                key = backend_sources.dns_key(binding)
                pid = name + "@" + key[1]
                packages[pid] = {"name": name, "version": key[1], "source": None}
                feats[key], ids[key], bindings[pid] = (), pid, dict(binding)
                units[role].append({"package": key, "dependencies": []})
            units[role][0]["dependencies"].append({"unit": {"package": units[role][1]["package"]}})
            parsed[role] = (None, packages, {}, None, feats, ids, bindings, "")
        return parsed, units

    def test_exact_dns_pairs_and_original_inputs(self):
        parsed, units = self.inputs()
        original = copy.deepcopy((parsed, units))
        mapping = backend_sources._dns_mapping(parsed, units)
        self.assertEqual({k[:2]: v[:2] for k, v in mapping.items()}, {
            ("iroh-dns", "1.7.0"): ("iroh-dns", "1.3.0"),
            ("simple-dns", "0.13.1"): ("simple-dns", "0.12.0")})
        self.assertEqual((parsed, units), original)

    def test_dns_binding_and_compiler_drift(self):
        with mock.patch.object(baseline, "dns_binding", side_effect=lambda n, s: self.expected[n, s]):
            for role in ("approved_route", "candidate"):
                for index, name in enumerate(backend_sources.DNS_NAMES):
                    for field in ("archive_sha256", "tree_sha256", "manifest_sha256", "recipe_sha256",
                                  "version", "identity", "package", "metadata", "unit", "missing"):
                        parsed, units = self.inputs()
                        fields, unit = parsed[role], units[role][index]
                        key = unit["package"]
                        pid = fields[5][key]
                        if field == "unit":
                            unit["package"] = key[:2] + (key[2] + "-drift",)
                        elif field == "missing":
                            units[role].pop(index)
                        elif field == "metadata":
                            fields[5][key] = "wrong-id"
                        else:
                            fields[6][pid][field] += "-drift"
                        with self.subTest(role=role, name=name, field=field), self.assertRaises(AuditError):
                            backend_sources._dns_mapping(parsed, units)
                parsed, units = self.inputs()
                owner = units[role][0]["dependencies"][0]["unit"]
                owner["package"] = owner["package"][:2] + ("drift",)
                with self.assertRaisesRegex(AuditError, "DNS unit"):
                    backend_sources._dns_mapping(parsed, units)

    def test_historical_recipe_drift_rejected_before_loading(self):
        with mock.patch.object(subprocess, "check_output", return_value=b"changed"):
            for name in backend_sources.DNS_NAMES:
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "DNS recipe input digest"):
                    baseline.dns_binding(name, "old")

class HistoricalInputTests(unittest.TestCase):
    def test_historical_commands_and_archives_are_role_bound(self):
        repo = prepare.REPO
        old = baseline.historical_inputs(repo, "baseline")
        control = baseline.historical_inputs(repo, "approved_route")
        self.assertEqual(set(old), {"iroh", "noq", "noq-proto", "simple-dns"})
        self.assertEqual(control, {**old, "iroh-dns": "80276761b56e904e26ea71d0863beef0bb8d5ab6b639cbd1338e4b615209e3a1"})
        with self.assertRaises(ValueError):
            baseline.historical_inputs(repo, "candidate")
        with tempfile.TemporaryDirectory() as tmp:
            for role in ("baseline", "approved_route"):
                root = Path(tmp) / role
                commands = []
                baseline.prepare_sources(repo, root, commands.append)
                for name, index, flag in (("iroh", 0, "--iroh-archive"), ("noq", 0, "--runtime-archive"),
                                          ("noq-proto", 0, "--noq-archive"), ("simple-dns", 2, "--archive")):
                    version = "0.12.0" if name == "simple-dns" else "1.3.0"
                    expected = repo / "target/native-graph-control-archives" / f"{name}-{version}" / f"{name}.crate"
                    argv = commands[index]
                    self.assertEqual(Path(argv[argv.index(flag) + 1]), expected)
                    self.assertTrue(Path(argv[2]).is_relative_to(root))

    def test_no_fallback_to_candidate_bytes(self):
        original = baseline.historical_archive
        for name, path in (("iroh", "backend-archives/iroh/iroh.crate"),
                           ("noq", "backend-archives/runtime/noq.crate"),
                           ("noq-proto", "backend-archives/noq/noq-proto.crate"),
                           ("simple-dns", "p2p/simple-dns-archive/simple-dns.crate"),
                           ("iroh-dns", "native-graph-archives/iroh-dns-1.7.0.crate")):
            def swapped(repo, package):
                return repo / "target" / path if package == name else original(repo, package)
            with self.subTest(name=name), mock.patch.object(baseline, "historical_archive", swapped):
                with self.assertRaisesRegex(ValueError, "historical archive identity mismatch: " + name):
                    baseline.historical_inputs(prepare.REPO, "approved_route")

    def test_control_round_trip_uses_the_complete_pinned_recipe(self):
        import ci
        candidate = ci.archive_args()
        snapshot = dict(candidate)
        calls = []

        def run(argv):
            calls.append(argv)
            return subprocess.check_output(argv, cwd=prepare.REPO)

        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp).resolve() / "native-graph"
            roots = baseline.prepare_control(prepare.REPO, candidate, destination, prepare, run)
            self.assertEqual(candidate, snapshot)
            self.assertEqual(roots["dns"], destination / "iroh-dns-1.3.0")
            self.assertFalse((destination / "iroh-dns-1.7.0").exists())
            prefix = baseline.APPROVED_LOCK_REVISION + ":.github/scripts/p2p/discovery/mainline/ci/publication/"
            self.assertEqual(calls, [["git", "show", prefix + name] for name in baseline.CONTROL_DNS_FILES])
            receipt = destination / "iroh-dns-1.3.0.provenance.json"
            data = json.loads(receipt.read_bytes())
            self.assertEqual(data["version"], "1.3.0")
            self.assertEqual(data["recipe_files"], {**baseline.CONTROL_DNS_FILES,
                ".github/probes/native-graph/prepare.py": prepare.sha(Path(prepare.__file__).read_bytes())})
            recipe = destination.parent / "control-publication/prepare.py"
            control = dict(candidate, dns=baseline.historical_archive(prepare.REPO, "iroh-dns"))
            with self.assertRaises(ValueError):
                prepare.verify_all(control, destination)
            with self.assertRaises(ValueError):
                prepare.verify_all(candidate, destination, control_dns=recipe)
            data["version"] = "1.7.0"
            receipt.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "receipt mismatch: dns"):
                prepare.verify_all(control, destination, control_dns=recipe)
            recipe.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "generator identity"):
                prepare.verify_all(control, destination, control_dns=recipe)

    def test_bad_recipe_rejected_before_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            module = mock.Mock()
            with self.assertRaisesRegex(ValueError, "control DNS recipe mismatch"):
                baseline.prepare_control(prepare.REPO, {}, Path(tmp) / "native-graph", module, lambda _: b"changed")
            module.prepare_all.assert_not_called()

def u3_mutations(parsed, units):
    """Change just one evidence surface, leaving metadata and incoming edges intact for child tests."""
    apple, control = ("objc2-foundation", "0.3.2"), parsed["approved_route"]
    identity = next(k for k in control[4] if k[:2] == apple)
    for parent, node in control[2].items():
        deps = node["deps"]
        for i, dep in enumerate(deps):
            if apple in (parent, dep["pkg"]):
                for changed in (deps[:i] + deps[i+1:], deps + [dep]):
                    node["deps"] = changed
                    yield "objc2-foundation edges", parent, dep["pkg"]
                node["deps"] = deps
    control[4].pop(identity)
    yield "U3 registry transition", "missing foundation"
    control[4][identity] = ()
    for extra in (apple + ("wrong",), identity):
        table = control[4] if extra != identity else parsed["candidate"][4]
        table[extra] = ()
        yield "U3 registry transition", "extra foundation", extra[:2]
        del table[extra]
    retained = {"netlink-sys", "reqwest", "chrono", "hyper-rustls", "n0-dns-resolver"}
    additions = {("lru", "0.19.2"), ("slotmap", "1.1.1"), ("netlink-proto", "0.13.0")}
    for role, forms in units.items():
        forms.append(dict(_form(*apple), package=identity, triple=forms[0]["triple"]))
        yield "objc2-foundation compiler owner", role
        forms.pop()
        metadata = parsed[role][4]
        old_link = next(k for k in metadata if k[:2] == ("netlink-proto", "0.12.2"))
        metadata[(*old_link[:2], "wrong")] = metadata[old_link]
        yield "retained metadata features", role, "extra source"
        del metadata[(*old_link[:2], "wrong")]
        if forms[0]["triple"] == "x86_64-pc-windows-msvc":
            forms.append(dict(_form(*old_link[:2], metadata[old_link]), package=old_link, target="netlink_proto", triple=forms[0]["triple"]))
            yield "retained compiler features: netlink-proto", role
            forms.pop()
        targets = [d["unit"] for u in forms for d in u.get("dependencies", [])]
        for surface, items in (("metadata", [(k, metadata, k) for k in metadata]),
                               ("unit", [(u["package"], u, "features") for u in forms]),
                               ("dependency", [(t["package"], t, "features") for t in targets])):
            for package, owner, key in items:
                link = package[:2] == ("netlink-proto", "0.12.2")
                if not link and (package[0] not in retained or package[:2] == ("netlink-sys", "0.8.8")):
                    continue
                original = owner[key]
                opposite = ["tokio_socket"] if role == "approved_route" else ["default", "tokio_socket"]
                for value in (original[:-1], type(original)(opposite if link else [*original, "extra"])):
                    owner[key] = value
                    yield {"metadata": "retained metadata features", "unit": "retained compiler features|resolver build",
                           "dependency": "retained dependency owner|retained feature compiler edge"}[surface], role, surface, package[:2], value
                owner[key] = original
        for u in forms:
            if u["package"][:2] in additions and u["kind"] == ["lib"]:
                deps = u["dependencies"]
            else:
                continue
            for i, dep in enumerate(deps):
                u["dependencies"] = deps[:i] + deps[i+1:]
                yield "outgoing compiler edges", "missing", u["target"], dep["alias"]
                for forged in (dict(dep, alias="wrong"), dict(dep, unit=dict(dep["unit"], context="host")),
                               dict(dep, unit=dict(dep["unit"], package=dep["unit"]["package"][:2] + ("wrong",)))):
                    u["dependencies"] = deps[:i] + [forged] + deps[i+1:]
                    yield "outgoing compiler edges|retained dependency owner", "forged", u["target"], dep["alias"]
            u["dependencies"] = deps + [deps[0] if deps else _dep("iroh", forms[0])]
            yield "outgoing compiler edges", "extra", u["target"], None
            u["dependencies"] = deps

_KTAV_OLD, _KTAV_NEW = y.KTAV_OLD, y.KTAV_NEW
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
    kept += list(added) + _ktav_edges("0.9.0", y.KTAV_DEPS) + \
        [e for e in y.SDK_GROWTH_EDGES if e not in omitted_growth]
    key = _KTAV_NEW if ktav_checksum is None else (*_KTAV_NEW[:2], _REG + ":" + ktav_checksum)
    feats = {**_control(), key: tuple(ktav_features)}
    for (n, v), c in y.SDK_GROWTH.items():
        feats[n, v, _REG + ":" + (growth_checksums or {}).get(n, c)] = ()
    candidate = _parsed(kept, feats)
    old_unit = dict(_form("ktav", "0.8.0"), package=_KTAV_OLD)
    new_unit = dict(_form("ktav", "0.9.0"), package=key)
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
