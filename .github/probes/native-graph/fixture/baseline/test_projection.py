# SPDX-License-Identifier: MIT OR Apache-2.0
"""Read-only prepared-source fixtures for the exact patched SDK dev edge."""
import copy
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import graph

ROOT = Path(__file__).resolve().parents[5]


class PatchedCodecProjectionTests(unittest.TestCase):
    def check_case(self, mutation=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            manifest = root / "Cargo.toml"
            manifest.write_bytes((ROOT / "Cargo.toml").read_bytes())
            sdk_manifest = root / "crates/shaar/Cargo.toml"
            sdk_manifest.parent.mkdir(parents=True)
            sdk_manifest.write_bytes((ROOT / "crates/shaar/Cargo.toml").read_bytes())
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
            root = Path(directory).resolve()
            manifest = root / "Cargo.toml"
            manifest.write_bytes((ROOT / "Cargo.toml").read_bytes())
            sdk_manifest = root / "crates/shaar/Cargo.toml"
            sdk_manifest.parent.mkdir(parents=True)
            sdk_manifest.write_bytes((ROOT / "crates/shaar/Cargo.toml").read_bytes())
            for name in ("target/backend", ".github/scripts/backend"):
                shutil.copytree(ROOT / name, root / name)
            prepared = root / graph.GENERATED_PATHS["noq"]
            declaration = {"name": "noq", "rename": None, "req": "=1.3.0", "kind": "dev",
                           "source": graph.REGISTRY, "target": None, "features": ["rustls"],
                           "uses_default_features": False}
            target = {"id": "runtime", "name": "noq", "version": "1.3.0",
                      "source": None, "manifest_path": str(prepared / "Cargo.toml")}
            owner = {"id": "sdk", "name": "shaar", "version": "0.1.0", "source": None,
                     "manifest_path": str(sdk_manifest), "dependencies": [declaration]}
            edge = {"name": "noq", "pkg": "runtime", "dep_kinds": [{"kind": "dev", "target": None}]}
            product = {"workspace_root": str(root), "packages": [owner, target],
                       "resolve": {"nodes": [{"id": "sdk", "deps": [edge]}, {"id": "runtime", "deps": []}]}}
            receipt = root / "target/backend/provenance.json"
            if mutation == "version":
                target["version"] = declaration["req"] = "1.3.1"
            elif mutation == "registry_target":
                target["source"] = graph.REGISTRY
            elif mutation == "feature":
                declaration["features"] = ["rustls", "std"]
            elif mutation == "patch":
                text = manifest.read_text()
                old = 'noq = { path = "target/backend/noq/noq-1.3.0" }'
                self.assertIn(old, text)
                manifest.write_text(text.replace(old, old.replace("noq-1.3.0", "other-1.3.0"), 1))
            elif mutation == "unpatched_registry":
                text = manifest.read_text()
                old = 'noq = { path = "target/backend/noq/noq-1.3.0" }\n'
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
                # Adversarial: a second shaar -> noq resolve edge that is a byte-identical
                # copy of the audited dev edge, so every dep_kind still reads as dev and
                # only the one-edge-per-target rule can reject the product graph.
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
                         "b78be567e796cfa74bb9bdc4117790af2d505eb887019cf8803244353eb09d89")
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
