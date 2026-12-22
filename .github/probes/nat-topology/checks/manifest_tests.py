"""CI-only contracts of the product manifest: what the producer records and what the fixture accepts."""

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

GITHUB = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("manifest_contract", GITHUB / "probes/nat-topology/quic/product/contract.py")
contract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contract)
spec = importlib.util.spec_from_file_location("manifest_ci_run", GITHUB / "ci/run.py")
ci_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci_run)

PROBE_SOURCE = "crates/shaar/probes/peer.rs"
UNIFIED_SOURCE = "crates/shaar-server/src/cli/shaar.rs"


class ManifestContractTests(unittest.TestCase):
    def test_normal_product_manifest_cannot_use_test_profiles_or_enable_the_packet_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            products = {name: {"executable": str(root / name), "bytes": 1, "sha256": "b" * 64,
                               "source_path": "/repo/crates/" + name + "/src/main.rs", "profile_test": False}
                        for name in ("shaar-server", "shaar-client", "identity-helper")}
            for name, source, feature in (("shaar", UNIFIED_SOURCE, "unified"),
                                          ("shaar-peer-probe", PROBE_SOURCE, "peer-probe")):
                products[name] = {"executable": str(root / name), "bytes": 1, "sha256": "b" * 64,
                                  "source_path": "/repo/" + source, "profile_test": False, "features": [feature]}
            manifest = {"source_revision": "a" * 40, "normal_native_gate_enabled": False, "products": products}
            contract.validate_manifest(manifest, "a" * 40)
            for mutation in ("source", "gate", "profile", "path", "set", "extra", "shaar-missing", "probe-missing"):
                changed = copy.deepcopy(manifest)
                if mutation == "source":
                    changed["source_revision"] = "c" * 40
                elif mutation == "gate":
                    changed["normal_native_gate_enabled"] = True
                elif mutation == "profile":
                    changed["products"]["shaar-server"]["profile_test"] = True
                elif mutation == "path":
                    changed["products"]["shaar-client"]["source_path"] = "/repo/fixture/main.rs"
                elif mutation == "extra":
                    changed["products"]["legacy-extra"] = dict(
                        changed["products"]["shaar-client"], source_path="/repo/crates/legacy-extra/src/main.rs")
                elif mutation == "set":
                    changed["products"].pop("identity-helper")
                elif mutation == "shaar-missing":
                    changed["products"].pop("shaar")
                else:
                    changed["products"].pop("shaar-peer-probe")
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    contract.validate_manifest(changed, "a" * 40)
            for name in ("shaar", "shaar-peer-probe"):
                for field, value in (("source_path", "/repo/crates/shaar-server/src/main.rs"), ("profile_test", True),
                                     ("features", ["other"]), ("features", [*products[name]["features"], "other"]),
                                     ("features", None), ("sha256", "b" * 63), ("bytes", 0)):
                    changed = copy.deepcopy(manifest)
                    changed["products"][name][field] = value
                    with self.subTest(name=name, field=field, value=value), self.assertRaises(ValueError):
                        contract.validate_manifest(changed, "a" * 40)


class ProducerManifestTests(unittest.TestCase):
    NAMES = ("shaar-server", "shaar-client", "shaar", "shaar-peer-probe", "identity-helper")

    def produce(self, root, probe_iroh_features):
        """Runs the real producer against canned Cargo output; returns the build commands."""
        paths = {name: root / "target" / "debug" / name for name in self.NAMES}
        for path in paths.values():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(path.name.encode())

        def artifact(name, source):
            return {"reason": "compiler-artifact", "profile": {"test": False},
                    "target": {"kind": ["bin"], "name": name, "src_path": str(root / source)},
                    "executable": str(paths[name])}

        def iroh(features):
            return {"reason": "compiler-artifact", "features": features, "target": {"name": "iroh"}}

        builds = {None: [iroh(["default"]), artifact("shaar-server", "crates/shaar-server/src/main.rs"),
                         artifact("shaar-client", "crates/shaar-client/src/main.rs")],
                  "shaar": [artifact("shaar", UNIFIED_SOURCE)],
                  "shaar-peer-probe": [iroh(probe_iroh_features), artifact("shaar-peer-probe", PROBE_SOURCE)]}
        seen = []

        def capture(arguments, log, *, stderr=None, extra_env=None):
            seen.append(list(arguments))
            if arguments[0] == "cargo":
                binary = arguments[arguments.index("--bin") + 1] if "--bin" in arguments else None
                text = chr(10).join(json.dumps(item) for item in builds[binary]) + chr(10)
            else:
                text = "listing" + chr(10)
            log.write_text(text, encoding="utf-8")
            return text, 0

        listing = ["process_smoke::composed::nat::fixture_child"]
        with patch.object(ci_run, "ROOT", root), patch.object(ci_run, "capture", side_effect=capture), \
                patch.object(ci_run, "load", return_value=contract), \
                patch.object(ci_run, "executable", return_value=paths["identity-helper"]), \
                patch.object(ci_run.VERIFY, "parse_listing", return_value=listing), \
                patch.object(ci_run.subprocess, "check_output", return_value="a" * 40):
            ci_run.product_manifest()
        return paths, seen

    def test_the_manifest_stage_records_every_product_and_passes_the_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths, seen = self.produce(root, ["default"])
            manifest = json.loads((root / "target/ci-product/manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(sorted(manifest["products"]), sorted(self.NAMES))
            self.assertEqual(seen[0], ["cargo", "build", "--locked", "-p", "shaar-server", "-p", "shaar-client",
                                       "--message-format=json"])
            self.assertEqual(seen[1], ["cargo", "build", "--locked", "-p", "shaar-server", "--features", "unified",
                                       "--bin", "shaar", "--message-format=json"])
            self.assertEqual(seen[2], ["cargo", "build", "--locked", "-p", "shaar", "--features", "peer-probe",
                                       "--bin", "shaar-peer-probe", "--message-format=json"])
            for name, source, feature in (("shaar", UNIFIED_SOURCE, "unified"),
                                          ("shaar-peer-probe", PROBE_SOURCE, "peer-probe")):
                entry = manifest["products"][name]
                self.assertEqual(Path(entry["executable"]).resolve(), paths[name].resolve())
                self.assertEqual((entry["sha256"], entry["bytes"], entry["profile_test"], entry["features"]),
                                 (hashlib.sha256(name.encode()).hexdigest(), len(name), False, [feature]))
                self.assertEqual(Path(entry["source_path"]), root / source)
            for name in ("shaar-server", "shaar-client"):
                entry = manifest["products"][name]
                self.assertEqual(Path(entry["executable"]).resolve(), paths[name].resolve())
                self.assertEqual((entry["sha256"], entry["bytes"], entry["profile_test"], Path(entry["source_path"])),
                                 (hashlib.sha256(name.encode()).hexdigest(), len(name), False,
                                  root / "crates" / name / "src/main.rs"))

    def test_a_probe_built_with_the_packet_gate_or_without_iroh_is_refused(self):
        for features in (["shaar-native-gate"], ["default", "shaar-native-gate"]):
            with self.subTest(features=features), tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(ValueError, "peer probe must be built with the native packet gate"):
                    self.produce(Path(directory), features)
                self.assertFalse((Path(directory) / "target/ci-product/manifest.json").exists())
        self.assertFalse(ci_run.native_gate_off(json.dumps({"reason": "compiler-artifact", "target": {"name": "other"}})))


if __name__ == "__main__":
    unittest.main()
