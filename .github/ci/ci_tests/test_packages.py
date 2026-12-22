"""Ownership and artifact lookup of a workspace package that is nested below another package."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("nested_package_runner", Path(__file__).resolve().parents[1] / "run.py")
RUN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUN)
POLICY = RUN.POLICY
MESSENGER = "crates/shaar/examples/messenger/"


class MessengerPackageTests(unittest.TestCase):

    def test_messenger_paths_select_only_the_messenger_library(self):
        for name in ("src/core/mod.rs", "src/lib.rs", "Cargo.toml"):
            with self.subTest(name=name):
                result = POLICY.select([MESSENGER + name])
                selection = result["selection"]
                self.assertEqual(result["targets"], [POLICY.target("shaar-messenger")])
                self.assertEqual(result["suites"], ["apps"])
                expected = ["apps", "license"] if name == "Cargo.toml" else ["apps"]
                self.assertEqual([key for key in POLICY.DOMAINS if selection[key]], expected)
                self.assertTrue(selection["rust"])
                self.assertFalse(selection["full"])
                RUN.validate(result["targets"])

    def test_messenger_manifest_owns_a_lock_change(self):
        result = POLICY.select([MESSENGER + "Cargo.toml", "Cargo.lock"])
        self.assertEqual(result["targets"], [POLICY.target("shaar-messenger")])
        self.assertTrue(result["selection"]["license"])

    def test_an_unknown_example_has_no_owner(self):
        for name in ("src/lib.rs", "Cargo.toml"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                POLICY.select(["crates/shaar/examples/unknown/" + name])

    def test_the_artifact_is_looked_up_below_the_nested_root(self):
        spec = POLICY.target("shaar-messenger")
        self.assertEqual(RUN.package_arguments(spec), ["-p", "shaar-messenger"])
        with tempfile.TemporaryDirectory() as directory, patch.object(RUN, "ROOT", Path(directory)):
            binary = Path(directory) / "target/debug/deps/shaar_messenger-unit"

            def artifact(source):
                return json.dumps({
                    "reason": "compiler-artifact",
                    "profile": {"test": True},
                    "target": {"kind": ["lib"], "name": "shaar_messenger", "src_path": str(Path(directory) / source)},
                    "executable": str(binary),
                })

            self.assertEqual(RUN.executable(artifact(MESSENGER + "src/lib.rs"), spec), binary.resolve())
            with self.assertRaises(ValueError):
                RUN.executable(artifact("crates/shaar-messenger/src/lib.rs"), spec)


if __name__ == "__main__":
    unittest.main()
