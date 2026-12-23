"""CI-only regressions for the script that adds the SDK to an existing application."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[4]
SCRIPT = ROOT / ".github/actions/prepare-sources/sdk-consumer/integrate.py"
SPEC = importlib.util.spec_from_file_location("sdk_consumer_integrate", SCRIPT)
TOOL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TOOL)

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class Checkout(unittest.TestCase):
    """A small product checkout with two prepared copies, and an application beside it."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.checkout = self.root / "product checkout"
        write(self.checkout / "Cargo.toml",
              '[patch.crates-io]\nmultibase = { path = "target/multibase" }\n'
              'iroh = { path = "target/iroh" }\n')
        for name, version in (("multibase", "0.9.3"), ("iroh", "1.3.0")):
            write(self.checkout / "target" / name / "Cargo.toml",
                  f'[package]\nname = "{name}"\nversion = "{version}"\n')
        write(self.checkout / "crates/shaar/Cargo.toml", '[package]\nname = "shaar"\n')
        self.app = write(self.root / "app/Cargo.toml", '[package]\nname = "app"\n')

    def run_tool(self, *arguments):
        with mock.patch("sys.stdout", new_callable=io.StringIO) as stdout, \
                mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
            status = TOOL.main(["--checkout", str(self.checkout), *map(str, arguments)])
        return status, stdout.getvalue(), stderr.getvalue()


class FragmentTests(Checkout):
    def test_the_fragment_appends_to_a_manifest_and_nothing_is_written(self):
        write(self.app, '[package]\nname = "app"\n\n[dependencies]\n')
        before = self.app.read_bytes()
        status, stdout, stderr = self.run_tool("fragment", "--app", self.app.parent)
        self.assertEqual((status, stderr), (0, ""))
        self.assertEqual(self.app.read_bytes(), before)
        document = tomllib.loads(before.decode() + stdout)
        self.assertEqual(document["dependencies"]["shaar"]["path"],
                         "../product checkout/crates/shaar")
        self.assertEqual(document["patch"]["crates-io"], {
            "multibase": {"path": "../product checkout/target/multibase"},
            "iroh": {"path": "../product checkout/target/iroh"},
        })

    def test_the_dependency_is_relative_to_the_member_and_patches_to_the_root(self):
        member = write(self.app.parent / "crates/inner/Cargo.toml", "[package]\n")
        status, stdout, _ = self.run_tool("fragment", "--app", self.app, "--member", member)
        self.assertEqual(status, 0)
        self.assertIn('shaar = { path = "../../../product checkout/crates/shaar" }', stdout)
        self.assertIn('multibase = { path = "../product checkout/target/multibase" }', stdout)

    def test_an_existing_patch_table_and_a_clash_are_named(self):
        write(self.app, '[patch.crates-io]\nmultibase = { path = "own" }\n')
        status, _, stderr = self.run_tool("fragment", "--app", self.app)
        self.assertEqual(status, 0)
        self.assertIn("already has [patch.crates-io]", stderr)
        self.assertIn("patches the same crates itself: multibase", stderr)

    def test_a_missing_manifest_or_prepared_tree_fails_without_output(self):
        status, stdout, stderr = self.run_tool("fragment", "--app", self.root / "none")
        self.assertEqual((status, stdout), (1, ""))
        self.assertIn("no manifest", stderr)
        (self.checkout / "target/iroh/Cargo.toml").unlink()
        (self.checkout / "target/iroh").rmdir()
        status, stdout, stderr = self.run_tool("fragment", "--app", self.app)
        self.assertEqual((status, stdout), (1, ""))
        self.assertIn("prepared first", stderr)


class CheckTests(Checkout):
    def package(self, name, version, directory, source=None):
        return {"id": f"{name} {version} {directory}", "name": name, "version": version,
                "source": source, "manifest_path": str(directory / "Cargo.toml")}

    def graph(self, shaar_uses, others=(), features=(), with_shaar=True):
        shaar = self.package("shaar", "0.1.0", self.checkout / "crates/shaar")
        packages = [*shaar_uses, *others] + ([shaar] if with_shaar else [])
        nodes = [{"id": p["id"], "features": list(features) if p["name"] == "iroh" else [],
                  "dependencies": [u["id"] for u in shaar_uses] if p is shaar else []}
                 for p in packages]
        return {"packages": packages, "resolve": {"nodes": nodes}}

    def prepared(self):
        return [self.package("multibase", "0.9.3", self.checkout / "target/multibase"),
                self.package("iroh", "1.3.0", self.checkout / "target/iroh")]

    def check(self, metadata, encoding="utf-8"):
        path = self.root / "metadata.json"
        path.write_text(json.dumps(metadata), encoding=encoding)
        return self.run_tool("check", "--metadata", path)

    def fails(self, metadata, message):
        status, stdout, stderr = self.check(metadata)
        self.assertEqual((status, stdout), (1, ""))
        self.assertIn(message, stderr)

    def test_prepared_copies_pass_also_from_a_utf16_file(self):
        for encoding in ("utf-8", "utf-16"):
            with self.subTest(encoding=encoding):
                status, stdout, stderr = self.check(self.graph(self.prepared()), encoding)
                self.assertEqual((status, stdout, stderr), (0, "SDK_CHECK_OK\n", ""))

    def test_a_registry_copy_at_the_patched_version_fails_anywhere_in_the_graph(self):
        copy = self.package("multibase", "0.9.3", self.root / "registry/multibase", REGISTRY)
        self.fails(self.graph(self.prepared(), others=[copy]), "multibase 0.9.3 is a registry copy")

    def test_another_path_copy_at_the_patched_version_fails(self):
        own = self.package("multibase", "0.9.3", self.root / "own")
        self.fails(self.graph([own]), "multibase 0.9.3 is another copy")

    def test_shaar_on_an_unpatched_version_fails(self):
        old = self.package("multibase", "0.9.2", self.root / "registry/old", REGISTRY)
        self.fails(self.graph([old]), "shaar uses multibase 0.9.2 without the patch")

    def test_the_application_own_other_version_passes(self):
        own = self.package("multibase", "0.8.0", self.root / "registry/own", REGISTRY)
        status, _, stderr = self.check(self.graph(self.prepared(), others=[own]))
        self.assertEqual((status, stderr), (0, ""))

    def test_a_graph_without_shaar_fails(self):
        self.fails(self.graph(self.prepared(), with_shaar=False), "does not depend on shaar")

    def test_the_test_only_iroh_feature_fails(self):
        self.fails(self.graph(self.prepared(), features=["shaar-native-gate"]), "shaar-native-gate")

    def test_input_that_is_not_metadata_fails(self):
        self.fails({"packages": []}, "not `cargo metadata")
        path = write(self.root / "broken.json", "{")
        self.assertEqual(self.run_tool("check", "--metadata", path)[0], 1)


class AlignTests(Checkout):
    def lock(self, path, *packages):
        text = ["version = 4"]
        for name, version, source, *dependencies in packages:
            text += ["[[package]]", f'name = "{name}"', f'version = "{version}"']
            if source:
                text.append(f'source = "{source}"')
            if dependencies:
                text.append(f"dependencies = {json.dumps(dependencies)}")
        return write(path, "\n".join(text) + "\n")

    def align(self, *app):
        self.lock(self.checkout / "Cargo.lock",
                  ("tokio", "1.54.1", REGISTRY), ("multibase", "0.9.3", None),
                  ("zero", "0.3.5", REGISTRY), ("same", "2.0.0", REGISTRY))
        return self.run_tool("align", "--app-lock", self.lock(self.root / "app/Cargo.lock", *app))

    def test_before_the_first_resolution_only_shared_compatible_crates_move(self):
        status, stdout, stderr = self.align(
            ("tokio", "1.53.0", REGISTRY), ("multibase", "0.9.2", REGISTRY),
            ("zero", "0.2.0", REGISTRY), ("same", "2.0.0", REGISTRY), ("mine", "1.0.0", REGISTRY),
        )
        self.assertEqual(status, 0)
        self.assertEqual(stdout.splitlines(), [
            "cargo update -p multibase@0.9.2 --precise 0.9.3",
            "cargo update -p tokio@1.53.0 --precise 1.54.1",
        ])
        self.assertNotIn("mine", stderr)

    def test_with_shaar_locked_only_its_closure_counts_and_untested_only_warns(self):
        status, stdout, stderr = self.align(
            ("app", "0.1.0", None, "shaar", "tokio 1.53.0"),
            ("shaar", "0.1.0", None, "tokio 1.54.1", "new"),
            ("new", "3.0.0", REGISTRY),
            ("tokio", "1.54.1", REGISTRY), ("tokio", "1.53.0", REGISTRY),
        )
        self.assertEqual((status, stdout), (0, ""))
        self.assertEqual(stderr, "warning: untested version: new 3.0.0\n")

    def test_compatible_versions_follow_cargo(self):
        equal = TOOL._compatible
        self.assertEqual(equal("a", "1.2.3"), equal("a", "1.9.0+build"))
        self.assertNotEqual(equal("a", "1.0.0"), equal("a", "2.0.0"))
        self.assertNotEqual(equal("a", "0.2.0"), equal("a", "0.3.0"))
        self.assertNotEqual(equal("a", "0.0.1"), equal("a", "0.0.2"))
        self.assertNotEqual(equal("a", "1.0.0-rc.1"), equal("a", "1.0.0"))

    def test_an_unreadable_lock_fails(self):
        status, stdout, stderr = self.run_tool("align", "--app-lock", self.root / "none.lock")
        self.assertEqual((status, stdout), (1, ""))
        self.assertIn("cannot read application lock", stderr)


if __name__ == "__main__":
    unittest.main()
