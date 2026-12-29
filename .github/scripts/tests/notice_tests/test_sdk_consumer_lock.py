"""CI-only regressions for the detached SDK consumer lock contract and selection."""

from __future__ import annotations

import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[4]
CHECKER_PATH = ROOT / ".github/scripts/tests/notice_tests/sdk_consumer_lock.py"
CHECKER_SPEC = importlib.util.spec_from_file_location("sdk_consumer_lock", CHECKER_PATH)
CHECKER = importlib.util.module_from_spec(CHECKER_SPEC)
CHECKER_SPEC.loader.exec_module(CHECKER)
POLICY_PATH = ROOT / ".github/ci/policy.py"
POLICY_SPEC = importlib.util.spec_from_file_location("sdk_consumer_policy", POLICY_PATH)
POLICY = importlib.util.module_from_spec(POLICY_SPEC)
POLICY_SPEC.loader.exec_module(POLICY)
RENDER_PATH = ROOT / ".github/actions/prepare-sources/sdk-consumer/render_consumer_manifest.py"
RENDER_SPEC = importlib.util.spec_from_file_location("sdk_consumer_render", RENDER_PATH)
RENDER = importlib.util.module_from_spec(RENDER_SPEC)
RENDER_SPEC.loader.exec_module(RENDER)

ROOT_NAME = "shaar-sdk-consumer"
REGISTRY_PACKAGE = {
    "name": "example-dep",
    "version": "1.0.0",
    "source": "registry+https://github.com/rust-lang/crates.io-index",
    "checksum": "a" * 64,
}
FIXTURE_ROOT = {"name": ROOT_NAME, "version": "0.1.0", "dependencies": ["shaar"]}


class LockComparisonTests(unittest.TestCase):
    def test_matching_non_root_packages_pass(self):
        receipt = CHECKER.check_locks([REGISTRY_PACKAGE], [REGISTRY_PACKAGE, FIXTURE_ROOT], ROOT_NAME)
        self.assertIn("SDK_CONSUMER_LOCK_OK", receipt)
        self.assertIn("1 non-root package entries", receipt)

    def test_different_version_fails(self):
        changed = {**REGISTRY_PACKAGE, "version": "1.1.0"}
        with self.assertRaisesRegex(ValueError, "absent from product lock"):
            CHECKER.check_locks([REGISTRY_PACKAGE], [changed, FIXTURE_ROOT], ROOT_NAME)

    def test_different_checksum_fails(self):
        changed = {**REGISTRY_PACKAGE, "checksum": "b" * 64}
        with self.assertRaisesRegex(ValueError, "source/checksum"):
            CHECKER.check_locks([REGISTRY_PACKAGE], [changed, FIXTURE_ROOT], ROOT_NAME)

    def test_package_absent_from_product_lock_fails(self):
        with self.assertRaisesRegex(ValueError, "absent from product lock"):
            CHECKER.check_locks([], [REGISTRY_PACKAGE, FIXTURE_ROOT], ROOT_NAME)

    def test_missing_fixture_root_entry_fails(self):
        with self.assertRaisesRegex(ValueError, "exactly one fixture root"):
            CHECKER.check_locks([REGISTRY_PACKAGE], [REGISTRY_PACKAGE], ROOT_NAME)

    def test_path_packages_require_absent_source_and_checksum(self):
        product_path = {"name": "local-dep", "version": "2.0.0"}
        consumer_path = {"name": "local-dep", "version": "2.0.0"}
        receipt = CHECKER.check_locks([product_path], [consumer_path, FIXTURE_ROOT], ROOT_NAME)
        self.assertIn("1 non-root package entries", receipt)
        mismatched = {**consumer_path, "source": "registry+https://example.invalid"}
        with self.assertRaisesRegex(ValueError, "source/checksum"):
            CHECKER.check_locks([product_path], [mismatched, FIXTURE_ROOT], ROOT_NAME)

    def test_root_must_name_shaar_dependency(self):
        root = {**FIXTURE_ROOT, "dependencies": ["tokio"]}
        with self.assertRaisesRegex(ValueError, "does not depend on shaar"):
            CHECKER.check_locks([REGISTRY_PACKAGE], [REGISTRY_PACKAGE, root], ROOT_NAME)

    def test_cli_reports_failure_and_nonzero_status(self):
        with tempfile.TemporaryDirectory() as directory:
            product = Path(directory, "product.lock")
            consumer = Path(directory, "consumer.lock")
            product.write_text("version = 4\n", encoding="utf-8")
            consumer.write_text("version = 4\n", encoding="utf-8")
            with mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
                status = CHECKER.main([
                    "--product-lock", str(product), "--consumer-lock", str(consumer),
                    "--root-package", ROOT_NAME,
                ])
            self.assertEqual(status, 1)
            self.assertIn("SDK consumer lock check failed", stderr.getvalue())


class ConsumerManifestRenderingTests(unittest.TestCase):
    """The helper that renders the detached consumer manifest from the root."""

    def _write_product_manifest(self, product: Path) -> Path:
        manifest = product / "Cargo.toml"
        manifest.write_text(
            "[workspace]\n"
            "[patch.crates-io]\n"
            'dep-a = { path = "target/prepared/dep-a" }\n'
            'dep-b = { path = "target/prepared/dep b" }\n',
            encoding="utf-8",
        )
        return manifest

    def test_renders_all_patches_relative_into_directory_with_space(self):
        with tempfile.TemporaryDirectory() as directory:
            product = Path(directory, "product")
            prepared = product / "target" / "prepared"
            (prepared / "dep-a").mkdir(parents=True)
            (prepared / "dep b").mkdir(parents=True)
            manifest = self._write_product_manifest(product)
            out_dir = Path(directory, "consumer dir")
            out_dir.mkdir()
            out = out_dir / "Cargo.toml"
            rendered = RENDER.render_manifest(manifest, out)
            self.assertEqual(out.read_text(encoding="utf-8"), rendered)
            self.assertNotIn("\\", rendered)
            document = tomllib.loads(rendered)
            patches = document["patch"]["crates-io"]
            self.assertEqual(patches["dep-a"]["path"], "../product/target/prepared/dep-a")
            self.assertEqual(patches["dep-b"]["path"], "../product/target/prepared/dep b")
            for path in (patches["dep-a"]["path"], patches["dep-b"]["path"]):
                self.assertTrue((out_dir / path).is_dir())
            self.assertEqual(document["workspace"]["resolver"], "3")
            self.assertEqual(document["package"]["name"], "shaar-sdk-consumer")
            self.assertEqual(document["package"]["edition"], "2024")
            self.assertEqual(document["dependencies"]["tokio"]["version"], "1.54.1")
            self.assertEqual(
                document["dependencies"]["tokio"]["features"],
                ["io-util", "io-std", "macros", "rt-multi-thread", "time"],
            )
            shaar_path = document["dependencies"]["shaar"]["path"]
            self.assertTrue(shaar_path.endswith("crates/shaar"))

    def test_an_existing_destination_is_refused_and_left_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            product = Path(directory, "product")
            (product / "target" / "prepared" / "dep-a").mkdir(parents=True)
            (product / "target" / "prepared" / "dep b").mkdir(parents=True)
            manifest = self._write_product_manifest(product)
            out = Path(directory, "app", "Cargo.toml")
            out.parent.mkdir()
            out.write_bytes(b'[package]\nname = "host-app"\n')
            before = out.read_bytes()
            with self.assertRaisesRegex(RENDER.ConsumerManifestError, "already exists.*unchanged"):
                RENDER.render_manifest(manifest, out)
            self.assertEqual(out.read_bytes(), before)
            with mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
                status = RENDER.main([str(manifest), str(out)])
            self.assertEqual(status, 1)
            self.assertIn("already exists", stderr.getvalue())
            self.assertEqual(out.read_bytes(), before)

    def test_missing_prepared_target_fails_with_named_path(self):
        with tempfile.TemporaryDirectory() as directory:
            product = Path(directory, "product")
            (product / "target" / "prepared" / "dep-a").mkdir(parents=True)
            manifest = self._write_product_manifest(product)
            out = Path(directory, "consumer dir", "Cargo.toml")
            with self.assertRaisesRegex(
                RENDER.ConsumerManifestError, "target/prepared/dep b.*prepared first"
            ):
                RENDER.render_manifest(manifest, out)
            self.assertFalse(out.exists())

    def test_missing_patch_table_names_the_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            product = Path(directory, "product")
            product.mkdir()
            manifest = product / "Cargo.toml"
            manifest.write_text("[workspace]\n", encoding="utf-8")
            out = Path(directory, "consumer dir", "Cargo.toml")
            with self.assertRaisesRegex(
                RENDER.ConsumerManifestError, r"\[patch\.crates-io\].*prepared first"
            ):
                RENDER.render_manifest(manifest, out)
            self.assertFalse(out.exists())

    def _reject(self, text: str, pattern: str) -> None:
        with tempfile.TemporaryDirectory() as directory:
            product = Path(directory, "product")
            (product / "target" / "prepared" / "dep-a").mkdir(parents=True)
            manifest = product / "Cargo.toml"
            manifest.write_text(text, encoding="utf-8")
            out = Path(directory, "consumer dir", "Cargo.toml")
            with self.assertRaisesRegex(RENDER.ConsumerManifestError, pattern):
                RENDER.render_manifest(manifest, out)
            self.assertFalse(out.exists())

    def test_an_empty_patch_table_is_rejected(self):
        self._reject("[patch.crates-io]\n", r"non-empty.*prepared first")

    def test_an_entry_the_helper_cannot_carry_over_is_rejected(self):
        self._reject(
            '[patch.crates-io]\ndep-a = { path = "target/prepared/dep-a", package = "other" }\n',
            "dep-a.*cannot carry over: package",
        )
        self._reject('[patch.crates-io]\ndep-a = { git = "https://example.invalid/dep" }\n', "no path")

    def test_another_patch_source_is_rejected(self):
        self._reject(
            '[patch.crates-io]\ndep-a = { path = "target/prepared/dep-a" }\n'
            '[patch."https://example.invalid/index"]\ndep-z = { path = "target/prepared/dep-a" }\n',
            "patch sources.*https://example.invalid/index",
        )

    def test_a_directory_name_outside_the_basic_plane_stays_valid_toml(self):
        with tempfile.TemporaryDirectory() as directory:
            product = Path(directory, "product \U0001f600")
            (product / "target" / "prepared" / "dep-a").mkdir(parents=True)
            manifest = product / "Cargo.toml"
            manifest.write_text(
                '[patch.crates-io]\ndep-a = { path = "target/prepared/dep-a" }\n', encoding="utf-8"
            )
            out = Path(directory, "consumer \U0001f600 dir", "Cargo.toml")
            RENDER.render_manifest(manifest, out)
            document = tomllib.loads(out.read_text(encoding="utf-8"))
            path = document["patch"]["crates-io"]["dep-a"]["path"]
            self.assertTrue(path.startswith("../product \U0001f600/"))
            self.assertTrue((out.parent / path).is_dir())

    def test_cli_reports_failure_and_nonzero_status(self):
        with tempfile.TemporaryDirectory() as directory:
            product = Path(directory, "product")
            product.mkdir()
            manifest = product / "Cargo.toml"
            manifest.write_text("[workspace]\n", encoding="utf-8")
            out = Path(directory, "consumer dir", "Cargo.toml")
            with mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
                status = RENDER.main([str(manifest), str(out)])
            self.assertEqual(status, 1)
            self.assertIn("rendering failed", stderr.getvalue())


class SdkSelectionTests(unittest.TestCase):
    def test_fixture_sources_select_the_sdk_consumer_lane(self):
        fixture = ".github/actions/prepare-sources/sdk-consumer/"
        for name in (
            "run.sh", "src/main.rs", "integrate.py", "render_consumer_manifest.py",
            "existing/Cargo.toml", "existing/main.rs", "existing/run.sh",
            "examples/composed.rs", "support/driver.rs", "support/dht.rs",
        ):
            with self.subTest(name=name):
                selected = POLICY.select([fixture + name])
                self.assertTrue(selected["selection"]["sdk"])
                self.assertTrue(selected["selection"]["prepare"])
                self.assertFalse(selected["selection"]["full"])
                self.assertEqual(selected["targets"], [])

    def test_the_checker_and_its_tests_select_the_sdk_consumer_lane(self):
        for name in ("sdk_consumer_lock.py", "test_sdk_consumer_lock.py", "test_sdk_integrate.py"):
            with self.subTest(name=name):
                selected = POLICY.select([".github/scripts/tests/notice_tests/" + name])
                self.assertTrue(selected["selection"]["sdk"])
                self.assertFalse(selected["selection"]["full"])

    def test_facade_and_guide_sources_select_sdk_without_full_campaign(self):
        for path in (
            "crates/shaar/src/startup/facade/server.rs",
            "crates/shaar/src/startup/facade/client.rs",
            "docs/guide/sdk-example.rs",
        ):
            with self.subTest(path=path):
                selected = POLICY.select([path])
                self.assertTrue(selected["selection"]["sdk"])
                self.assertFalse(selected["selection"]["full"])

    def test_shared_wire_and_composed_driver_also_select_sdk(self):
        for path in (
            "crates/shaar/src/native_discovery/runtime/tests/fixture/wire.rs",
            "crates/shaar/tests/identity/process_smoke/composed/mod.rs",
        ):
            with self.subTest(path=path):
                selected = POLICY.select([path])
                self.assertTrue(selected["selection"]["sdk"])
                self.assertFalse(selected["selection"]["full"])
                self.assertTrue(selected["selection"]["prepare"])
                self.assertTrue(selected["targets"])

    def test_the_workspace_manifest_with_the_patch_table_selects_sdk(self):
        selected = POLICY.select(["Cargo.toml"])
        self.assertTrue(selected["selection"]["sdk"])
        self.assertFalse(selected["selection"]["full"])

    def test_the_crate_root_and_its_manifest_keep_the_package_default(self):
        for path in ("crates/shaar/src/lib.rs", "crates/shaar/Cargo.toml"):
            with self.subTest(path=path):
                selected = POLICY.select([path])
                self.assertFalse(selected["selection"]["sdk"])
                self.assertFalse(selected["selection"]["full"])


class DetachedWalkthroughCompileTests(unittest.TestCase):
    """The extracted run.sh block compiles both public-network examples, never runs them."""

    RUN_SH = ROOT / ".github/actions/prepare-sources/sdk-consumer/run.sh"
    EXAMPLES = ROOT / "crates/shaar/examples"
    EXAMPLE_NAMES = ("key_only_server.rs", "key_only_client.rs")

    def _extract_block(self) -> str:
        text = self.RUN_SH.read_text(encoding="utf-8")
        start = text.index("# Compile the public-network walkthroughs")
        end = text.index("# Only the loopback contacts walkthrough runs")
        return text[start:end]

    def _stage(self, directory: Path) -> Path:
        script = directory / "walkthrough.sh"
        lines = [
            "set -euo pipefail",
            "origin=$PWD",
            'calls="$PWD/cargo-calls.log"',
            ": > \"$calls\"",
            "consumer=\"target/sdk consumer checkout\"",
            "cargo() {",
            "    [[ $PWD == \"$origin/$consumer\" ]]",
            "    printf '%s\\n' \"$*\" >> \"$calls\"",
            "}",
            self._extract_block(),
        ]
        script.write_bytes("\n".join(lines).encode("utf-8"))
        return script

    @unittest.skipIf(sys.platform == "win32", "bash on a Windows runner is the WSL stub")
    def test_the_detached_block_builds_both_examples_locked_and_never_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            examples = root / "crates" / "shaar" / "examples"
            examples.mkdir(parents=True)
            staged = {}
            for name in self.EXAMPLE_NAMES:
                source = self.EXAMPLES / name
                stand_in = examples / name
                stand_in.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
                staged[name] = stand_in.read_bytes()
            consumer = root / "target" / "sdk consumer checkout"
            consumer.mkdir(parents=True)
            script = self._stage(root)
            subprocess.run(["bash", script.name], cwd=root, check=True)
            calls = (root / "cargo-calls.log").read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                calls, ["build --locked --example key_only_server --example key_only_client"]
            )
            for name in self.EXAMPLE_NAMES:
                staged_file = consumer / "examples" / name
                self.assertTrue(staged_file.is_file(), name)
                self.assertEqual(staged_file.read_bytes(), staged[name])


class DetachedLockGateTests(unittest.TestCase):
    RUN_SH = ROOT / ".github/actions/prepare-sources/sdk-consumer/run.sh"

    def _gate(self, product_lock: Path) -> str:
        text = self.RUN_SH.read_text(encoding="utf-8")
        lines = text.splitlines()
        strict_mode = next(line for line in lines if line == "set -euo pipefail")
        consumer = next(line for line in lines if line.startswith('consumer="target/sdk consumer checkout"'))
        start = text.index('cp Cargo.lock "$consumer/Cargo.lock"')
        end = text.index('if ! (cd "$consumer" && cargo run', start)
        gate = f"{strict_mode}\n{consumer}\n" + text[start:end]
        gate = gate.replace('python -I .github/scripts/tests/notice_tests/sdk_consumer_lock.py',
                            f'"{sys.executable}" -I "{CHECKER_PATH}"')
        return gate.replace('--product-lock Cargo.lock', f'--product-lock "{product_lock}"')

    def test_nothing_compiles_before_the_lock_check(self):
        before, checker, _ = self.RUN_SH.read_text(encoding="utf-8").partition("sdk_consumer_lock.py")
        self.assertTrue(checker)
        commands = [line for line in before.splitlines() if "cargo " in line and not line.startswith("#")]
        self.assertEqual(commands, ['(cd "$consumer" && cargo metadata --format-version 1 >/dev/null)'])

    @unittest.skipIf(sys.platform == "win32", "bash on a Windows runner is the WSL stub")
    def test_actual_checker_gates_live_locked_build_after_metadata(self):
        for mismatch, expected_status, expected_calls in (
            (False, 0, ["metadata --format-version 1", "build --locked"]),
            (True, 1, ["metadata --format-version 1"]),
        ):
            with self.subTest(mismatch=mismatch), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                consumer = root / "target/sdk consumer checkout"
                consumer.mkdir(parents=True)
                product_lock = root / "Cargo.lock"
                resolved_lock = root / "resolved.lock"
                dependency_version = "1.1.0" if mismatch else "1.0.0"
                resolved_lock.write_text(
                    'version = 4\n\n[[package]]\nname = "example-dep"\n'
                    f'version = "{dependency_version}"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    f'checksum = "{"a" * 64}"\n\n'
                    '[[package]]\nname = "shaar-sdk-consumer"\nversion = "0.1.0"\n'
                    'dependencies = ["shaar"]\n',
                    encoding="utf-8",
                )
                product_lock.write_text(
                    'version = 4\n\n[[package]]\nname = "example-dep"\nversion = "1.0.0"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    f'checksum = "{"a" * 64}"\n\n'
                    '[[package]]\nname = "shaar-sdk-consumer"\nversion = "0.1.0"\n'
                    'dependencies = ["shaar"]\n',
                    encoding="utf-8",
                )
                script = root / "gate.sh"
                script.write_text(
                    'calls="$PWD/calls"\n'
                    "cargo() {\n"
                    '    printf \'%s\\n\' "$*" >>"$calls"\n'
                    + "    if [[ $* == 'metadata --format-version 1' ]]; then\n"
                    + f'        cp "{resolved_lock}" Cargo.lock\n'
                    + "    fi\n"
                    + "}\n"
                    + self._gate(product_lock),
                    encoding="utf-8",
                )
                result = subprocess.run(
                    ["bash", script.name], cwd=root, check=False, capture_output=True, text=True
                )
                self.assertEqual(result.returncode, expected_status)
                self.assertEqual((root / "calls").read_text(encoding="utf-8").splitlines(), expected_calls)
                if mismatch:
                    self.assertIn("absent from product lock", result.stderr)


if __name__ == "__main__":
    unittest.main()
