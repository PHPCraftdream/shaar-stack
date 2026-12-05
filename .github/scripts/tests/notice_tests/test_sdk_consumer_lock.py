"""CI-only regressions for the detached SDK consumer lock contract and selection."""

from __future__ import annotations

import importlib.util
import io
from pathlib import Path
import sys
import tempfile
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


class SdkSelectionTests(unittest.TestCase):
    def test_fixture_sources_select_the_sdk_consumer_lane(self):
        fixture = ".github/actions/prepare-sources/sdk-consumer/"
        for name in ("Cargo.toml", "src/main.rs", "run.sh", "lock_check.py"):
            with self.subTest(name=name):
                selected = POLICY.select([fixture + name])
                self.assertTrue(selected["selection"]["sdk"])
                self.assertTrue(selected["selection"]["prepare"])
                self.assertFalse(selected["selection"]["full"])
                self.assertEqual(selected["targets"], [])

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


if __name__ == "__main__":
    unittest.main()
