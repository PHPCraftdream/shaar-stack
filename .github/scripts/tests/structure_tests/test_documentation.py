"""Documentation guard tests: root-declaration allowlist and doc test citations.

Run in CI only: python -I -X utf8 -m unittest discover -s .github/scripts/tests
"""

from __future__ import annotations

import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import check_structure as cs  # noqa: E402

from .test_check_structure import FakeProc, TempCase, meta_json, pkg, tgt


class RootDeclarationTests(TempCase):
    MODULES = ("config", "identity", "network", "startup")
    VISIBLE = ("AllowList", "AllowListError", "Client", "ClientBuilder", "Handler", "KeyError", "LogSink", "Network", "NetworkSpec", "OpenedStream", "PeerKey", "RunningClient", "RunningServer", "SdkError", "Server", "ServerBuilder", "Service", "StreamPath")
    HIDDEN = ("AllowAction", "allowlist_command")

    def lib_rs(self) -> str:
        hidden = "#[doc(hidden)]\npub use startup::facade::{\n" + "".join(f"    {n},\n" for n in self.HIDDEN) + "};\n"
        grouped = ("pub use startup::facade::{\n"
                   + "".join(f"    {n},\n" for n in self.VISIBLE) + "};\n")
        return ("#![forbid(unsafe_code)]\n//! docs\nextern crate self as shaar;\n"
                + "".join(f"pub mod {m};\n" for m in self.MODULES)
                + "mod native_discovery;\nmod path;\npub use network::ServiceStream;\n"
                + grouped + hidden)

    def guide(self) -> str:
        rows = ([f"module {m}" for m in self.MODULES] + ["export network::ServiceStream"]
                + [f"export startup::facade::{n}{' hidden' if n in self.HIDDEN else ''}"
                   for n in self.HIDDEN + self.VISIBLE])
        return "# Guide\n\n```text\nshaar-root-declarations\n" + "\n".join(rows) + "\n```\n"

    def check(self, tmp: str, lib: str | None = None, md: str | None = None) -> list[str]:
        self.write(tmp, cs.SHAAR_LIB.decode(), (lib or self.lib_rs()).encode())
        self.write(tmp, cs.SDK_GUIDE.decode(), (md or self.guide()).encode())
        return cs.check_root_declarations(Path(tmp))

    def assert_single_error(self, errors: list[str], needle: str) -> None:
        self.assertEqual(len(errors), 1)
        self.assertIn(needle, errors[0])

    def test_real_tree_representation_ok(self):
        with self.tmp() as tmp:
            self.assertEqual(self.check(tmp), [])
            lib = self.lib_rs().replace("network::ServiceStream", "identity::ServiceStream")
            errors = self.check(tmp, lib=lib)
            self.assertEqual(len(errors), 1)
            self.assertIn("origin path differs", errors[0])
            self.assertIn("declared identity", errors[0])
        exports, modules, errors = cs.parse_root_declarations(self.lib_rs())
        self.assertEqual(errors, [])
        self.assertEqual(modules, set(self.MODULES))
        self.assertEqual({name for name, _, _ in exports},
                         set(self.VISIBLE) | set(self.HIDDEN) | {"ServiceStream"})
        self.assertEqual({name for name, _, hid in exports if hid}, set(self.HIDDEN))

    def test_blank_and_comment_between_hidden_attr_and_grouped_use_ok(self):
        lib = self.lib_rs().replace("#[doc(hidden)]\npub use startup::facade::{\n",
                                    "#[doc(hidden)]\n\n    // grouped hidden re-exports\n\npub use startup::facade::{\n", 1)
        with self.tmp() as tmp:
            self.assertEqual(self.check(tmp, lib=lib), [])

    def test_extra_root_export_rejected(self):
        with self.tmp() as tmp:
            self.assert_single_error(
                self.check(tmp, lib=self.lib_rs() + "pub use startup::facade::Ghost;\n"),
                "extra root export")
            self.assert_single_error(  # a tab after `pub` is still a declaration
                self.check(tmp, lib=self.lib_rs() + "pub\tuse startup::facade::Ghost;\n"), "extra root export")

    def test_removed_documented_export_rejected(self):
        with self.tmp() as tmp:
            errors = self.check(tmp, lib=self.lib_rs().replace("pub use network::ServiceStream;\n", ""))
            self.assert_single_error(errors, "documented root export missing")
            self.assertIn("network::ServiceStream", errors[0])

    def test_lost_doc_hidden_on_cli_export_rejected(self):
        with self.tmp() as tmp:
            errors = self.check(tmp, lib=self.lib_rs().replace("#[doc(hidden)]\n", "", 1))
            self.assertEqual(len(errors), 2)
            self.assertTrue(all("doc(hidden) status differs" in e for e in errors))
            self.assertIn("allowlist_command", "".join(errors))

    def test_fail_closed_on_glob_and_unknown_forms(self):
        cases = {"glob": ("pub use network::*;", "unsupported root `pub use` form"), "rename": ("pub use network::ServiceStream as S;", "unsupported root `pub use` form"),
                 "nested": ("pub use a::{b::{One}};", "unrecognized export name"), "plain_pub": ("pub struct X;", "unrecognized root `pub` form"),
                 "same_line": ("use std::fmt; pub use std::fmt::Debug;", "pub inside a skipped declaration")}
        for label, (extra, needle) in cases.items():
            with self.subTest(case=label):
                self.assert_single_error(cs.parse_root_declarations(self.lib_rs() + extra)[2], needle)

    def test_missing_or_unterminated_allowlist_block_rejected(self):
        cases = {"missing": ("# Guide\n\nNo block here.\n", "expected exactly one"),
                 "unterminated": (self.guide().rsplit("```", 1)[0], "not terminated"),
                 "wrong_fence": (self.guide().rsplit("```", 1)[0] + "```rust\n", "not terminated")}
        for label, (md, needle) in cases.items():
            with self.subTest(case=label), self.tmp() as tmp:
                self.assert_single_error(self.check(tmp, md=md), needle)
                self.assertEqual(len(cs.parse_guide_allowlist(md)[2]), 1)

    def test_duplicate_and_unrecognized_allowlist_entries_rejected(self):
        block = self.guide().rsplit("```", 1)[0]
        cases = {"duplicate": block + "export startup::facade::Client\n```\n", "unrecognized": block + "maybe Client\n```\n"}
        for label, md in cases.items():
            with self.subTest(case=label):
                self.assertEqual(len(cs.parse_guide_allowlist(md)[2]), 1)

    def test_main_runs_check_when_both_files_tracked(self):
        with self.tmp() as tmp:
            self.check(tmp, lib=self.lib_rs() + "pub use startup::facade::Ghost;\n")
            self.write(tmp, "f.rs", cs.FORBID + b"\n")
            tracked = b"f.rs\0" + cs.SHAAR_LIB + b"\0" + cs.SDK_GUIDE + b"\0"
            runner = mock.Mock(return_value=FakeProc(0, tracked))
            metadata = mock.Mock(return_value=FakeProc(0, meta_json([pkg("m1", "local", [tgt(str(Path(tmp, "f.rs")), ["lib"])])])))
            with mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
                self.assertEqual(cs.main(runner, metadata, Path(tmp)), 1)
            self.assertIn("extra root export", stderr.getvalue())

    def test_main_fails_closed_when_one_root_input_untracked(self):
        # Negative control: guard must fail closed, not be skipped silently.
        cases = {"guide missing": b"f.rs\0" + cs.SHAAR_LIB + b"\0",
                 "lib missing": b"f.rs\0" + cs.SDK_GUIDE + b"\0"}
        for label, tracked in cases.items():
            with self.subTest(case=label):
                with self.tmp() as tmp:
                    self.check(tmp)
                    self.write(tmp, "f.rs", cs.FORBID + b"\n")
                    runner = mock.Mock(return_value=FakeProc(0, tracked))
                    metadata = mock.Mock(return_value=FakeProc(0, meta_json([pkg("m1", "local", [tgt(str(Path(tmp, "f.rs")), ["lib"])])])))
                    with mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
                        self.assertEqual(cs.main(runner, metadata, Path(tmp)), 1)
                    missing = cs.SDK_GUIDE if cs.SHAAR_LIB in tracked else cs.SHAAR_LIB
                    self.assertIn("root guard input missing from tracked paths", stderr.getvalue())
                    self.assertIn(missing.decode(), stderr.getvalue())

    def test_test_citations_match_removed_attribute(self):
        paths = [b"docs/verification/security.md", b"docs/architecture/threat-model.md", b"crates/x/sample.rs"]
        with self.tmp() as tmp:
            for rel in paths[:-1]:
                self.write(tmp, rel.decode(), b"See `some_test`, `owned_dns_`, SOME_CONSTANT.\n")
            self.write(tmp, paths[-1].decode(), b"const SOME_CONSTANT: u8 = 0;\nfn owned_dns_record() {}\n#[test] fn some_test() {}\n")
            self.assertEqual(cs.check_test_citations(Path(tmp), paths), [])
            self.write(tmp, paths[-1].decode(), b"const SOME_CONSTANT: u8 = 0;\nfn owned_dns_record() {}\nfn some_test() {}\n")
            self.assertEqual(len(cs.check_test_citations(Path(tmp), paths)), 2)

    def test_main_wires_test_citations(self):
        rs = b"crates/x/lib.rs"
        docs = cs.CITED_DOC_PATHS
        body = b"#[tokio::test]\nasync fn some_test() {}\n"
        good = b"See `some_test`.\n"
        bad = b"See `missing_test`.\n"
        cases = {"ok": (good, 0, ""), "stale": (bad, 1, "cited test name not found: missing_test")}
        for label, (doc_body, code, needle) in cases.items():
            with self.subTest(case=label), self.tmp() as tmp:
                for rel in docs:
                    self.write(tmp, rel.decode(), doc_body)
                self.write(tmp, rs.decode(), body)
                self.write(tmp, "f.rs", cs.FORBID + b"\n")
                tracked = b"\0".join(docs) + b"\0" + rs + b"\0f.rs\0"
                runner = mock.Mock(return_value=FakeProc(0, tracked))
                metadata = mock.Mock(return_value=FakeProc(0, meta_json([pkg("m1", "local", [tgt(str(Path(tmp, "f.rs")), ["lib"])])])))
                with mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
                    self.assertEqual(cs.main(runner, metadata, Path(tmp)), code)
                if needle:
                    self.assertIn(needle, stderr.getvalue())

    def test_main_skips_citations_when_docs_untracked(self):
        # Negative control: with neither cited doc tracked, the guard must be a no-op, not a failure.
        rs = b"crates/x/lib.rs"
        with self.tmp() as tmp:
            self.write(tmp, rs.decode(), b"See `missing_test`.\n")
            self.write(tmp, "f.rs", cs.FORBID + b"\n")
            tracked = rs + b"\0f.rs\0"
            runner = mock.Mock(return_value=FakeProc(0, tracked))
            metadata = mock.Mock(return_value=FakeProc(0, meta_json([pkg("m1", "local", [tgt(str(Path(tmp, "f.rs")), ["lib"])])])))
            with mock.patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(cs.main(runner, metadata, Path(tmp)), 0)


if __name__ == "__main__":
    unittest.main()
