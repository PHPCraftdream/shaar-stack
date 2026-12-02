"""Cases for the schema-2 product records, the derived commands and the graph comparison."""
from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

REPO = Path(__file__).resolve().parents[4]
NOTICES = REPO / ".github" / "actions" / "dependency-license" / "notices"
sys.path.insert(0, str(NOTICES))

import notice_ci  # noqa: E402
import notices  # noqa: E402

SRC = "registry+https://github.com/rust-lang/crates.io-index"
GIT = "git+https://example.invalid/a"
LINUX = "x86_64-unknown-linux-gnu"
RECORDS = [
    {"name": "shaar-client", "package": "shaar-client", "features": [], "graph": "legacy-pair"},
    {"name": "shaar-server", "package": "shaar-server", "features": [], "graph": "legacy-pair"},
    {"name": "shaar", "package": "shaar-server", "features": ["unified"], "graph": "unified"},
]


def sibling(name):
    """Load the neighbouring module in isolation; the action's discovery does the same."""
    path = Path(__file__).resolve().parent / (name + ".py")
    spec = importlib.util.spec_from_file_location("notice_tests_" + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def call(function, *args):
    err = io.StringIO()
    with redirect_stderr(err):
        try:
            function(*args)
        except notice_ci.NoticeError as error:
            return str(error)
    raise AssertionError("the call was expected to fail")


class RecordTests(unittest.TestCase):
    """The committed policy holds the three records, valid and in the accepted order."""

    def test_repository_policy_records_are_valid_and_ordered(self):
        policy = notices.load_policy(REPO)
        self.assertEqual(policy["schema"], 2)
        self.assertEqual(policy["products"], RECORDS)
        self.assertEqual([r["name"] for r in policy["products"]], ["shaar-client", "shaar-server", "shaar"])

    def test_validation_rejects_malformed_records(self):
        cases = ([], "records", [dict(RECORDS[0], extra=1)], [dict(RECORDS[0], name="")],
                 [dict(RECORDS[0], features="unified")], [dict(RECORDS[0], graph="pair")],
                 [dict(RECORDS[0], graph=["pair"])], [RECORDS[0], RECORDS[0]])
        for products in cases:
            with self.subTest(str(products)[:40]):
                err = call(notice_ci.validate_records, products)
                self.assertIn("record", err)


class CompareTests(unittest.TestCase):
    """The two graphs must hold the same third-party identities, reported difference by difference."""

    LEGACY = {("alpha", "1.0.0", SRC), ("pathcrate", "2.0.0", None)}
    UNIFIED = {("alpha", "1.0.0", SRC), ("pathcrate", "2.0.0", None), ("beta", "1.0.0", SRC)}

    def test_equal_sets_pass(self):
        self.assertIsNone(notice_ci.compare_graphs(self.LEGACY, {k for k in self.UNIFIED if k[0] != "beta"}))

    def test_missing_identity_fails(self):
        err = call(notice_ci.compare_graphs, self.LEGACY | {("beta", "1.0.0", SRC)}, self.LEGACY)
        self.assertIn("misses identities", err)
        self.assertIn("('beta', '1.0.0')", err)

    def test_extra_identity_fails(self):
        err = call(notice_ci.compare_graphs, self.LEGACY, self.LEGACY | {("beta", "1.0.0", SRC)})
        self.assertIn("links identities", err)
        self.assertIn("('beta', '1.0.0')", err)

    def test_same_name_and_version_with_another_source_fails(self):
        unified = {("alpha", "1.0.0", GIT), ("pathcrate", "2.0.0", None)}
        err = call(notice_ci.compare_graphs, self.LEGACY, unified)
        self.assertIn("another source", err)
        self.assertIn(SRC, err)
        err = call(notice_ci.compare_graphs, unified, self.LEGACY)
        self.assertIn("another source", err)
        self.assertIn(GIT, err)


class PlanTests(unittest.TestCase):
    """The cargo commands come from the records, not from hard-coded action arguments."""

    def test_commands_are_derived_from_the_records(self):
        plan = notice_ci.plan(RECORDS, LINUX)
        self.assertEqual(sorted(plan), ["legacy-pair", "unified"])
        self.assertEqual(plan["legacy-pair"]["tree"],
                         ["cargo", "tree", "--locked", "-p", "shaar-client", "-p", "shaar-server",
                          "-e", "normal", "--target", LINUX, "--prefix", "none", "--format", "{p}"])
        self.assertEqual(plan["unified"]["tree"],
                         ["cargo", "tree", "--locked", "-p", "shaar-server", "--features", "unified",
                          "-e", "normal", "--target", LINUX, "--prefix", "none", "--format", "{p}"])
        self.assertIn("--filter-platform", plan["legacy-pair"]["metadata"])
        # cargo metadata has no package selector; the graph is proven through features.
        self.assertNotIn("-p", plan["legacy-pair"]["metadata"])
        self.assertEqual(plan["unified"]["metadata"][-2:], ["--features", "shaar-server/unified"])
        self.assertNotIn("--no-default-features", plan["unified"]["metadata"])
        self.assertNotIn("shaar-server/unified", plan["unified"]["tree"])
        # The derivation follows a record change instead of a fixed argument list.
        renamed = [dict(RECORDS[0], name="c2", package="client-two"),
                   dict(RECORDS[2], features=["unified", "extra"])]
        moved = notice_ci.plan(renamed, LINUX)
        self.assertIn("-p", moved["legacy-pair"]["tree"])
        self.assertIn("client-two", moved["legacy-pair"]["tree"])
        self.assertNotIn("shaar-client", moved["legacy-pair"]["tree"])
        self.assertEqual(moved["unified"]["tree"][moved["unified"]["tree"].index("--features") + 1],
                         "extra,unified")
        self.assertEqual(moved["unified"]["metadata"][moved["unified"]["metadata"].index("--features") + 1],
                         "shaar-server/extra,shaar-server/unified")


class ContractTests(unittest.TestCase):
    """The check takes exact (host, graph) inputs and rejects drift without a cfg fallback."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        env = sibling("test_notices").Env(self.dir.name)
        env.write()
        self.env = env
        self.tree = self.file("legacy.txt", env, self.legacy_text())
        self.unified = self.file("unified.txt", env, self.legacy_text())
        self.meta = self.file("meta.json", env, json.dumps(env.metadata()))
        self.pairs = [(LINUX, "legacy-pair", self.tree), (LINUX, "unified", self.unified)]

    def file(self, name, env, text):
        path = env.tmp / name
        path.write_text(text, "utf-8")
        return path

    def legacy_text(self):
        return ("shaar-server v0.1.0 (/w/s)\nalpha v1.0.0\npathcrate v2.0.0 (/w/p)\n"
                "shaar-client v0.1.0 (/w/c)\nalpha v1.0.0 (*)\n")

    def tree_flags(self, pairs=None):
        out = []
        for host, graph, path in (self.pairs if pairs is None else pairs):
            out += ["--tree", "%s=%s=%s" % (host, graph, path),
                    "--graph-metadata", "%s=%s=%s" % (host, graph, self.meta)]
        return out

    def args(self, *extra):
        return ["check", "--root", self.env.root, "--metadata", self.env.tmp / "metadata.json",
                "--lock", self.env.tmp / "Cargo.lock", "--out", self.env.tmp / "checked",
                *self.tree_flags(), *extra]

    def record(self):
        argv = ["generate", "--root", self.env.root, "--metadata", self.env.tmp / "metadata.json",
                "--lock", self.env.tmp / "Cargo.lock", "--out", self.env.tmp / "records",
                "--manifest-only", *self.tree_flags()]
        code, _, err = self.run(*argv)
        assert code == 0, err
        for path in (self.env.tmp / "records").glob("manifest-*.json"):
            (self.env.base / "release" / path.name).write_bytes(path.read_bytes())

    def run(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = notices.main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()

    def test_matching_pair_passes_and_lists_all_three_products(self):
        self.record()
        code, out, err = self.run(*self.args())
        self.assertEqual((code, err), (0, ""))
        manifest = json.loads((self.env.tmp / "checked" / ("manifest-%s.json" % LINUX)).read_text("utf-8"))
        self.assertEqual(manifest["products"], ["shaar-client", "shaar-server", "shaar"])
        notice = (self.env.tmp / "checked" / ("THIRD-PARTY-NOTICES-%s.txt" % LINUX)).read_text("utf-8")
        self.assertIn("Products: shaar-client, shaar-server, shaar\n", notice)

    def test_missing_graph_is_rejected_without_a_cfg_fallback(self):
        self.pairs = self.pairs[:1]
        code, _, err = self.run(*self.args())
        self.assertEqual(code, 1)
        self.assertIn("incomplete graph set", err)
        self.assertIn("does not fall back", err)

    def test_duplicated_pair_is_rejected(self):
        self.pairs = self.pairs + [self.pairs[1]]
        code, _, err = self.run(*self.args())
        self.assertEqual(code, 1)
        self.assertIn("duplicated", err)

    def test_mispaired_graph_metadata_is_rejected(self):
        # The metadata of the unified tree is supplied for another host: the pairs differ.
        args = self.args()
        args[-1] = "aarch64-apple-darwin=unified=%s" % self.meta
        code, _, err = self.run(*args)
        self.assertEqual(code, 1)
        self.assertIn("feature-aware metadata", err)

    def test_unified_tree_without_its_root_is_rejected(self):
        # The unified executable links the role libraries through its feature, so the trees
        # share their first-party roots; a unified tree must still hold its own root.
        no_root = self.legacy_text().replace("shaar-server v0.1.0 (/w/s)\n", "")
        self.pairs = [(LINUX, "legacy-pair", self.tree),
                      (LINUX, "unified", self.file("no-root.txt", self.env, no_root))]
        code, _, err = self.run(*self.args())
        self.assertEqual(code, 1)
        self.assertIn("does not contain every product root", err)

    def test_tree_without_its_graph_metadata_is_rejected(self):
        args = [item for item in self.args()
                if "--graph-metadata" not in str(item) and str(self.meta) not in str(item)]
        code, _, err = self.run(*args)
        self.assertEqual(code, 1)
        self.assertIn("feature-aware metadata", err)

    def test_unknown_graph_name_is_rejected(self):
        self.pairs = [(LINUX, "pair", self.tree), (LINUX, "unified", self.unified)]
        code, _, err = self.run(*self.args())
        self.assertEqual(code, 1)
        self.assertIn("outside the product records", err)


class WiringTests(unittest.TestCase):
    """The license action runs the derived check, and the policy owns the notice paths."""

    def test_license_action_runs_tests_and_the_check_before_enforcement(self):
        text = (REPO / ".github/actions/dependency-license/action.yml").read_text("utf-8")
        for needle in (".github/scripts/tests/notice_tests", "notices/notice_ci.py run",
                       "target/third-party-notices"):
            self.assertIn(needle, text)
        self.assertLess(text.index("notices/notice_ci.py run"), text.index("Enforce dependency license gate result"))

    def test_ci_selection_owns_the_notice_paths(self):
        spec = importlib.util.spec_from_file_location("ci_policy_for_notices", REPO / ".github/ci/policy.py")
        policy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(policy)
        for path in (".github/actions/dependency-license/notices/notices.py",
                     ".github/scripts/tests/notice_tests/test_notice_products.py",
                     ".github/actions/dependency-license/notices/notice_ci.py",
                     "docs/legal/notices-material/release/policy.json"):
            with self.subTest(path):
                selection = policy.select([path])["selection"]
                self.assertTrue(selection["license"])


if __name__ == "__main__":
    unittest.main()
