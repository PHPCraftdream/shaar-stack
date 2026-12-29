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
from unittest.mock import patch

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


class QuicNoticeTests(unittest.TestCase):
    def test_linked_identities_and_scope(self):
        entries, _ = notices.corpus.load(REPO)
        paths = {"iroh", "iroh-dns", "noq", "noq-proto"}
        registry = {"iroh-base", "iroh-relay", "noq-udp"}
        registry.update({"lru", "n0-dns-resolver", "n0-watcher", "netdev", "netlink-proto", "netwatch", "slotmap"})
        versions = {"simple-dns": "0.13.1", "lru": "0.19.2", "n0-dns-resolver": "0.1.2", "n0-watcher": "1.0.1",
                    "netdev": "0.48.1", "netlink-proto": "0.13.0", "netwatch": "0.20.3", "slotmap": "1.1.1"}
        linked = {(name, versions.get(name, "1.7.0"), SRC if name in registry else None)
                  for name in paths | registry | {"simple-dns"}}
        lock = notices.graph.load_lock((REPO / "Cargo.lock").read_bytes())
        self.assertTrue(linked <= lock.keys())
        found, excluded = notices.resolve_entries(linked, entries, lock, set())
        self.assertEqual(excluded, 0)
        self.assertEqual({e.name for e in found if e.complete}, paths | registry | {"simple-dns"})
        gaps = set(notices.load_policy(REPO)["gap_table"])
        self.assertEqual(gaps & {(n, v) for n, v, _ in linked}, {(e.name, e.version) for e in found if not e.complete})
        for entry in found:
            if entry.name == "iroh":
                self.assertEqual({text.role for text in entry.texts}, {"component_terms", "package_terms"})
            for text in entry.texts:
                notices.corpus.read_text(REPO, text)
        for name in registry:
            key = (name, versions.get(name, "1.7.0"), SRC)
            with self.subTest(name), self.assertRaisesRegex(notices.NoticeError, "checksum"):
                notices.resolve_entries({key}, entries, {key: lock[key] + "0"}, set())

    def test_reject_partial_or_misattributed_terms(self):
        corpus = notices.corpus
        raw = corpus.read_bounded(REPO, corpus.PREPARED_INVENTORY, corpus.MAX_JSON)
        rows = {r["cargo_identity"]["name"]: r for r in json.loads(raw)["identities"]
                if r["cargo_identity"]["version"] == "1.7.0"
                or (r["cargo_identity"]["name"], r["cargo_identity"]["version"]) == ("simple-dns", "0.13.1")}
        rows["simple-dns"]["materials"][0]["source_member"] = "simple-dns-0.12.0/LICENSE"
        rows["iroh"]["materials"][0].pop("scope")
        rows["iroh-dns"]["package_manifest"]["version"] = "1.3.0"
        rows["noq"]["materials"].pop()
        rows["noq-proto"]["materials"][0]["source_member"] = "noq-proto-1.3.0/LICENSE-APACHE"
        for name, row in rows.items():
            with self.subTest(name), self.assertRaises(corpus.CorpusError):
                corpus.build([row], True)

    def test_root_texts_of_another_commit_or_package_are_rejected(self):
        corpus = notices.corpus
        raw = corpus.read_bounded(REPO, corpus.PREPARED_INVENTORY, corpus.MAX_JSON)
        rows = {r["cargo_identity"]["name"]: r for r in json.loads(raw)["identities"]
                if r["cargo_identity"]["version"] == "1.7.0"}
        changes = (lambda r: r["raw_materials"].pop(),
                   lambda r: r["raw_materials"][0].update(material_sha256="0" * 64),
                   lambda r: r["raw_materials"][0].update(url=r["raw_materials"][0]["url"] + "x"),
                   lambda r: r["raw_materials"][0].update(role="component_terms"),
                   lambda r: r["preparation_evidence"].update(revision="0" * 40),
                   lambda r: r["preparation_evidence"].update(package_path_in_vcs="other"))
        for name in ("iroh", "iroh-dns"):
            corpus.build([rows[name]], True)
            for number, change in enumerate(changes):
                row = json.loads(json.dumps(rows[name]))
                change(row)
                with self.subTest(name, change=number), self.assertRaises(corpus.CorpusError):
                    corpus.build([row], True)
        extra = dict(rows["noq"], raw_materials=corpus.IROH_ROOT_TEXTS)
        with self.assertRaises(corpus.CorpusError):
            corpus.build([extra], True)

    def test_a_package_without_its_archive_cannot_be_called_complete(self):
        corpus = notices.corpus
        raw = corpus.read_bounded(REPO, corpus.REGISTRY_INVENTORY, corpus.MAX_JSON)
        lru = next(r for r in json.loads(raw)["identities"] if (r["name"], r["version"]) == ("lru", "0.19.2"))
        self.assertTrue(all(e.complete for e in corpus.build([lru], False).values()))
        missing = {key: lru[key] for key in ("name", "version", "source", "checksum")}
        missing.update(classification="missing-crate-source", declared_license="", archive_data=[], materials=[])
        self.assertFalse(any(e.complete for e in corpus.build([missing], False).values()))
        for change in ({"classification": "package-complete"}, {"archive_data": lru["archive_data"]},
                       {"materials": lru["materials"]}, {"checksum": None}):
            with self.subTest(sorted(change)), self.assertRaises(corpus.CorpusError):
                corpus.build([{**missing, **change}], False)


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

    def test_every_graph_needs_a_record(self):
        for products in (RECORDS[:2], RECORDS[2:]):
            with self.subTest(len(products)):
                self.assertIn("missing=", call(notice_ci.validate_records, products))

    def test_policy_needs_schema_two_and_its_records(self):
        self.assertEqual(notice_ci.validate_policy({"schema": 2, "products": RECORDS}), RECORDS)
        for policy in ({"schema": 1, "products": RECORDS}, {"products": RECORDS}, [RECORDS]):
            with self.subTest(str(policy)[:30]):
                self.assertIn("schema", call(notice_ci.validate_policy, policy))
        self.assertIn("record", call(notice_ci.validate_policy, {"schema": 2}))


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

    def test_a_path_and_a_registry_identity_of_one_name_are_ordered_and_reported(self):
        # Sorting raw triples would compare None with a string and raise a TypeError.
        both = {("zeta", "1.0.0", None), ("zeta", "1.0.0", SRC)}
        err = call(notice_ci.compare_graphs, self.LEGACY, self.LEGACY | both)
        self.assertIn("links identities", err)
        self.assertIn("('zeta', '1.0.0')", err)


class ThirdPartyTests(unittest.TestCase):
    """Only a path package of a first-party name leaves the comparison, whatever its source says."""

    FIRST_PARTY = {("shaar-client", "0.1.0"), ("shaar-server", "0.1.0")}

    def metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            metadata = sibling("test_notices").Env(tmp).metadata()
        client = {"id": SRC + "#shaar-client@0.1.0", "name": "shaar-client", "version": "0.1.0", "source": SRC}
        metadata["packages"].append(client)
        metadata["resolve"]["nodes"].append({"id": client["id"], "deps": []})
        return metadata

    def test_a_first_party_path_package_is_left_out(self):
        tree = "shaar-server v0.1.0 (/w/s)\nshaar-client v0.1.0 (/w/c)\nalpha v1.0.0\n"
        found = notices.third_party(self.metadata(), tree, self.FIRST_PARTY)
        self.assertEqual({key[0] for key in found}, {"alpha"})

    def test_a_registry_package_with_a_first_party_name_stays(self):
        found = notices.third_party(self.metadata(), "shaar-client v0.1.0\nalpha v1.0.0\n", self.FIRST_PARTY)
        self.assertEqual({key[:2] for key in found}, {("shaar-client", "0.1.0"), ("alpha", "1.0.0")})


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
        # cargo metadata has no package selector; the graph is proven through features.
        base = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", LINUX]
        self.assertEqual(plan["legacy-pair"]["metadata"], base)
        self.assertEqual(plan["unified"]["metadata"], base + ["--features", "shaar-server/unified"])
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
        code, _, err = self.run_notices(*argv)
        assert code == 0, err
        for path in (self.env.tmp / "records").glob("manifest-*.json"):
            (self.env.base / "release" / path.name).write_bytes(path.read_bytes())

    def run_notices(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = notices.main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()

    def test_matching_pair_passes_and_lists_all_three_products(self):
        self.record()
        code, out, err = self.run_notices(*self.args())
        self.assertEqual((code, err), (0, ""))
        manifest = json.loads((self.env.tmp / "checked" / ("manifest-%s.json" % LINUX)).read_text("utf-8"))
        self.assertEqual(manifest["products"], ["shaar-client", "shaar-server", "shaar"])
        notice = (self.env.tmp / "checked" / ("THIRD-PARTY-NOTICES-%s.txt" % LINUX)).read_text("utf-8")
        self.assertIn("Products: shaar-client, shaar-server, shaar\n", notice)

    def test_missing_graph_is_rejected_without_a_cfg_fallback(self):
        self.pairs = self.pairs[:1]
        code, _, err = self.run_notices(*self.args())
        self.assertEqual(code, 1)
        self.assertIn("incomplete graph set", err)
        self.assertIn("does not fall back", err)

    def test_duplicated_pair_is_rejected(self):
        self.pairs = self.pairs + [self.pairs[1]]
        code, _, err = self.run_notices(*self.args())
        self.assertEqual(code, 1)
        self.assertIn("duplicated", err)

    def test_mispaired_graph_metadata_is_rejected(self):
        # The metadata of the unified tree is supplied for another host: the pairs differ.
        args = self.args()
        args[-1] = "aarch64-apple-darwin=unified=%s" % self.meta
        code, _, err = self.run_notices(*args)
        self.assertEqual(code, 1)
        self.assertIn("feature-aware metadata", err)

    def test_unified_tree_without_its_root_is_rejected(self):
        # The unified executable links the role libraries through its feature, so the trees
        # share their first-party roots; a unified tree must still hold its own root.
        no_root = self.legacy_text().replace("shaar-server v0.1.0 (/w/s)\n", "")
        self.pairs = [(LINUX, "legacy-pair", self.tree),
                      (LINUX, "unified", self.file("no-root.txt", self.env, no_root))]
        code, _, err = self.run_notices(*self.args())
        self.assertEqual(code, 1)
        self.assertIn("does not contain every product root", err)

    def test_tree_without_its_graph_metadata_is_rejected(self):
        args = [item for item in self.args()
                if "--graph-metadata" not in str(item) and str(self.meta) not in str(item)]
        code, _, err = self.run_notices(*args)
        self.assertEqual(code, 1)
        self.assertIn("feature-aware metadata", err)

    def test_unknown_graph_name_is_rejected(self):
        self.pairs = [(LINUX, "pair", self.tree), (LINUX, "unified", self.unified)]
        code, _, err = self.run_notices(*self.args())
        self.assertEqual(code, 1)
        self.assertIn("outside the product records", err)

    def test_an_identity_only_in_the_unified_tree_is_rejected_by_the_check(self):
        extra = self.file("extra.txt", self.env, self.legacy_text() + "beta v1.0.0\n")
        self.pairs = [(LINUX, "legacy-pair", self.tree), (LINUX, "unified", extra)]
        code, _, err = self.run_notices(*self.args())
        self.assertEqual(code, 1)
        self.assertIn("links identities", err)
        self.assertIn("('beta', '1.0.0')", err)

    def test_a_duplicated_metadata_input_is_rejected_on_its_own(self):
        code, _, err = self.run_notices(*self.args("--graph-metadata", "%s=unified=%s" % (LINUX, self.meta)))
        self.assertEqual(code, 1)
        self.assertIn("duplicated --graph-metadata", err)

    def test_metadata_without_its_tree_is_rejected_instead_of_ignored(self):
        argv = ["generate", "--root", self.env.root, "--metadata", self.env.tmp / "metadata.json",
                "--lock", self.env.tmp / "Cargo.lock", "--out", self.env.tmp / "orphan",
                "--manifest-only", "--graph-metadata", "%s=unified=%s" % (LINUX, self.meta)]
        code, _, err = self.run_notices(*argv)
        self.assertEqual(code, 1)
        self.assertIn("feature-aware metadata", err)


class LiveRunReleaseTests(unittest.TestCase):
    """The run entry point propagates strict opt-in through its real check path."""

    def run_live(self, host, release):
        with tempfile.TemporaryDirectory() as tmp:
            test_notices = sibling("test_notices")
            env = test_notices.Env(tmp)
            env.write()
            tree_tests = test_notices.TreeTests()
            tree_tests.env = env
            tree_tests.meta = tree_tests.write("metadata.json", json.dumps(env.metadata()))
            tree_tests.trees = {
                (target, graph): tree_tests.write(
                    "tree-%s-%s.txt" % (target, graph), tree_tests.text(target, graph))
                for target in (test_notices.LINUX, test_notices.WINDOWS)
                for graph in ("legacy-pair", "unified")
            }
            tree_tests.record()
            out = io.StringIO()
            err = io.StringIO()

            def capture(command, path):
                path = Path(path)
                if command[1] == "tree":
                    graph = "unified" if "--features" in command else "legacy-pair"
                    path.write_text(tree_tests.text(host, graph), "utf-8")
                else:
                    path.write_text(json.dumps(env.metadata()), "utf-8")

            argv = ["run", *(["--release"] if release else []), "--root", env.root, "--host", host,
                    "--metadata", env.tmp / "metadata.json", "--lock", env.tmp / "Cargo.lock",
                    "--out", env.tmp / "live-out"]
            with patch.object(notice_ci, "capture", side_effect=capture):
                with redirect_stdout(out), redirect_stderr(err):
                    code = notice_ci.main([str(item) for item in argv])
            return code, out.getvalue(), err.getvalue()

    def test_run_release_passes_on_clean_linux(self):
        code, out, err = self.run_live(LINUX, True)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("0 release blockers", out)

    def test_run_release_fails_when_windows_delivers_a_blocker(self):
        code, out, err = self.run_live(sibling('test_notices').WINDOWS, True)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertIn("RELEASE BLOCKER gapw 1.0.0", out)

    def test_run_without_release_allows_windows_blocker(self):
        code, out, err = self.run_live(sibling("test_notices").WINDOWS, False)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("gapw 1.0.0", out)


class WiringTests(unittest.TestCase):
    """The license action runs the derived check, and the policy owns the notice paths."""

    def test_license_action_runs_tests_and_the_check_before_enforcement(self):
        text = (REPO / ".github/actions/dependency-license/action.yml").read_text("utf-8")
        for needle in (".github/scripts/tests/notice_tests", "notices/notice_ci.py run",
                       "target/third-party-notices"):
            self.assertIn(needle, text)
        check = text.split("notices/notice_ci.py run", 1)[1].split(
            "- name: Upload third-party notices", 1)[0]
        self.assertIn("--release", check)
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
