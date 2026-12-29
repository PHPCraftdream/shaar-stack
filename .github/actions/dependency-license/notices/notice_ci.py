"""Release product records: validation, per-host cargo commands, and graph comparison.

The release policy carries ordered product records `{name, package, features, graph}`:
`name` is the displayed binary, `package` the Cargo root, and `graph` groups the roots
that share one locked resolution (`legacy-pair`, `unified`). This helper derives, per
host, the two `cargo tree --locked ... -e normal --target <host>` commands and the
feature-aware metadata of each graph, and compares the third-party identities of the
two graphs in both directions. Stdlib only; run with `python -I -X utf8`.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import notice_corpus as corpus  # noqa: E402

LEGACY = "legacy-pair"
UNIFIED = "unified"
GRAPHS = frozenset({LEGACY, UNIFIED})
SCHEMA = 2
MAX_REPORTED = 20


class NoticeError(ValueError):
    pass


def validate_records(products):
    """Validate the ordered product records of schema 2 and return them unchanged."""
    if not isinstance(products, list) or not products:
        raise NoticeError("the release policy needs a non-empty ordered list of product records")
    seen = set()
    for record in products:
        if not isinstance(record, dict) or set(record) != {"name", "package", "features", "graph"}:
            raise NoticeError("a product record must hold exactly name, package, features and graph: %r"
                              % (record,))
        for field in ("name", "package"):
            if not isinstance(record[field], str) or not record[field].strip():
                raise NoticeError("product record field %s must be a non-empty string: %r"
                                  % (field, record[field]))
        if not isinstance(record["features"], list) or not all(isinstance(f, str) for f in record["features"]):
            raise NoticeError("product record features must be a list of strings: %r" % (record["features"],))
        if not isinstance(record["graph"], str) or record["graph"] not in GRAPHS:
            raise NoticeError("unknown product record graph: %s" % record["graph"])
        if record["name"] in seen:
            raise NoticeError("duplicate product record name: %s" % record["name"])
        seen.add(record["name"])
    missing = sorted(GRAPHS - {record["graph"] for record in products})
    if missing:
        raise NoticeError("every graph needs at least one product record, missing=%s" % missing)
    return products


def validate_policy(policy):
    """Require schema 2 and valid records; one validator for the helper and the generator."""
    if not isinstance(policy, dict) or policy.get("schema") != SCHEMA:
        raise NoticeError("the release policy must be an object of schema %d" % SCHEMA)
    return validate_records(policy.get("products"))


def load_records(root):
    """Read the release policy of a repository root and return its validated records."""
    return validate_policy(json.loads(corpus.read_bounded(
        Path(root), corpus.BASE + "/release/policy.json", corpus.MAX_JSON)))


def graph_plan(records, graph_name, host):
    """The tree and metadata commands of one graph, derived from its records.

    `cargo metadata` has no package selector (no `-p` in any repository invocation,
    e.g. `.github/workflows/ci.yml`), so the metadata command proves the graph only
    through its features: the whole workspace resolved with exactly this graph's
    feature set. That resolution still lists every workspace package, so
    `notice_graph.tree_keys` can map each tree identity of this graph to its unique
    (name, version, source) record.
    """
    selection, features, metadata_features = [], [], []
    for record in records:
        if record["graph"] != graph_name:
            continue
        selection += ["-p", record["package"]]
        features += record["features"]
        # `cargo metadata` has no `-p`, so a bare feature name would enable it on
        # whichever package the workspace root resolves to; `package/feature`
        # pins it to the record's package.
        metadata_features += ["%s/%s" % (record["package"], f) for f in record["features"]]
    if features:
        selection += ["--features", ",".join(sorted(set(features)))]
    tree = ["cargo", "tree", "--locked", *selection, "-e", "normal", "--target", host,
            "--prefix", "none", "--format", "{p}"]
    metadata = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform",
                host]
    if metadata_features:
        metadata += ["--features", ",".join(sorted(set(metadata_features)))]
    return {"tree": tree, "metadata": metadata}


def plan(records, host):
    """Per graph, the two commands whose output proves that graph on the host."""
    validate_records(records)
    return {name: graph_plan(records, name, host) for name in sorted(GRAPHS)}


def order(key):
    """Sort key of an identity; a path package has no source, which must not meet a string."""
    return (key[0], key[1], key[2] or "")


def compare_graphs(legacy, unified):
    """Fail unless both graphs hold exactly the same third-party identities.

    A same name and version reached from another source is reported on its own, before
    the plain missing and extra identities.
    """
    legacy, unified = set(legacy), set(unified)
    if legacy == unified:
        return
    unified_pairs = {(k[0], k[1]) for k in unified}
    legacy_pairs = {(k[0], k[1]) for k in legacy}
    only_legacy = sorted(legacy - unified, key=order)
    only_unified = sorted(unified - legacy, key=order)
    for key in only_legacy:
        if key[:2] in unified_pairs:
            other = next(k[2] for k in unified if k[:2] == key[:2])
            raise NoticeError("identity %s %s is linked from %s in the legacy-pair graph but from another "
                              "source (%s) in the unified graph" % (key[0], key[1], key[2], other))
    for key in only_unified:
        if key[:2] in legacy_pairs:
            other = next(k[2] for k in legacy if k[:2] == key[:2])
            raise NoticeError("identity %s %s is linked from %s in the unified graph but from another "
                              "source (%s) in the legacy-pair graph" % (key[0], key[1], key[2], other))
    missing = [k for k in only_legacy if k[:2] not in unified_pairs]
    if missing:
        raise NoticeError("the unified graph misses identities the legacy pair links: %s"
                          % [(k[0], k[1]) for k in missing[:MAX_REPORTED]])
    extra = [k for k in only_unified if k[:2] not in legacy_pairs]
    raise NoticeError("the unified graph links identities the legacy pair does not: %s"
                      % [(k[0], k[1]) for k in extra[:MAX_REPORTED]])


def capture(command, path):
    """Run one derived command and write its standard output to `path`."""
    with path.open("wb") as sink:
        done = subprocess.run(command, stdout=sink)
    if done.returncode != 0:
        raise NoticeError("command failed with %d: %s" % (done.returncode, " ".join(command)))


def run_check(args):
    """Capture every derived graph output for the host, then run the notices check."""
    import notices  # deferred: notices.py imports this module for validation

    records = load_records(args.root)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    # The metadata of a graph is large and is not evidence: it stays out of the uploaded output.
    scratch = out.parent / "notice-graphs"
    scratch.mkdir(parents=True, exist_ok=True)
    argv = ["check", "--root", args.root, "--metadata", args.metadata, "--lock", args.lock,
            "--out", out]
    if args.release:
        argv.append("--release")
    for graph_name, commands in plan(records, args.host).items():
        tree = out / ("cargo-tree-%s-%s.txt" % (args.host, graph_name))
        metadata = scratch / ("cargo-metadata-%s-%s.json" % (args.host, graph_name))
        capture(commands["tree"], tree)
        capture(commands["metadata"], metadata)
        argv += ["--tree", "%s=%s=%s" % (args.host, graph_name, tree)]
        argv += ["--graph-metadata", "%s=%s=%s" % (args.host, graph_name, metadata)]
    return notices.main([str(item) for item in argv])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    plan_parser = sub.add_parser("plan", help="print the derived commands as JSON")
    plan_parser.add_argument("--root", type=Path, default=Path("."))
    plan_parser.add_argument("--host", required=True)
    run_parser = sub.add_parser("run", help="capture both graphs and run the notices check")
    run_parser.add_argument("--root", type=Path, default=Path("."))
    run_parser.add_argument("--host", required=True)
    run_parser.add_argument("--metadata", type=Path, required=True)
    run_parser.add_argument("--lock", type=Path, required=True)
    run_parser.add_argument("--out", type=Path, required=True)
    run_parser.add_argument("--release", action="store_true",
                            help="fail when a delivered third-party notice blocker remains")
    args = parser.parse_args(argv)
    try:
        if args.command == "plan":
            print(json.dumps(plan(load_records(args.root), args.host), indent=1))
            return 0
        return run_check(args)
    except (NoticeError, corpus.CorpusError, OSError, KeyError, ValueError) as error:
        print("notice_ci: FAIL: %s" % error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
