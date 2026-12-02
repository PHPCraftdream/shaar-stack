"""Generate and check per-target THIRD-PARTY-NOTICES for the shipped binaries.

    notices.py generate --root . --metadata M --lock Cargo.lock --out DIR [--manifest-only]
    notices.py check    --root . --metadata M --lock Cargo.lock --out DIR [--tree HOST=GRAPH=FILE]
                        [--graph-metadata HOST=GRAPH=FILE] [--evaluator-only] [--release]

The release policy carries ordered product records (schema 2); every `--tree` input is an
exact (host, graph) pair with the feature-aware metadata of its graph, and a missing,
duplicated or mispaired graph fails instead of falling back to the cfg closure.

Stdlib only; run with `python -I -X utf8`. Never touches the network.
"""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import notice_corpus as corpus  # noqa: E402
import notice_cfg as cfg  # noqa: E402
import notice_graph as graph  # noqa: E402
import notice_render as render  # noqa: E402
import notice_ci  # noqa: E402

RELEASE = corpus.BASE + "/release"
MAX_INPUT = 64 * 1024 * 1024


class NoticeError(ValueError):
    pass


def read_input(path, cap=MAX_INPUT):
    data = Path(path).read_bytes()
    if len(data) > cap:
        raise NoticeError("input exceeds bound: %s" % path)
    return data


def load_policy(root):
    policy = json.loads(corpus.read_bounded(root, RELEASE + "/policy.json", corpus.MAX_JSON))
    policy["products"] = notice_ci.validate_policy(policy)
    gaps = {}
    for item in policy["gaps"]:
        key = (item["name"], item["version"])
        if key in gaps or not item["reason"].strip():
            raise NoticeError("policy gap duplicated or without a reason: %s %s" % key)
        gaps[key] = item["reason"]
    policy["gap_table"] = gaps
    return policy


def check_gap_policy(policy, entries):
    """The reviewed gap list must equal the set of corpus identities without complete text."""
    missing = {(e.name, e.version) for e in entries.values() if not e.complete}
    reviewed = set(policy["gap_table"])
    if missing != reviewed:
        raise NoticeError("reviewed gap list differs from the corpus: unreviewed=%s stale=%s"
                          % (sorted(missing - reviewed), sorted(reviewed - missing)))


def resolve_entries(linked, entries, lock, first_party):
    """Map linked package keys to corpus entries; unknown identities fail closed."""
    found, excluded = [], 0
    for key in sorted(linked, key=lambda k: (k[0], k[1], k[2] or "")):
        name, version, source = key
        if source is None and (name, version) in first_party:
            excluded += 1
            continue
        if source is not None and not source.startswith("registry+"):
            raise NoticeError("unsupported package source for %s %s" % (name, version))
        entry = entries.get(key)
        if entry is None:
            raise NoticeError("linked package %s %s has no corpus identity" % (name, version))
        if source is not None and lock.get(key) != entry.checksum:
            raise NoticeError("lock checksum differs from the corpus for %s %s" % (name, version))
        found.append(entry)
    return found, excluded


def parse_inputs(items, flag):
    """Parse exact HOST=GRAPH=FILE inputs; a duplicated pair fails instead of shadowing."""
    out = {}
    for item in items:
        parts = item.split("=", 2)
        if len(parts) != 3 or not all(parts):
            raise NoticeError("malformed %s input, expected HOST=GRAPH=FILE: %s" % (flag, item))
        key = (parts[0], parts[1])
        if key in out:
            raise NoticeError("duplicated %s input for host %s graph %s" % (flag, key[0], key[1]))
        out[key] = parts[2]
    return out


def cfg_linked(ctx, target, cfgs, packages):
    """The cfg evaluation is the superset of the linked set (features are not modelled)."""
    evaluated = set().union(*graph.closure(ctx["metadata"], packages, target, cfgs).values())
    return evaluated, "cfg-evaluation"


def tree_linked(ctx, target, tree_text, metadata, records, graph_name, cfgs):
    """Cargo's own tree is authoritative; its roots are checked against the records of its graph."""
    packages = [record["package"] for record in records]
    linked = graph.tree_keys(metadata, graph.tree_identities(tree_text))
    present = {key[0] for key in linked}
    missing = [name for name in packages if name not in present]
    if missing:
        raise NoticeError("cargo tree for %s graph %s does not contain every product root: %s"
                          % (target, graph_name, missing))
    if graph_name == notice_ci.LEGACY:
        # The cfg evaluation does not model features, so it bounds the legacy graph only; the
        # unified graph reaches shaar-client through the feature `unified`. It runs over the
        # shared, unfiltered metadata, so a platform filter cannot narrow the guard.
        evaluated = set().union(*graph.closure(ctx["metadata"], packages, target, cfgs).values())
        extra = linked - evaluated
        if extra:
            raise NoticeError("cargo tree links packages the cfg evaluation excluded for %s: %s" % (
                target, sorted((k[0], k[1]) for k in extra)[:20]))
    return linked, "cargo-tree"


def third_party(metadata, tree_text, first_party):
    """Third-party identities of one tree: only a path package of a first-party name is left out."""
    return {key for key in graph.tree_keys(metadata, graph.tree_identities(tree_text))
            if not (key[2] is None and key[:2] in first_party)}


def compare_host_graphs(ctx, target, legacy_tree, legacy_meta, unified_tree, unified_meta, cfgs):
    """The unified tree must hold its own roots; then both graphs are compared by identity.

    The unified executable links the legacy role libraries through its feature, so the
    two trees hold the same first-party roots and the comparison is of third-party identities.
    """
    products = ctx["policy"]["products"]
    tree_linked(ctx, target, unified_tree, unified_meta,
                [record for record in products if record["graph"] == notice_ci.UNIFIED],
                notice_ci.UNIFIED, cfgs)
    first_party = {tuple(x.split(" ")) for x in ctx["policy"]["first_party"]}
    notice_ci.compare_graphs(third_party(legacy_meta, legacy_tree, first_party),
                             third_party(unified_meta, unified_tree, first_party))


def build_target(ctx, target, legacy_tree=None, legacy_meta=None):
    policy, root = ctx["policy"], ctx["root"]
    cfgs = cfg.parse_rustc_cfg(policy["targets"][target]["cfg"])
    products = policy["products"]
    legacy_records = [record for record in products if record["graph"] == notice_ci.LEGACY]
    if legacy_tree is None:
        linked, source = cfg_linked(ctx, target, cfgs, [r["package"] for r in legacy_records])
    else:
        linked, source = tree_linked(ctx, target, legacy_tree, legacy_meta, legacy_records,
                                     notice_ci.LEGACY, cfgs)
    first_party = {tuple(x.split(" ")) for x in policy["first_party"]}
    found, excluded = resolve_entries(linked, ctx["entries"], ctx["lock"], first_party)
    reasons = policy["gap_table"]
    blockers = [{"name": e.name, "version": e.version, "reason": reasons[(e.name, e.version)]}
                for e in found if not e.complete]
    present = {(e.name, e.version) for e in found}
    outside = [{"name": n, "version": v, "reason": reasons[(n, v)],
                "boundary": [list(r) for r in graph.boundary(ctx["metadata"], (n, v), linked, target, cfgs)]}
               for (n, v) in sorted(reasons) if (n, v) not in present]
    text, order = render.render_notices(root, target, [r["name"] for r in products], found,
                                        ctx["digests"], blockers)
    name = "THIRD-PARTY-NOTICES-%s.txt" % target
    fields = {
        "schema": 1, "generator": render.GENERATOR, "target": target,
        "products": [r["name"] for r in products],
        "inventories": ctx["digests"], "linked_source": source, "release_ready": not blockers,
        "counts": {"third_party": len(found), "complete": len(found) - len(blockers), "blockers": len(blockers),
                   "registry": sum(1 for e in found if e.kind == "registry"),
                   "path": sum(1 for e in found if e.kind == "path"), "first_party_excluded": excluded},
        "blockers": blockers, "not_distributed": outside,
        "notices": {"file": name, "sha256": render.sha256(text), "bytes": len(text), "texts": len(order)},
    }
    return {"name": name, "text": text, "manifest": render.render_manifest(fields, found), "blockers": blockers,
            "linked": {(k[0], k[1]) for k in linked}, "outside": outside, "count": len(found)}


def write_atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def compare_record(root, target, result):
    committed = corpus.read_bounded(root, "%s/manifest-%s.json" % (RELEASE, target), corpus.MAX_JSON)
    if committed != result["manifest"]:
        old, new = set(committed.decode("utf-8").splitlines()), set(result["manifest"].decode("utf-8").splitlines())
        raise NoticeError("committed manifest for %s differs from the regenerated one: removed=%s added=%s" % (
            target, sorted(old - new)[:12], sorted(new - old)[:12]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("generate", "check"))
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--manifest-only", action="store_true")
    parser.add_argument("--tree", action="append", default=[], metavar="HOST=GRAPH=FILE")
    parser.add_argument("--graph-metadata", action="append", default=[], metavar="HOST=GRAPH=FILE",
                        help="the feature-aware cargo metadata of each (host, graph) tree")
    parser.add_argument("--evaluator-only", action="store_true",
                        help="check targets without a cargo tree using the cfg-evaluation superset")
    parser.add_argument("--release", action="store_true", help="also fail while distributed blockers remain")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        entries, digests = corpus.load(root)
        policy = load_policy(root)
        check_gap_policy(policy, entries)
        ctx = {"root": root, "policy": policy, "entries": entries, "digests": digests,
               "metadata": json.loads(read_input(args.metadata)), "lock": graph.load_lock(read_input(args.lock))}
        trees = parse_inputs(args.tree, "--tree")
        metas = parse_inputs(args.graph_metadata, "--graph-metadata")
        hosts = {host for host, _ in trees}
        if not hosts <= set(policy["targets"]):
            raise NoticeError("--tree names a host outside the policy: %s"
                              % sorted(hosts - set(policy["targets"])))
        for key in trees:
            if key[1] not in notice_ci.GRAPHS:
                raise NoticeError("--tree names a graph outside the product records: %s" % key[1])
        if set(metas) != set(trees):
            raise NoticeError("every (host, graph) tree needs the feature-aware metadata of its "
                              "graph: trees=%s metadata=%s" % (sorted(trees), sorted(metas)))
        for host in sorted(hosts):
            missing = sorted(notice_ci.GRAPHS - {g for h, g in trees if h == host})
            if missing:
                raise NoticeError("host %s has an incomplete graph set, missing=%s; the check does "
                                  "not fall back to the cfg closure" % (host, missing))
        graph_meta = {key: json.loads(read_input(path)) for key, path in metas.items()}
        failed, verified = False, 0
        for target in sorted(policy["targets"]):
            if args.command == "check" and target not in hosts and not args.evaluator_only:
                print("%s: skipped (no cargo tree supplied; verified by the job running on that host)" % target)
                continue
            legacy_tree = read_input(trees[(target, notice_ci.LEGACY)]).decode("utf-8") \
                if (target, notice_ci.LEGACY) in trees else None
            unified_tree = read_input(trees[(target, notice_ci.UNIFIED)]).decode("utf-8") \
                if (target, notice_ci.UNIFIED) in trees else None
            legacy_meta = graph_meta[(target, notice_ci.LEGACY)] if legacy_tree is not None \
                else ctx["metadata"]
            unified_meta = graph_meta[(target, notice_ci.UNIFIED)] if unified_tree is not None else None
            result = build_target(ctx, target, legacy_tree, legacy_meta)
            if unified_tree is not None:
                cfgs = cfg.parse_rustc_cfg(policy["targets"][target]["cfg"])
                compare_host_graphs(ctx, target, legacy_tree, legacy_meta, unified_tree,
                                    unified_meta, cfgs)
            if not args.manifest_only:
                write_atomic(args.out / result["name"], result["text"])
            write_atomic(args.out / ("manifest-%s.json" % target), result["manifest"])
            if args.command == "check":
                compare_record(root, target, result)
                verified += 1
            print("%s: %d third-party packages linked, %d release blockers, %d reviewed gaps not distributed" % (
                target, result["count"], len(result["blockers"]), len(result["outside"])))
            for blocker in result["blockers"]:
                print("  RELEASE BLOCKER %s %s: %s" % (blocker["name"], blocker["version"], blocker["reason"]))
            failed = failed or (args.release and bool(result["blockers"]))
        if args.command == "check" and not verified:
            raise NoticeError("no target was verified")
        return 1 if failed else 0
    except (NoticeError, notice_ci.NoticeError, corpus.CorpusError, graph.GraphError, cfg.CfgError,
            OSError, KeyError, ValueError) as error:
        print("notices: FAIL: %s" % error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
