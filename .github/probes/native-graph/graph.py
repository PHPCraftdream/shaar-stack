# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Fail-closed Cargo lock delta and isolated normal graph audits."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import tomllib


def build_projection_context(product_metadata: bytes, consumer_metadata: bytes, *, product_record: dict, consumer_record: dict, product_argv: list, consumer_argv: list, product_cwd: Path, consumer_cwd: Path, product_root_manifest: Path | None = None, future_archive: Path | None = None, bencode_archive: Path | None = None) -> dict:
    """Validate retained Cargo invocation receipts and parse projection metadata."""
    def parse(metadata_bytes: bytes, record: dict, expected_argv: list, expected_cwd: Path, label: str) -> tuple[dict, str]:
        digest = hashlib.sha256(metadata_bytes).hexdigest()
        if record.get("exit_code") != 0:
            raise ValueError(f"{label} metadata command did not succeed")
        if record.get("argv") != expected_argv:
            raise ValueError(f"{label} metadata argv mismatch")
        try:
            actual_cwd = Path(record["cwd"]).resolve()
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"{label} metadata cwd is invalid") from exc
        if actual_cwd != expected_cwd.resolve():
            raise ValueError(f"{label} metadata cwd mismatch")
        if record.get("stdout_sha256") != digest:
            raise ValueError(f"{label} metadata stdout digest mismatch")
        try:
            document = json.loads(metadata_bytes)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"{label} metadata JSON is malformed") from exc
        if not isinstance(document, dict) or not isinstance(document.get("packages"), list):
            raise ValueError(f"{label} metadata packages are malformed")
        resolve = document.get("resolve")
        if not isinstance(resolve, dict) or not isinstance(resolve.get("nodes"), list):
            raise ValueError(f"{label} metadata resolve nodes are malformed")
        for collection, field in ((document["packages"], "id"), (resolve["nodes"], "id")):
            seen = set()
            for item in collection:
                if not isinstance(item, dict) or not isinstance(item.get(field), str) or not item[field]:
                    raise ValueError(f"{label} metadata contains malformed {field}")
                if item[field] in seen:
                    raise ValueError(f"{label} metadata contains duplicate {field}: {item[field]}")
                seen.add(item[field])
        return document, digest

    product, product_hash = parse(product_metadata, product_record, product_argv, product_cwd, "product")
    consumer, consumer_hash = parse(consumer_metadata, consumer_record, consumer_argv, consumer_cwd, "consumer")
    result = {"product": product, "consumer": consumer,
              "metadata_sha256": {"product": product_hash, "consumer": consumer_hash}}
    if product_root_manifest is not None:
        root_path = Path(product_root_manifest)
        expected_path = product_cwd.resolve() / "Cargo.toml"
        if root_path.resolve() != expected_path:
            raise ValueError("product root manifest path mismatch")
        if root_path.is_symlink() or not root_path.is_file():
            raise ValueError("product root manifest missing or linked")
        root_bytes = root_path.read_bytes()
        try:
            tomllib.loads(root_bytes.decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise ValueError("product root manifest is malformed") from exc
        if not isinstance(product.get("workspace_root"), str) or not product["workspace_root"]:
            raise ValueError("product metadata workspace_root is missing or invalid")
        if Path(product["workspace_root"]).resolve() != product_cwd.resolve():
            raise ValueError("product metadata workspace_root mismatch")
        result["product_root_manifest"] = {
            "path": str(root_path), "sha256": hashlib.sha256(root_bytes).hexdigest()
        }
    if future_archive is not None:
        result["future_archive"] = str(future_archive)
    if bencode_archive is not None:
        result["bencode_archive"] = str(bencode_archive)
    return result


GENERATED_PATHS = {
    "iroh-mainline-address-lookup": "target/native-graph/adapter/iroh-mainline-address-lookup",
    "n0-mainline": "target/native-graph/n0-mainline-0.7.0",
    "serde_bencode": "target/native-graph/serde_bencode-0.2.4",
    "iroh-dns": "target/native-graph/iroh-dns-1.7.0",
    "n0-future": "target/native-graph/n0-future-0.3.2",
    "multibase": "target/native-graph/multibase-0.9.3",
    "noq": "target/backend/noq/noq-1.7.0",
}
ALLOWED_ADDITIONS = {
    ("iroh-mainline-address-lookup", "0.6.1", "path"),
    ("n0-mainline", "0.7.0", "path"),
    ("serde_bencode", "0.2.4", "path"),
    ("iroh-dns", "1.7.0", "path"),
    ("n0-future", "0.3.2", "path"),
}
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
REVIEWED_TRANSITIVES = {
    ("crc", "3.4.0", REGISTRY): {
        "name": "crc", "version": "3.4.0", "source": REGISTRY,
        "checksum": "5eb8a2a1cd12ab0d987a5d5e825195d372001a4094a0376319d5a0ad71c1ba0d",
        "dependencies": ["crc-catalog"],
    },
    ("crc-catalog", "2.5.0", REGISTRY): {
        "name": "crc-catalog", "version": "2.5.0", "source": REGISTRY,
        "checksum": "217698eaf96b4a3f0bc4f3662aaa55bdf913cd54d7204591faa790070c6d0853",
    },
    ("dyn-clone", "1.0.20", REGISTRY): {
        "name": "dyn-clone", "version": "1.0.20", "source": REGISTRY,
        "checksum": "d0881ea181b1df73ff77ffaaf9c7544ecc11e82fba9b5f27b262a3c73a332555",
    },
}
REQUIRED_NORMAL = {"iroh-mainline-address-lookup": "0.6.1", "n0-mainline": "0.7.0",
                   "serde_bencode": "0.2.4", "iroh-dns": "1.7.0", "tokio": "1.54.1",
                   "serde": "1.0.230", "noq-udp": "1.7.0", "iroh": "1.7.0",
                   "iroh-base": "1.7.0", "noq": "1.7.0", "noq-proto": "1.7.0", "n0-future": "0.3.2",
                   "multibase": "0.9.3", "rustls": "0.23.46", "aws-lc-rs": "1.18.2",
                   "aws-lc-sys": "0.46.0"}


# Standalone Yggdrasil core crate and its prepared source stay outside the product workspace.
YGG_EXCLUDES = ["crates/shaar-ygg-core", "target/ygg/Yggdrasil-ng-c9a54f1587bb133a06072596484c972a336db0d2"]


def audit_product_workspace(manifest: dict) -> None:
    """Require the adapter's exact exclusion, alone (historical control) or with the Yggdrasil paths."""
    adapter_path = GENERATED_PATHS["iroh-mainline-address-lookup"]
    expected = ([adapter_path], [adapter_path, *YGG_EXCLUDES])
    workspace = manifest.get("workspace", {})
    if workspace.get("exclude") not in expected:
        raise ValueError(f"workspace.exclude must be exactly one of {expected}")
    members = workspace.get("members", [])
    if not isinstance(members, list):
        raise ValueError("workspace.members must be a list")
    if adapter_path in members:
        raise ValueError("adapter path must not be an explicit workspace member")


def audit_reviewed_normal_edges(metadata: dict) -> None:
    reviewed_names = {key[0] for key in REVIEWED_TRANSITIVES}
    packages_list = metadata.get("packages", [])
    present = {pkg.get("name") for pkg in packages_list} & reviewed_names
    if not present:
        return
    packages = {pkg["id"]: pkg for pkg in packages_list}
    resolve = metadata.get("resolve") or {}
    nodes = {node["id"]: node for node in resolve.get("nodes", [])}
    if present != reviewed_names:
        raise ValueError("normal metadata must contain the complete reviewed transitive set")
    ids = {}
    for name, version in (("crc", "3.4.0"), ("crc-catalog", "2.5.0"), ("dyn-clone", "1.0.20")):
        candidates = [pkg for pkg in packages_list if pkg.get("name") == name]
        if len(candidates) != 1 or candidates[0].get("version") != version or candidates[0].get("source") != REGISTRY or candidates[0]["id"] not in nodes:
            raise ValueError(f"reviewed normal package identity must resolve uniquely: {name}")
        ids[name] = candidates[0]["id"]
    n0 = [pkg for pkg in packages_list if pkg.get("name") == "n0-mainline" and pkg.get("version") == "0.7.0" and pkg.get("source") is None]
    if len(n0) != 1 or n0[0]["id"] not in nodes:
        raise ValueError("reviewed normal route requires path n0-mainline 0.7.0")
    n0_id = n0[0]["id"]

    def normal_targets(package_id):
        return {dep["pkg"] for dep in nodes[package_id].get("deps", []) if any(kind.get("kind") in (None, "normal") for kind in dep.get("dep_kinds", []))}

    if not {ids["crc"], ids["dyn-clone"]} <= normal_targets(n0_id):
        raise ValueError("n0-mainline lacks reviewed normal edges")

    expected = {"crc": {ids["crc-catalog"]}, "crc-catalog": set(), "dyn-clone": set()}
    for name, package_id in ids.items():
        if normal_targets(package_id) != expected[name]:
            raise ValueError(f"reviewed normal dependency edges mismatch: {name}")
    allowed_incoming = {n0_id: {ids["crc"], ids["dyn-clone"]}, ids["crc"]: {ids["crc-catalog"]}}
    for owner_id in nodes:
        for target in normal_targets(owner_id) & set(ids.values()):
            if target not in allowed_incoming.get(owner_id, set()):
                raise ValueError(f"unapproved normal incoming edge to reviewed package: {owner_id}")


def audit_product_metadata(metadata: dict, root: Path) -> None:
    """Verify the generated adapter remains a path dependency, not a member."""
    adapter_path = GENERATED_PATHS["iroh-mainline-address-lookup"]
    expected_manifest = (root / adapter_path / "Cargo.toml").resolve()
    adapters = [pkg for pkg in metadata.get("packages", [])
                if pkg.get("name") == "iroh-mainline-address-lookup"]
    if len(adapters) != 1:
        raise ValueError("expected exactly one adapter package in product metadata")
    adapter = adapters[0]
    if adapter.get("version") != "0.6.1":
        raise ValueError("adapter package version must be 0.6.1")
    if adapter.get("source") is not None:
        raise ValueError("adapter package must be a path source")
    if Path(adapter.get("manifest_path", "")).resolve() != expected_manifest:
        raise ValueError("wrong generated adapter manifest path")
    if adapter.get("id") in set(metadata.get("workspace_members", [])):
        raise ValueError("adapter must not be a product workspace member")
    audit_reviewed_normal_edges(metadata)


def audit_candidate_metadata(metadata: dict, root: Path) -> dict[str, str]:
    """Validate candidate package identities and the reviewed normal route."""
    packages_list = metadata.get("packages", [])
    if not isinstance(packages_list, list):
        raise ValueError("candidate metadata packages are malformed")
    package_ids = set()
    for package in packages_list:
        if (not isinstance(package, dict) or not isinstance(package.get("id"), str)
                or not package["id"] or package["id"] in package_ids):
            raise ValueError("candidate metadata package IDs must be unique non-empty strings")
        package_ids.add(package["id"])
    packages = {}
    for name, version in REQUIRED_NORMAL.items():
        matches = [pkg for pkg in packages_list if pkg.get("name") == name]
        if len(matches) != 1 or matches[0].get("version") != version:
            raise ValueError(f"candidate package identity must resolve uniquely: {name}")
        package = matches[0]
        if name == "tokio" and package.get("source") != REGISTRY:
            raise ValueError("candidate tokio package must be from crates.io registry")
        if name in GENERATED_PATHS:
            expected = (root / GENERATED_PATHS[name] / "Cargo.toml").resolve()
            if package.get("source") is not None or Path(package.get("manifest_path", "")).resolve() != expected:
                raise ValueError(f"candidate generated package path mismatch: {name}")
        packages[name] = package
    resolve = metadata.get("resolve")
    if not isinstance(resolve, dict) or not isinstance(resolve.get("nodes"), list):
        raise ValueError("candidate metadata resolve nodes are malformed")
    nodes_list = resolve["nodes"]
    nodes = {}
    for node in nodes_list:
        if (not isinstance(node, dict) or not isinstance(node.get("id"), str)
                or not node["id"] or node["id"] in nodes):
            raise ValueError("candidate metadata node IDs must be unique non-empty strings")
        nodes[node["id"]] = node
    if not set(nodes) <= package_ids:
        raise ValueError('candidate resolved node package is unknown')
    for node in nodes_list:
        deps = node.get("deps", [])
        if not isinstance(deps, list):
            raise ValueError("candidate metadata dependencies are malformed")
        for dep in deps:
            if not isinstance(dep, dict) or not isinstance(dep.get("pkg"), str) or dep["pkg"] not in nodes:
                raise ValueError("candidate dependency target is unknown")
    ids = {name: package.get("id") for name, package in packages.items()}
    if any(package_id not in nodes for package_id in ids.values()):
        raise ValueError("candidate package is missing a resolved node")
    for owner, target in (("iroh", "n0-future"), ("n0-future", "tokio")):
        if not any(dep.get("pkg") == ids[target] and _normal_kinds(dep) for dep in nodes[ids[owner]].get("deps", [])):
            raise ValueError(f"candidate normal dependency edge missing: {owner} -> {target}")
    return ids


def identity(package: dict) -> tuple[str, str, str]:
    return package["name"], package["version"], package.get("source", "path")


def lock_packages(lock: dict) -> dict[tuple[str, str, str], dict]:
    packages: dict[tuple[str, str, str], dict] = {}
    for package in lock.get("package", []):
        key = identity(package)
        if key in packages:
            raise ValueError(f"duplicate lock package identity: {key}")
        packages[key] = package
    return packages


def _load_precise(stem: str):
    """Load a sibling precise/<stem>.py by path, without sys.path mutation."""
    path = Path(__file__).resolve().parent / "precise" / f"{stem}.py"
    spec = importlib.util.spec_from_file_location(f"publisher_lock_{stem}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_updates() -> dict:
    return _load_precise("updates")


def audit_lock_delta(before_bytes: bytes, after_bytes: bytes) -> dict[str, list[tuple]]:
    before = lock_packages(tomllib.loads(before_bytes.decode("utf-8")))
    after = lock_packages(tomllib.loads(after_bytes.decode("utf-8")))
    removed = set(before) - set(after)
    added = set(after) - set(before)
    audit = _load_precise("lock_audit")
    if audit.is_u3_delta(added, removed):
        return audit.audit_u3_root(before_bytes, after_bytes, before, after, REGISTRY)
    dns_old = ("iroh-dns", "1.7.0", REGISTRY)
    dns_new = ("iroh-dns", "1.7.0", "path")
    shaar_key = ("shaar", "0.1.0", "path")
    shaar_changed = shaar_key in before and shaar_key in after and before[shaar_key] != after[shaar_key]
    n0_old = ("n0-future", "0.3.2", REGISTRY)
    n0_new = ("n0-future", "0.3.2", "path")
    multibase_old = ("multibase", "0.9.3", REGISTRY)
    multibase_new = ("multibase", "0.9.3", "path")
    multibase_checksum = "7e0e4a371cbf1dfd666b658ba137763edb23c45beb43cfe369b5593cd6b437b6"
    # Registry helpers the reviewed prepared multibase drops: the base256emoji
    # chain plus the unused base45 3.2.0 dependency.
    multibase_drops = {
        "base256emoji": ("1.0.2", "b5e9430d9a245a77c92176e649af6e275f20839a48389859d1661e9a128d077c"),
        "const-str": ("0.4.3", "2f421161cb492475f1661ddc9815a745a1c894592070661180fdec3d4872e9c3"),
        "match-lookup": ("0.1.3", "549e39695cc0b640f3cb378053832db3d2133422d49e8dcae5c866a2aaf1f730"),
        "base45": ("3.2.0", "240e56f4d3c453c36faacb695c535a4d5f8c7d23dac175014f32eb0a71012a03"),
    }
    multibase_drop_keys = {(name, version, REGISTRY) for name, (version, _) in multibase_drops.items()}
    multibase_switch = multibase_old in before and multibase_new in after
    if multibase_switch:
        multibase_before, multibase_after = before[multibase_old], after[multibase_new]
        if multibase_before.get("checksum") != multibase_checksum or "checksum" in multibase_after:
            raise ValueError("multibase registry checksum replacement mismatch")
        if (multibase_before.get("dependencies", []) != ["base-x", "base256emoji", "base45", "data-encoding", "data-encoding-macro"]
                or multibase_after.get("dependencies", []) != ["base-x", "data-encoding", "data-encoding-macro"]):
            raise ValueError("multibase replacement must drop exactly the base256emoji edge and the base45 edge")
        for name, (version, checksum) in multibase_drops.items():
            key = (name, version, REGISTRY)
            if key not in before or before[key].get("checksum") != checksum:
                raise ValueError("multibase drop registry identity mismatch before removal: " + name)
    updates = _load_updates()
    (u1_active, u2_active, u1_added_keys, u1_removed_keys, u1_edge_changes,
     u2_edge_changes, ktav_active, ktav_added_keys, ktav_removed_keys) = audit.audit_reviewed_updates(
        updates, before, after, added, removed)
    permitted_removed = ({dns_old} if dns_old in before and dns_new in after else set())
    if n0_new in after and n0_old in before and before[n0_old].get("checksum") == "e2ab99dfb861450e68853d34ae665243a88b8c493d01ba957321a1e9b2312bbe":
        permitted_removed.add(n0_old)
    if multibase_switch:
        permitted_removed |= multibase_drop_keys | {multibase_old}
    if u1_active:
        permitted_removed |= u1_removed_keys
    if u2_active:
        permitted_removed |= set(updates.U2_REMOVED_PACKAGES)
    if ktav_active:
        permitted_removed |= ktav_removed_keys
    # Already-adopted prepared multibase (path package): the base45 edge and package leave.
    base45_key = ("base45", "3.2.0", REGISTRY)
    multibase_prune = (not multibase_switch and multibase_new in before and multibase_new in after
                       and base45_key in before and base45_key not in after)
    if multibase_prune:
        if before[base45_key].get("checksum") != multibase_drops["base45"][1]:
            raise ValueError("multibase base45 prune registry identity mismatch before removal")
        prune_before, prune_after = before[multibase_new], after[multibase_new]
        if (prune_before.get("dependencies", []) != ["base-x", "base45", "data-encoding", "data-encoding-macro"]
                or prune_after.get("dependencies", []) != ["base-x", "data-encoding", "data-encoding-macro"]
                or {k: v for k, v in prune_before.items() if k != "dependencies"}
                != {k: v for k, v in prune_after.items() if k != "dependencies"}):
            raise ValueError("multibase prune must drop exactly the base45 edge")
        permitted_removed.add(base45_key)
    permitted_added = ALLOWED_ADDITIONS | set(REVIEWED_TRANSITIVES)
    if multibase_switch:
        permitted_added.add(multibase_new)
    if u1_active:
        permitted_added |= u1_added_keys
    if u2_active:
        permitted_added |= set(updates.U2_ADDED_PACKAGES)
    if ktav_active:
        permitted_added |= ktav_added_keys
    unexpected_removed = removed - permitted_removed
    unexpected_added = added - permitted_added
    if unexpected_removed or unexpected_added:
        delta = {"added": sorted(added), "removed": sorted(removed),
                 "unapproved_added": sorted(unexpected_added), "unapproved_removed": sorted(unexpected_removed)}
        raise ValueError(f"unapproved lock delta: {delta}")
    reviewed_added = added & set(REVIEWED_TRANSITIVES)
    if reviewed_added:
        if reviewed_added != set(REVIEWED_TRANSITIVES):
            raise ValueError("reviewed transitive additions must appear as the exact complete set")
        for key, expected in REVIEWED_TRANSITIVES.items():
            if after[key] != expected:
                raise ValueError(f"reviewed transitive lock package fields mismatch: {key}")
        n0_key = ("n0-mainline", "0.7.0", "path")
        if n0_key not in after or ("shaar", "0.1.0", "path") not in after:
            raise ValueError("reviewed transitive route requires shaar and n0-mainline lock packages")
        n0_dependencies = set(after[n0_key].get("dependencies", []))
        if not {"crc", "dyn-clone"} <= {dep.split()[0] for dep in n0_dependencies}:
            raise ValueError("n0-mainline lock package lacks reviewed transitive dependencies")
        for owner, package in after.items():
            deps = package.get("dependencies", [])
            for target_name in ("crc", "crc-catalog", "dyn-clone"):
                if any(dep.split()[0] == target_name for dep in deps):
                    if not (owner == ("n0-mainline", "0.7.0", "path") and target_name in {"crc", "dyn-clone"}) and not (owner == ("crc", "3.4.0", REGISTRY) and target_name == "crc-catalog"):
                        raise ValueError(f"unapproved lock dependency to reviewed transitive: {owner} -> {target_name}")
    platform_edge_key = ("shaar-platform", "0.1.0", "path")
    for key in set(before) | set(after):
        old = before.get(key)
        new = after.get(key)
        if key == shaar_key or key in {dns_old, dns_new} \
                or (multibase_prune and key == multibase_new) \
                or (u1_active and key in u1_edge_changes) \
                or (u2_active and key in u2_edge_changes):
            continue
        if old is not None and new is not None and old != new:
            if (key == platform_edge_key
                    and {k for k in before if k[0] == "libc"} == {k for k in after if k[0] == "libc"} == {("libc", "0.2.191", REGISTRY)}
                    and old.get("dependencies") == ["windows-sys 0.61.2"]
                    and new.get("dependencies") == ["libc", "windows-sys 0.61.2"]
                    and {k: v for k, v in old.items() if k != "dependencies"}
                    == {k: v for k, v in new.items() if k != "dependencies"}):
                continue
            raise ValueError(f"unchanged lock identity changed fields: {key}")
    source_changes = []
    for old_key, new_key, checksum, label in ((dns_old, dns_new, None, "iroh-dns"), (n0_old, n0_new, "e2ab99dfb861450e68853d34ae665243a88b8c493d01ba957321a1e9b2312bbe", "n0-future")):
        if old_key in removed or new_key in added:
            if old_key not in removed or new_key not in added:
                raise ValueError(f"{label} source replacement must remove registry identity and add path identity")
            old, new = before[old_key], after[new_key]
            if old.get("dependencies", []) != new.get("dependencies", []):
                raise ValueError(f"{label} replacement must retain the exact dependency list")
            if checksum is None:
                if "checksum" not in old or "checksum" in new:
                    raise ValueError("iroh-dns registry checksum removal semantics mismatch")
            elif old.get("checksum") != checksum or "checksum" in new:
                raise ValueError("n0-future registry checksum replacement mismatch")
            source_changes.append((old_key, new_key))
    if shaar_changed and not u1_active:
        shaar_old, shaar_new = before[shaar_key], after[shaar_key]
        old_deps = set(shaar_old.get("dependencies", []))
        new_deps = set(shaar_new.get("dependencies", []))
        expected = {"iroh-mainline-address-lookup", "n0-mainline"}
        if (new_deps - old_deps == {"serde_bencode"} and expected <= old_deps
                and ("serde_bencode", "0.2.4", "path") in before and before.keys() == after.keys()
                and len(shaar_new.get("dependencies", [])) == len(shaar_old.get("dependencies", [])) + 1
                and all(before[k] == after[k] for k in before if k != shaar_key)):
            expected = {"serde_bencode"}
        if new_deps - old_deps != expected or old_deps - new_deps:
            raise ValueError("shaar lock delta must match the reviewed normal route or isolated dev codec edge")
        for field in set(shaar_old) | set(shaar_new):
            if field != "dependencies" and shaar_old.get(field) != shaar_new.get(field):
                raise ValueError(f"shaar lock fields changed beyond reviewed dependency edges: {field}")
    if multibase_switch:
        dropped = multibase_drop_keys | {multibase_old}
        if not dropped <= removed or dropped & set(after):
            raise ValueError("multibase drop removal (base256emoji chain and base45) must be complete and exclusive")
        for owner, package in after.items():
            for dependency in package.get("dependencies", []):
                if dependency.split()[0] in multibase_drops:
                    raise ValueError(f"retained lock package still references a removed multibase helper: {owner}")
        source_changes.append((multibase_old, multibase_new))
    if multibase_prune:
        for owner, package in after.items():
            if any(dependency.split()[0] == "base45" for dependency in package.get("dependencies", [])):
                raise ValueError(f"retained lock package still references the removed base45 package: {owner}")
    return {"added": sorted(added), "removed": sorted(removed), "source_changed": source_changes}


def _normal_kinds(dep: dict) -> bool:
    return any(kind.get("kind") is None for kind in dep.get("dep_kinds", []))


# PQ-S1: the SDK's post-quantum TLS lane. Both captures showed a direct normal
# shaar -> rustls edge with the aws_lc_rs and ring features active and the normal
# rustls -> aws-lc-rs -> aws-lc-sys route. The full ordered feature vectors of
# rustls were not extractable, so no feature beyond these two is required.
PQ_REGISTRY = {"rustls": "0.23.46", "aws-lc-rs": "1.18.2", "aws-lc-sys": "0.46.0"}
PQ_ROUTE = (("shaar", "rustls", "normal shaar -> rustls 0.23.46 edge is missing"),
            ("rustls", "aws-lc-rs", "normal rustls -> aws-lc-rs edge is missing"),
            ("aws-lc-rs", "aws-lc-sys", "normal aws-lc-rs -> aws-lc-sys edge is missing"))
PQ_RUSTLS_FEATURES = frozenset({"aws_lc_rs", "ring"})


def audit_pq_route(by_name: dict[str, list[dict]], nodes: dict[str, dict], shaar_id: str) -> None:
    """Bind the exact normal shaar -> rustls -> aws-lc-rs -> aws-lc-sys route."""
    ids = {}
    for name, version in PQ_REGISTRY.items():
        candidates = by_name.get(name, [])
        if (len(candidates) != 1 or candidates[0].get("version") != version
                or candidates[0].get("source") != REGISTRY):
            raise ValueError(f"PQ registry package must resolve uniquely at its pin: {name}={version}")
        ids[name] = candidates[0]["id"]

    def normal_targets(owner_id):
        return {dep["pkg"] for dep in nodes[owner_id].get("deps", []) if _normal_kinds(dep)}

    for owner, target, message in PQ_ROUTE:
        if ids[target] not in normal_targets(shaar_id if owner == "shaar" else ids[owner]):
            raise ValueError(message)
    missing = sorted(PQ_RUSTLS_FEATURES - set(nodes[ids["rustls"]].get("features", [])))
    if missing:
        raise ValueError(f"rustls PQ features missing: {missing}")


def _prove_dev_projection(owner_identity, target_identity, context, *, target_retained=False) -> dict:
    from baseline.projection import prove_dev_projection
    return prove_dev_projection(owner_identity, target_identity, context, target_retained=target_retained,
                                registry=REGISTRY, generated_paths=GENERATED_PATHS)


def audit_u2_product_lock(product_bytes: bytes) -> None:
    """Bind the candidate product lock to the exact reviewed U2 identity set.

    This is a candidate-root-only audit: the pinned baseline and approved-route
    control locks legitimately retain the old U2 versions, so the three-role
    historical comparison must never invoke it.
    """
    product = lock_packages(tomllib.loads(product_bytes.decode("utf-8")))
    updates = _load_updates()
    reviewed_u2 = set(updates.U2_ADDED_PACKAGES)
    # Presence is decided by the moved package names, never by an exact triple
    # match: a simultaneous version rewrite of every moved package would else
    # leave both triples empty and admit a wrong identity set. Absence is never
    # a skip: this helper is only called on the candidate product lock, so a
    # product with no moved U2 names must fail the exact-set check below.
    moved_names = {key[0] for key in reviewed_u2 | set(updates.U2_REMOVED_PACKAGES)}
    u2_present = {key for key in product if key[0] in moved_names}
    u2_new = u2_present & reviewed_u2
    if u2_new != reviewed_u2:
        raise ValueError("U2 product lock must carry exactly the reviewed added identity set: "
                         f"{sorted(u2_new)}")
    lingering = sorted(u2_present - reviewed_u2)
    if lingering:
        raise ValueError(f"U2 removed identity still in the product lock: {lingering}")
    for key, record in updates.U2_ADDED_PACKAGES.items():
        if product[key] != record:
            raise ValueError(f"U2 product lock record mismatch: {key}")


def audit_consumer_lock(product_bytes: bytes, consumer_bytes: bytes, *, projection_context=None) -> dict[str, list[tuple[str, str, str]]]:
    product = lock_packages(tomllib.loads(product_bytes.decode("utf-8")))
    consumer = lock_packages(tomllib.loads(consumer_bytes.decode("utf-8")))
    root = ("native-graph-normal-consumer", "0.0.0", "path")
    additions = set(consumer) - set(product)
    if additions != {root}:
        raise ValueError(f"consumer lock must add only its exact root package: {sorted(additions)}")
    root_package = consumer[root]
    if root_package.get("dependencies") != ["shaar"]:
        raise ValueError("consumer root must declare only the normal shaar edge")
    missing = set(product) - set(consumer)
    lock_edges = _load_precise("lock_audit").lock_edges
    product_names, consumer_names = {}, {}
    for names, packages in ((product_names, product), (consumer_names, consumer)):
        for key in packages:
            names.setdefault(key[0], []).append(key)
    proven_edges = []
    for identity, package in consumer.items():
        if identity == root:
            continue
        original = product.get(identity)
        if original is None:
            raise ValueError(f"consumer lock identity not in product lock: {identity}")
        for field in ("name", "version", "source", "checksum"):
            if package.get(field) != original.get(field):
                raise ValueError(f"consumer lock identity drift in {field}: {identity}")
        old_text, new_text = set(original.get("dependencies", [])), set(package.get("dependencies", []))
        # An unchanged string is the same edge; a changed one is resolved to its package.
        old_edges = lock_edges(identity, old_text - new_text, product_names)
        new_edges = lock_edges(identity, new_text - old_text, consumer_names)
        if not new_edges.keys() <= old_edges.keys():
            raise ValueError(f"consumer lock adds dependency edges: {identity} -> {sorted(new_edges.keys() - old_edges.keys())}")
        for target in sorted(old_edges.keys() - new_edges.keys()):
            if projection_context is None:
                raise ValueError(f"removed direct edge requires projection evidence: {identity}: {old_edges[target]}")
            try:
                proven_edges.append(_prove_dev_projection(identity, target, projection_context, target_retained=target not in missing))
            except ValueError as error:
                raise ValueError(f"{error}: {identity} -> {target}") from error
    return {"consumer_only": sorted(additions), "removed_projection_packages": sorted(missing),
            "proven_projection_edges": proven_edges,
            "metadata_sha256": projection_context.get("metadata_sha256", {}) if projection_context is not None else {}}


def audit_normal_metadata(metadata: dict, generated_root: Path, *, normal_consumer: bool) -> dict[str, set[str]]:
    if not normal_consumer:
        raise ValueError("normal graph must come from isolated downstream consumer")
    packages = {pkg["id"]: pkg for pkg in metadata.get("packages", [])}
    resolve = metadata.get("resolve")
    if not resolve:
        raise ValueError("Cargo metadata resolve graph is required")
    nodes = {node["id"]: node for node in resolve.get("nodes", [])}
    audit_reviewed_normal_edges(metadata)
    roots = [pkg for pkg in packages.values() if pkg.get("name") == "shaar"]
    if len(roots) != 1:
        raise ValueError("expected exactly one shaar package")
    shaar = roots[0]
    if shaar["id"] not in nodes:
        raise ValueError("shaar missing from resolved graph")
    workspace_members = set(metadata.get("workspace_members", []))
    if shaar["id"] in workspace_members:
        raise ValueError("normal consumer metadata must not include shaar as workspace member")
    root_ids = set(resolve.get("root", [])) if isinstance(resolve.get("root"), list) else {resolve.get("root")}
    if len(root_ids) != 1:
        raise ValueError("isolated consumer metadata must have exactly one workspace root")
    consumer_id = next(iter(root_ids))
    if consumer_id not in nodes or consumer_id not in packages:
        raise ValueError("isolated consumer root package is absent from metadata resolve graph")
    if workspace_members != {consumer_id}:
        raise ValueError("isolated consumer must be the sole workspace member")
    if not any(dep["pkg"] == shaar["id"] and _normal_kinds(dep)
               for dep in nodes[consumer_id].get("deps", [])):
        raise ValueError("consumer root must depend normally on shaar")
    reachable: set[str] = set()
    pending = [shaar["id"]]
    while pending:
        current = pending.pop()
        if current in reachable:
            continue
        reachable.add(current)
        for dep in nodes[current].get("deps", []):
            if _normal_kinds(dep):
                pending.append(dep["pkg"])
    by_name: dict[str, list[dict]] = {}
    for package_id in reachable:
        package = packages[package_id]
        by_name.setdefault(package["name"], []).append(package)
    for name, version in REQUIRED_NORMAL.items():
        candidates = by_name.get(name, [])
        if len(candidates) != 1 or candidates[0]["version"] != version:
            raise ValueError(f"required package must resolve uniquely in normal graph: {name}={version}")
    for name, relative in GENERATED_PATHS.items():
        package = by_name[name][0]
        if package.get("source") is not None:
            raise ValueError(f"generated package is not a path source: {name}")
        expected_manifest = (generated_root / relative / "Cargo.toml").resolve()
        if Path(package["manifest_path"]).resolve() != expected_manifest:
            raise ValueError(f"wrong generated manifest path for {name}")
    direct = {packages[dep["pkg"]]["name"] for dep in nodes[shaar["id"]].get("deps", []) if _normal_kinds(dep)}
    needed_direct = {"iroh-mainline-address-lookup", "n0-mainline", "iroh-dns"}
    if not needed_direct <= direct:
        raise ValueError(f"missing direct normal SDK edges: {sorted(needed_direct - direct)}")
    audit_pq_route(by_name, nodes, shaar["id"])
    adapter_id = by_name["iroh-mainline-address-lookup"][0]["id"]
    mainline_id = by_name["n0-mainline"][0]["id"]
    parser_id = by_name["serde_bencode"][0]["id"]
    adapter_deps = {packages[dep["pkg"]]["name"] for dep in nodes[adapter_id].get("deps", []) if _normal_kinds(dep)}
    adapter_dependency_ids = {dep["pkg"] for dep in nodes[adapter_id].get("deps", []) if _normal_kinds(dep)}
    mainline_deps = {packages[dep["pkg"]]["name"] for dep in nodes[mainline_id].get("deps", []) if _normal_kinds(dep)}
    if parser_id not in {dep["pkg"] for dep in nodes[mainline_id].get("deps", []) if _normal_kinds(dep)}:
        raise ValueError("n0-mainline normal graph lacks serde_bencode")
    if not {"iroh-base", "iroh-dns", "n0-mainline"} <= adapter_deps or by_name["iroh-base"][0]["id"] not in adapter_dependency_ids:
        raise ValueError("adapter normal graph lacks required direct normal dependencies")
    for name in ("iroh", "iroh-base", "noq", "noq-proto", "noq-udp", "libp2p"):
        required_version = {"libp2p": "0.57.1"}.get(name, "1.7.0")
        candidates = by_name.get(name, [])
        if name == "libp2p" and not candidates:
            continue
        if not candidates or len(candidates) != 1 or candidates[0]["version"] != required_version:
            raise ValueError(f"product package must resolve uniquely at its pin: {name}={required_version}")
    features = {package_id: set(node.get("features", []))
                for package_id, node in nodes.items() if package_id in reachable}
    required_features = {
        "tokio": {"fs", "io-util", "rt", "sync", "time", "net", "macros"},
        "iroh": {"tls-ring", "unstable-custom-transports"},
        "iroh-base": {"key", "relay"},
    }
    for package_id, active in features.items():
        name = packages[package_id]["name"]
        if name in required_features and not required_features[name] <= active:
            missing = sorted(required_features[name] - active)
            raise ValueError(f"required normal product features missing for {name}: {missing}")
        if "test-util" in active:
            raise ValueError(f"test-util feature leaked into normal package {name}")
        if "shaar-native-gate" in active:
            raise ValueError(f"shaar-native-gate feature leaked into normal package {name}")
    n0_future_id = by_name["n0-future"][0]["id"]
    tokio_ids = [pkg["id"] for pkg in metadata.get("packages", []) if pkg.get("name") == "tokio"]
    future_edges = {dep["pkg"] for dep in nodes[n0_future_id].get("deps", []) if _normal_kinds(dep)}
    iroh_ids = {dep["pkg"] for dep in nodes[by_name["iroh"][0]["id"]].get("deps", []) if _normal_kinds(dep)}
    if n0_future_id not in iroh_ids or len(tokio_ids) != 1 or tokio_ids[0] not in future_edges:
        raise ValueError("iroh -> n0-future -> tokio normal route is required")
    n0_future = packages[n0_future_id]
    n0_tokio_dependencies = [dep for dep in n0_future.get("dependencies", [])
                             if dep.get("name") == "tokio"]
    target = 'cfg(not(all(target_family = "wasm", target_os = "unknown")))'
    native_normal = [dep for dep in n0_tokio_dependencies
                     if dep.get("kind") in (None, "normal") and dep.get("target") == target]
    native_dev = [dep for dep in n0_tokio_dependencies
                  if dep.get("kind") == "dev" and dep.get("target") == target]
    def tokio_decl_matches(dep, kind, features):
        return (dep.get("name") == "tokio" and dep.get("kind") == kind
                and dep.get("target") == target and dep.get("source") == REGISTRY
                and dep.get("req") == "^1.28" and dep.get("features") == features)
    if (len(native_normal) != 1 or not tokio_decl_matches(native_normal[0], None, ["rt", "time", "macros"])
            or len(native_dev) != 1 or not tokio_decl_matches(native_dev[0], "dev", ["test-util"])):
        raise ValueError("n0-future Tokio dependency declarations mismatch")
    return {"normal_packages": set(by_name), "normal_features": features}


def normal_feature_receipt(metadata: dict, generated_root: Path, cargo_tree_features: str, *, normal_consumer: bool) -> str:
    audit = audit_normal_metadata(metadata, generated_root, normal_consumer=normal_consumer)
    if not cargo_tree_features.strip():
        raise ValueError("normal-only cargo tree feature evidence is empty")
    package_features = {package_id: sorted(features)
                        for package_id, features in sorted(audit["normal_features"].items())}
    evidence = {"package_features": package_features, "cargo_tree": cargo_tree_features}
    return hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest()


def _wrapper_record_streams(record, artifacts, index, version, compiler):
    for stream in ("stdout", "stderr"):
        name = record.get(stream)
        digest = record.get(stream + "_sha256")
        if not isinstance(name, str) or name not in artifacts or not isinstance(artifacts[name], bytes):
            raise ValueError("wrapper stream artifact missing or not bytes")
        if hashlib.sha256(artifacts[name]).hexdigest() != digest:
            raise ValueError("wrapper stream artifact digest mismatch")
    if index == 1 and artifacts[record["stdout"]].decode(errors="strict") != version:
        raise ValueError("wrapper compiler version mismatch")
    if index == 0 and artifacts[record["stdout"]].decode(errors="strict").strip() != compiler:
        raise ValueError("wrapper compiler path mismatch")


def read_lock(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("lockfile missing or linked")
    return path.read_bytes()
