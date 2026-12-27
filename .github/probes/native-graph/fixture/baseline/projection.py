# SPDX-License-Identifier: MIT OR Apache-2.0
"""Source-bound development-edge projection for baseline/normal consumers."""
import hashlib
import json
from pathlib import Path
import tomllib

# Approved patched crates.io packages: the metadata declaration keeps the
# crates.io version pin while the resolved target is the prepared path the root
# [patch.crates-io] entry names. No other source-less identity is admitted, and
# every name carries its own fail-closed prepared-source proof.
SOURCE_LESS_PATCHES = {("n0-future", "0.3.2"), ("serde_bencode", "0.2.4"), ("noq", "1.7.0")}
NOQ_FEATURES = ["rustls"]
NOQ_GATE_FEATURE = "shaar-native-gate"
NOQ_RECIPE = ("actor_shutdown.rs", "limits/ingress_budget.rs", "limits/initial_cases.rs",
              "policy/__init__.py", "policy/budgets.py", "policy/common.py",
              "policy/native_path.py", "policy/payload.py", "policy/shutdown.py", "runtime.py")


def _tree_digest(root: Path) -> str:
    """Prepared-source tree digest; the same construction as the fixture evidence tree."""
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("symlink in prepared backend source")
        if path.is_file():
            files[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def verify_noq_provenance(root: Path, prepared: Path) -> dict:
    """Prove the root noq patch target is the approved prepared backend source as data."""
    from baseline import backend_sources
    source = backend_sources.SOURCES["noq"]
    if backend_sources.version("noq", "new") != "1.7.0":
        raise ValueError("approved noq source identity drift")
    receipt = root / "target/backend/provenance.json"
    for path in (root / "target", root / "target/backend", prepared.parent, prepared):
        if path.is_symlink():
            raise ValueError("linked noq provenance path")
    if not prepared.is_dir():
        raise ValueError("prepared noq source missing")
    manifest = prepared / "Cargo.toml"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("prepared noq manifest missing or linked")
    manifest_bytes = manifest.read_bytes()
    if hashlib.sha256(manifest_bytes).hexdigest() != source["new_manifest"]:
        raise ValueError("prepared noq manifest mismatch")
    if _tree_digest(prepared) != source["new_tree"]:
        raise ValueError("prepared noq source tree mismatch")
    if receipt.is_symlink() or not receipt.is_file():
        raise ValueError("noq provenance receipt missing or linked")
    raw = receipt.read_bytes()
    try:
        document = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("noq provenance receipt invalid") from exc
    if not isinstance(document, dict) or document.get("version") != "1.7.0":
        raise ValueError("noq provenance version mismatch")
    archives = document.get("archives")
    if not isinstance(archives, dict) or archives.get("noq") != source["new_archive"]:
        raise ValueError("noq provenance archive mismatch")
    if (document.get("fixture_feature") != NOQ_GATE_FEATURE
            or document.get("fixture_feature_default_enabled") is not False):
        raise ValueError("noq native gate provenance mismatch")
    recipes = {name: hashlib.sha256((root / ".github/scripts/backend" / name).read_bytes()).hexdigest()
               for name in NOQ_RECIPE}
    if document.get("patch_sources") != recipes or document.get("patch_sha256") != recipes["policy/__init__.py"]:
        raise ValueError("noq patch source provenance mismatch")
    return {"prepared_manifest_path": str(manifest),
            "prepared_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "prepared_receipt_path": str(receipt), "prepared_receipt_sha256": hashlib.sha256(raw).hexdigest(),
            "archive_sha256": source["new_archive"]}


def _root_patch(context, root: Path) -> dict:
    """The product root [patch.crates-io] table, identified by the projection context."""
    binding = context.get("product_root_manifest")
    if not isinstance(binding, dict):
        raise ValueError("patched registry identity requires root manifest context")
    path = root / "Cargo.toml"
    if (path.is_symlink() or not path.is_file()
            or path.resolve() != Path(binding.get("path", "")).resolve()):
        raise ValueError("patched registry identity root manifest mismatch")
    return tomllib.loads(path.read_text(encoding="utf-8")).get("patch", {}).get("crates-io", {})


def _activated(features: dict, enabled) -> set:
    """Dependency aliases that the enabled features switch on through the feature map."""
    pending, seen, active = list(enabled), set(), set()
    while pending:
        item = pending.pop()
        if item in seen:
            continue
        seen.add(item)
        if item.startswith("dep:"):
            active.add(item[4:])
        elif "/" in item:
            alias = item.split("/", 1)[0]
            # A weak "alias?/feature" entry never switches the dependency on.
            if not alias.endswith("?"):
                active.add(alias)
                if features.get(alias) == ["dep:" + alias]:
                    pending.append(alias)
        else:
            pending.extend(features.get(item, ()))
    return active


def _prove_feature_gated(owner, target, owner_node, consumer_node, consumer) -> dict:
    """Prove a removed non-dev edge is optional and switched on only in the product."""
    declarations = [dep for dep in owner.get("dependencies", [])
                    if dep.get("name") == target["name"] and dep.get("source") == target.get("source")
                    and dep.get("kind") != "dev"]
    if not declarations or any(dep.get("optional") is not True for dep in declarations):
        raise ValueError("product projection edge is not exclusively dev")
    aliases = {dep.get("rename") or dep["name"] for dep in declarations}
    if len(aliases) != 1:
        raise ValueError("projection dependency alias is ambiguous")
    alias = next(iter(aliases))
    identity = (target.get("name"), target.get("version"), target.get("source"))
    consumer_packages = {pkg["id"]: pkg for pkg in consumer.get("packages", [])}
    for dep in consumer_node.get("deps", []):
        found = consumer_packages.get(dep.get("pkg"))
        if found is None or (found.get("name"), found.get("version"), found.get("source")) == identity:
            raise ValueError("consumer owner retains an edge to projected target")
    features = owner.get("features")
    product_enabled, consumer_enabled = owner_node.get("features"), consumer_node.get("features")
    if not (isinstance(features, dict) and isinstance(product_enabled, list)
            and isinstance(consumer_enabled, list)):
        raise ValueError("feature-gated projection requires feature evidence")
    if alias in consumer_enabled or alias in _activated(features, consumer_enabled):
        raise ValueError("consumer features activate the projected dependency")
    activators = [name for name in sorted(set(product_enabled) - set(consumer_enabled))
                  if alias in _activated(features, [name])]
    if not activators:
        raise ValueError("no product-only feature activates the projected dependency")
    return {"ground": "feature-gated", "alias": alias,
            "consumer_features": sorted(consumer_enabled), "product_only_activators": activators}


def prove_dev_projection(owner_identity, target_identity, context, *, target_retained=False, registry, generated_paths) -> dict:
    """Prove a removed lock edge is dev-only, or else feature-gated."""
    def norm(value):
        return value.replace("-", "_")

    def conditions(value):
        return value or ""

    def unique_package(metadata, wanted):
        found = [pkg for pkg in metadata.get("packages", []) if (pkg.get('name'), pkg.get('version'), pkg.get('source') or 'path') == wanted]
        if len(found) != 1:
            raise ValueError(f"projection identity must occur uniquely in metadata: {wanted}")
        return found[0]

    product, consumer = context["product"], context["consumer"]
    owner = unique_package(product, owner_identity)
    target = unique_package(product, target_identity)
    consumer_owner = unique_package(consumer, owner_identity)
    product_nodes = {node["id"]: node for node in product["resolve"]["nodes"]}
    consumer_nodes = {node["id"]: node for node in consumer["resolve"]["nodes"]}
    owner_node = product_nodes.get(owner["id"])
    consumer_node = consumer_nodes.get(consumer_owner["id"])
    if owner_node is None or consumer_node is None:
        raise ValueError("projection owner is absent from resolve graph")
    if Path(owner["manifest_path"]).resolve() != Path(consumer_owner["manifest_path"]).resolve():
        raise ValueError("product and consumer owner manifest paths differ")
    edges = [dep for dep in owner_node.get("deps", []) if dep.get("pkg") == target["id"]]
    gated = len(edges) == 1 and any(k.get("kind") != "dev" for k in edges[0].get("dep_kinds") or [])
    if len(edges) != 1 or not edges[0].get("dep_kinds"):
        raise ValueError("product projection edge is not exclusively dev")
    retained = [pkg for pkg in consumer.get("packages", []) if (pkg.get('name'), pkg.get('version'), pkg.get('source') or 'path') == target_identity]
    if len(retained) > 1:
        raise ValueError("consumer target identity is ambiguous")
    if bool(retained) != bool(target_retained):
        raise ValueError("consumer target retention does not match audited lock")
    if retained:
        if Path(retained[0]["manifest_path"]).resolve() != Path(target["manifest_path"]).resolve():
            raise ValueError("patched consumer target manifest mismatch")
        if retained[0]["id"] not in consumer_nodes:
            raise ValueError("consumer target is not resolved")
        if any(dep.get("pkg") == retained[0]["id"] for dep in consumer_node.get("deps", [])):
            raise ValueError("consumer owner retains an edge to projected target")
    if gated:
        proof = _prove_feature_gated(owner, target, owner_node, consumer_node, consumer)
        return {"owner": list(owner_identity), "target": list(target_identity), **proof}

    manifest_path = Path(owner["manifest_path"])
    workspace_root_value = product.get("workspace_root")
    if not isinstance(workspace_root_value, str) or not workspace_root_value:
        raise ValueError("missing product workspace root")
    workspace_root = Path(workspace_root_value).resolve()
    package_root = manifest_path.parent.resolve()
    if not workspace_root or (workspace_root not in package_root.parents and package_root != workspace_root):
        raise ValueError("product owner manifest escapes workspace root")
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("product owner manifest missing or linked")
    manifest_bytes = manifest_path.read_bytes()
    manifest = tomllib.loads(manifest_bytes.decode("utf-8"))
    package = manifest.get("package", {})
    package_version = package.get("version")
    if isinstance(package_version, dict) and package_version.get("workspace") is True:
        package_version = tomllib.loads((workspace_root / "Cargo.toml").read_text(encoding="utf-8")).get("workspace", {}).get("package", {}).get("version")
    if package.get("name") != owner["name"] or package_version != owner["version"]:
        raise ValueError("product owner manifest package identity mismatch")
    declarations = [dep for dep in owner.get("dependencies", [])
                   if norm(dep.get("rename") or dep.get("name", "")) == norm(edges[0].get("name", ""))]
    if not declarations:
        raise ValueError("resolved edge has no metadata declaration")
    aliases = {dep.get("rename") or dep.get("name") for dep in declarations}
    if len(aliases) != 1:
        raise ValueError("projection dependency alias is ambiguous")
    alias = next(iter(aliases))
    if norm(alias) != norm(edges[0].get("name")):
        raise ValueError("resolved edge alias does not match metadata alias")
    declaration_by_condition = {}
    patch_proof = {}
    for dep in declarations:
        condition = conditions(dep.get("target"))
        if condition in declaration_by_condition:
            raise ValueError("projection metadata declaration condition is duplicated or ambiguous")
        declaration_by_condition[condition] = dep
        if (dep.get("name") != target["name"] or dep.get("kind") != "dev"
                or (dep.get("source") != target.get("source")
                    and not (target.get("source") is None and dep.get("source") == registry
                             and (target.get("name"), target.get("version")) in SOURCE_LESS_PATCHES))):
            raise ValueError("metadata declaration does not corroborate dev projection")
    edge_conditions = {conditions(k.get("target")) for k in edges[0]["dep_kinds"]}
    if len(edge_conditions) != len(edges[0]["dep_kinds"]):
        raise ValueError("projection edge condition is duplicated or ambiguous")
    tables = [("", manifest)]
    for condition, table in manifest.get("target", {}).items():
        if isinstance(table, dict):
            tables.append((condition, table))
    actual, dev_conditions = [], set()
    for condition, table in tables:
        condition = conditions(condition)
        for section in ("dependencies", "build-dependencies", "dev-dependencies"):
            entries = table.get(section, {})
            for key, value in entries.items():
                spec = {"package": key} if isinstance(value, str) else value
                package_name = spec.get("package", key) if isinstance(spec, dict) else key
                if key == alias or package_name == target["name"]:
                    actual.append((condition, section, key, value))
                    if section == "dev-dependencies":
                        if condition in dev_conditions:
                            raise ValueError("actual dev dependency condition is duplicated or ambiguous")
                        dev_conditions.add(condition)
    if any(section != "dev-dependencies" for _, section, _, _ in actual):
        raise ValueError("projection alias also has normal or build dependency")
    if not actual or set(declaration_by_condition) != edge_conditions or edge_conditions != dev_conditions:
        raise ValueError("projection condition sets differ")
    for condition, _, key, value in actual:
        if key != alias:
            raise ValueError('actual manifest alias does not match metadata alias')
        spec = {"version": value} if isinstance(value, str) else value
        if not isinstance(spec, dict) or spec.get("package", key) != target["name"]:
            raise ValueError("actual manifest package rename mismatch")
        declaration = declaration_by_condition[condition]
        if bool(spec.get("optional", False)) != bool(declaration.get("optional", False)):
            raise ValueError("actual manifest optional flag mismatch")
        version = spec.get("version")
        if isinstance(version, dict) and version.get("workspace") is True:
            version = tomllib.loads((workspace_root / "Cargo.toml").read_text(encoding="utf-8")).get("workspace", {}).get("dependencies", {}).get(key, {}).get("version")
        if isinstance(version, str) and not version.startswith(("^", "=", ">", "<", "~")):
            version = "^" + version
        if version != declaration.get("req"):
            raise ValueError("actual manifest version requirement mismatch")
        source = target.get("source")
        if "git" in spec or "workspace" in spec:
            raise ValueError("git/workspace projection dependency is forbidden")
        if "path" in spec:
            actual_path = (manifest_path.parent / spec["path"]).resolve()
            metadata_path = declaration.get("path")
            if (source is not None or not metadata_path or Path(metadata_path).resolve() != actual_path
                    or actual_path != Path(target["manifest_path"]).resolve().parent or declaration.get("source") is not None):
                raise ValueError("path projection dependency does not resolve to target")
        else:
            if source is None:
                name, approved_version = target.get("name"), target.get("version")
                if ((name, approved_version) not in SOURCE_LESS_PATCHES
                        or declaration.get("source") != registry):
                    raise ValueError("registry projection dependency source mismatch")
                if (declaration.get("path") not in (None, "")
                        or spec.get("registry") not in (None, "crates-io")):
                    raise ValueError("registry patch declaration source mismatch")
                if declaration.get("req") != "=" + approved_version:
                    raise ValueError("approved patched registry requirement mismatch")
                root_binding = context.get("product_root_manifest")
                if not isinstance(root_binding, dict):
                    raise ValueError("registry patch requires root manifest context")
                root_path = workspace_root / "Cargo.toml"
                if (root_path.resolve() != Path(root_binding.get("path", "")).resolve()
                        or root_path.is_symlink() or not root_path.is_file()):
                    raise ValueError("registry patch root manifest identity mismatch")
                root_bytes = root_path.read_bytes()
                root_hash = hashlib.sha256(root_bytes).hexdigest()
                if root_hash != root_binding.get("sha256"):
                    raise ValueError("registry patch root manifest snapshot mismatch")
                root_doc = tomllib.loads(root_bytes.decode("utf-8"))
                patch = root_doc.get("patch", {}).get("crates-io", {}).get(name)
                if not isinstance(patch, dict) or set(patch) - {"path", "version"}:
                    raise ValueError("invalid approved crates.io patch")
                generated = (workspace_root / generated_paths[name]).resolve()
                patch_path = (workspace_root / patch.get("path", "")).resolve()
                if patch_path != generated or generated != Path(target["manifest_path"]).resolve().parent:
                    raise ValueError("approved patch path mismatch")
                if "version" in patch and patch["version"] not in (approved_version, "=" + approved_version):
                    raise ValueError("approved patch version mismatch")
                if name == "noq":
                    # The patched backend source is proven from fixed digests and the
                    # root patch path; the declared rustls feature must match on both
                    # the metadata declaration and the manifest spec.
                    if (sorted(declaration.get("features") or []) != NOQ_FEATURES
                            or sorted(spec.get("features") or []) != NOQ_FEATURES
                            or declaration.get("uses_default_features") is not False
                            or spec.get("default-features", True) is not False):
                        raise ValueError("noq rustls feature declaration mismatch")
                    source_proof = verify_noq_provenance(workspace_root, generated)
                else:
                    archive_key = "future_archive" if name == "n0-future" else "bencode_archive"
                    archive = context.get(archive_key)
                    if not isinstance(archive, str) or not archive:
                        raise ValueError(archive_key + " context required")
                    from prepare import verify_bencode_provenance, verify_future_provenance
                    verifier = verify_future_provenance if name == "n0-future" else verify_bencode_provenance
                    source_proof = verifier(Path(archive), workspace_root)
                if Path(source_proof["prepared_manifest_path"]).resolve() != Path(target["manifest_path"]).resolve():
                    raise ValueError("approved provenance target manifest mismatch")
                patch_proof = {**source_proof, "root_manifest_path": str(root_path),
                               "root_manifest_sha256": root_hash}
            elif (source != registry or declaration.get("source") != registry
                    or declaration.get("path") not in (None, "")
                    or spec.get("registry") not in (None, "crates-io")):
                raise ValueError("registry projection dependency source mismatch")
            elif (target.get("name"), target.get("version")) in SOURCE_LESS_PATCHES:
                # A role without the root patch (the pinned baseline) resolves the approved
                # name from the registry; once the root patch names it, the resolved target
                # must be the prepared path package, never the plain registry package.
                if target["name"] in _root_patch(context, workspace_root):
                    raise ValueError("approved patched target resolved to the plain registry package")
    return {"owner": list(owner_identity), "target": list(target_identity), "ground": "dev-only",
            "manifest_path": str(manifest_path),
            "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(), "alias": alias,
            "target_conditions": sorted(edge_conditions), **patch_proof}


# Compiled contracts are independent of the all-platform edge allowances.
# These pins come from the root locks, not the graph being checked.
def _pin(name, version, checksum):
    from graph import REGISTRY
    return name, version, REGISTRY + ":" + checksum


_SYS = _pin("netlink-sys", "0.9.0", "c99d38e00b420df49e940fe0826e667c3dad82ac68eb4c2bbf754c1c14a83a10")
_HTTP = _pin("reqwest", "0.13.5", "16a1cfa75cc186dd73d5818e510e042e40927bccc9c236b061cea97e1eb08029")
_TLS = _pin("hyper-rustls", "0.27.10", "dfa8e654703247911e29c23fbeaa261834bd9bb74efba2f9acddc37bfb127f53")
_CHRONO = _pin("chrono", "0.4.45", "1aa79e62e7697b8e29b513a68abacf485adcd1fe8284a4316c5ae868e6633327")
# The caller has already checked both resolver checksums and paired the versions.
_DNS = _pin("n0-dns-resolver", "0.1.0", "535c99c9a786bee714155d2ee4fc2477405c2c43536e1bc6a51de09a0d1448f7")
_OLD_LINK = _pin("netlink-proto", "0.12.2", "93af8261786086024cd5e96e0a991dd65ced07bbf7c233a487bbc96b971d5539")
_RTNETLINK = _pin("rtnetlink", "0.20.0", "4b960d5d873a75b5be9761b1e73b146f52dddcd27bac75263f40fba686d4d7b5")
_CACHE = _pin("lru", "0.18.5", "ef9ac18847474e638e3702b76c65d4eb93428471a74778ef0f1be711717f89b5")
_RETAINED = {
    _OLD_LINK: (("default", "tokio_socket"), ("tokio_socket",)),
    _SYS: (("default",), ("default", "futures-util", "tokio", "tokio_socket")),
    _HTTP: (("__rustls", "__tls", "rustls-no-provider", "stream"),
            ("__rustls", "__tls", "http2", "rustls-no-provider", "stream")),
    _TLS: (("http1", "tls12"), ("http1", "http2", "tls12")),
    _DNS: (("tls-ring", "transport-https", "transport-tls"),
           ("tls-ring", "transport-https", "transport-https-http1", "transport-https-http2", "transport-tls")),
    _CHRONO: (("alloc", "clock", "iana-time-zone", "now", "serde", "std", "winapi", "windows-link"),
              ("alloc", "clock", "default", "iana-time-zone", "js-sys", "now", "oldtime", "serde", "std",
               "wasm-bindgen", "wasmbind", "winapi", "windows-link")),
}
_SECURITY = _pin("objc2-security", "0.3.2", "709fe137109bd1e8b5a99390f77a7d8b2961dafc1a1c5db8f2e60329ad6d895a")
_CONFIG = _pin("objc2-system-configuration", "0.3.2", "7216bd11cbda54ccabcab84d523dc93b858ec75ecfb3a7d89513fa22464da396")
_OBJC = _pin("objc2", "0.6.5", "08849bbd4767dfae9457696856ae1c84fe4e0281bbe4a7abff2d0e06fb7981f8")
_APPLE = {
    _SECURITY: (("Authorization", "SecBase", "bitflags", "objc2"), ("Authorization", "bitflags", "objc2")),
    _OBJC: (("alloc", "default", "std"), ("alloc", "std")),
}
_HYPER = _pin("hyper", "1.12.0", "2c3e324da4c95177d6291d4c8730197c0d1822f8a9766814a4a44fa5ab797c9c")
_HYPER_UTIL = _pin("hyper-util", "0.1.21", "ddc03d96684f9226b8a787cdb71488417b53ab5ea8fdb1dac946cb9431cc8bff")
_H2 = _pin("h2", "0.4.20", "7d29020232d6aa3fb1daca64c1127cf662cf97f254ae16c18c05b8ab635fc118")
_H2_METADATA = {
    _HYPER: (("client", "default", "http1", "http2", "server"),) * 2,
    _HYPER_UTIL: (("client", "client-legacy", "client-proxy", "default", "http1", "http2", "tokio"),) * 2,
}
_H2_UNITS = {
    _HYPER: (("client", "default", "http1", "server"), _H2_METADATA[_HYPER][1]),
    _HYPER_UTIL: (("client", "client-legacy", "client-proxy", "default", "http1", "tokio"), _H2_METADATA[_HYPER_UTIL][1]),
}
_COMPILER = {**_RETAINED, **_H2_UNITS}
_RETAINED_KEYS = {k[:2]: k for k in _COMPILER}
_UTIL = _pin("futures-util", "0.3.34", "0d50a92467f8ba5dd6e3ee5d4bd04d73ab2e4e1c44474a0674821dfce14b79bc")
_OUTGOING = {
    ("lru", "0.19.2"): {
        "hashbrown": _pin("hashbrown", "0.17.1", "ed5909b6e89a2db4456e54cd5f673791d7eca6732202bbf2a9cc504fe2f9b84a")},
    ("slotmap", "1.1.1"): {},
    ("netlink-proto", "0.13.0"): {
        "bytes": _pin("bytes", "1.12.1", "fc652a48c352aef3ea3aed32080501cf3ef6ed5da78602a020c991775b0aff04"),
        "futures_channel": _pin("futures-channel", "0.3.34", "b1f9e3d69d39e4862ffed03ed071a76f9a13ba1d9109d355b0f0aa6b15e393c4"),
        "futures_util": _UTIL,
        "log": _pin("log", "0.4.34", "f9f8bd3e56ce4dfc153cf470fffbfa98c7620958b312ca5c3a4b8d5181fd13c6"),
        "netlink_packet_core": _pin("netlink-packet-core", "0.9.0", "2d6e2daf9a8c2e21302714706860a0e6be02e03d17294ecc66b354ea7d4059dd"),
        "netlink_sys": _SYS,
        "thiserror": _pin("thiserror", "2.0.21", "09e52cb86a36cede5cb101bf8908837b3e4c6e5e59fe7fd85c23fb56200d189e")},
}


def transition_source(owner, pair):
    shape = ["cdylib", "lib"] if pair in (("iroh-relay", "1.3.0"), ("iroh-relay", "1.7.0")) else ["lib"]
    return (tuple(owner["package"][:2]) == pair and owner.get("context") == "target"
            and owner.get("kind") == shape and owner.get("crate_types") == shape
            and owner.get("target") == pair[0].replace("-", "_"))


def _library(owner, key):
    return (tuple(owner["package"]) == key and owner.get("context") == "target" and owner.get("kind") == ["lib"]
            and owner.get("crate_types") == ["lib"] and owner.get("target") == key[0].replace("-", "_"))


def _bound(dep, key, units):
    from features import _DEPENDENCY_OWNER_FIELDS
    owner = dep["unit"]
    return (dep["kind"] == ["normal"] and _library(owner, key)
            and any(all(u.get(field) == owner.get(field) for field in _DEPENDENCY_OWNER_FIELDS)
                    and u.get("sha256") == owner.get("sha256") for u in units))


_GCM = _pin("aes-gcm", "0.11.1", "7f2b8006a0c83f52b62ba44a97b58bf76fe2f70a329e588f67f89691d93d498f")
_GCM_CHILDREN = {k[0]: k for k in (
    _pin("aead", "0.6.1", "1973cfbc1a2daf9cf550e74e1f088c28e7f7d8c1e1418fb6c9dc5184b7e84c99"),
    _pin("aes", "0.9.4", "fc0fc36d7440d015b45468ba08a21e80e056ebbd014c611c6298bb7503e04bd1"),
    _pin("cipher", "0.5.2", "e8cf2a2c93cd704877c0858356ed03480ff301ee950b43f1cbe4573b088bfa6c"),
    _pin("ctr", "0.10.1", "baaca1c4b237092596f64d571e9db6ce4109c4ef9742e27590f1709594461f21"),
    _pin("ctutils", "0.4.8", "261af4dc7a06ea8a527a8717d8cbba3417530d6ea14e1edb3de6b67806be474f"),
    _pin("ghash", "0.6.0", "2eecf2d5dc9b66b732b97707a0210906b1d30523eb773193ab777c0c84b3e8d5"),
)}


_GCM_FEATURES = {key: () for key in _GCM_CHILDREN.values()}
_GCM_FEATURES[_GCM_CHILDREN["cipher"]] = ("block-buffer", "stream-wrapper")
_GCM_FEATURES[_GCM] = ("aes",)


def _replacement_metadata(fields, proto):
    from features import AuditError
    packages, nodes, features, ids = fields[1], fields[2], fields[4], fields[5]
    for key in (proto, _GCM, *_GCM_CHILDREN.values()):
        pkg = packages.get(ids.get(key), {})
        if (key not in features or ids.get(key) not in nodes
                or (pkg.get("name"), pkg.get("version")) != key[:2]):
            raise AuditError("U3 replacement metadata edges")
    gcm = ids[_GCM]
    for key, enabled in _GCM_FEATURES.items():
        if features[key] != enabled or nodes[ids[key]].get("features") != list(enabled):
            raise AuditError("U3 replacement features")
    expected = {(ids[proto], gcm): "aes_gcm"}
    expected.update({(gcm, ids[k]): alias for alias, k in _GCM_CHILDREN.items()})
    for parent in (ids[proto], gcm):
        for dep in nodes[parent].get("deps", []):
            child = dep["pkg"]
            if parent == ids[proto] and child != gcm:
                continue
            alias = expected.pop((parent, child), None)
            kinds = dep["dep_kinds"]
            if (not alias or dep.get("name") != alias or len(kinds) != 1
                    or kinds[0]["kind"] not in (None, "normal") or kinds[0].get("target") is not None):
                raise AuditError("U3 replacement metadata edges")
    if expected:
        raise AuditError("U3 replacement metadata edges")


def check_replacement(fields, units, proto):
    """Prove the candidate retarget without projecting any U1 dependencies."""
    from features import AuditError
    _replacement_metadata(fields, proto)
    libraries = [u for u in units if tuple(u["package"][:2]) == _GCM[:2]]
    if len(libraries) != 1 or not _library(libraries[0], _GCM):
        raise AuditError("U3 replacement compiler edges")
    library = libraries[0]
    if library.get("features") != ["aes"]:
        raise AuditError("U3 replacement features")
    incoming = [(u, d) for u in units if tuple(u["package"]) == proto
                for d in u.get("dependencies", []) if tuple(d["unit"]["package"][:2]) == _GCM[:2]]
    if not incoming:
        raise AuditError("incomplete U3 compiler transitions: noq-proto -> aes-gcm")
    if len(incoming) != 1:
        raise AuditError("U3 replacement compiler edges")
    parent, dep = incoming[0]
    if (not _library(parent, proto) or dep.get("alias") != "aes_gcm"
            or not _bound(dep, _GCM, libraries)):
        raise AuditError("U3 replacement compiler edges")
    remaining = _GCM_CHILDREN.copy()
    for dep in library.get("dependencies", []):
        key = remaining.pop(dep.get("alias"), None)
        if not key or not _bound(dep, key, units):
            raise AuditError("U3 replacement compiler edges")
        if dep["unit"].get("features") != list(_GCM_FEATURES[key]):
            raise AuditError("U3 replacement features")
    if remaining:
        raise AuditError("U3 replacement compiler edges")
    _check_downstream(fields, units, library)


def _check_downstream(fields, units, library):
    from baseline import GCM_CPU_TARGETS, GCM_DOWNSTREAM, GCM_DOWNSTREAM_PINS
    from features import AuditError
    packages, nodes, features, ids = fields[1], fields[2], fields[4], fields[5]
    keys = _GCM_CHILDREN.copy()
    for name, version, checksum in GCM_DOWNSTREAM_PINS:
        alias = "common" if name == "crypto-common" else name.replace("-", "_")
        keys[alias] = _pin(name, version, checksum)
    owners = {}
    for alias, key in keys.items():
        pid = ids.get(key)
        pkg = packages.get(pid, {})
        if (pid not in nodes or key not in features or (pkg.get("name"), pkg.get("version")) != key[:2]
                or any({k for k in table if k[:2] == key[:2]} != {key} for table in (features, ids))):
            raise AuditError("U3 downstream metadata edges: " + alias)
        enabled = {"common": ("rand_core",), "polyval": ("hazmat",)}.get(alias, _GCM_FEATURES.get(key, ()))
        if features[key] != enabled or nodes[pid].get("features") != list(enabled):
            raise AuditError("U3 downstream features: " + alias)
        matches = [u for u in units if tuple(u["package"][:2]) == key[:2] and u.get("context") == "target"]
        if (len(matches) != 1 or not _library(matches[0], key)
                or matches[0].get("triple") != library.get("triple")):
            raise AuditError("U3 downstream compiler edges: " + alias)
        owners[alias] = matches[0]
        if matches[0].get("features") != list(enabled):
            raise AuditError("U3 downstream features: " + alias)

    for parent, aliases in GCM_DOWNSTREAM.items():
        expected = set(aliases)
        deps = nodes[ids[keys[parent]]].get("deps")
        if deps is None or len(deps) != len(expected):
            raise AuditError("U3 downstream metadata edges: " + parent)
        for dep in deps:
            alias = dep.get("name")
            kinds = dep.get("dep_kinds")
            target = GCM_CPU_TARGETS.get(parent) if alias == "cpufeatures" else None
            if (alias not in expected or dep.get("pkg") != ids[keys[alias]] or not kinds or len(kinds) != 1
                    or kinds[0].get("kind", "") not in (None, "normal") or kinds[0].get("target") != target):
                raise AuditError("U3 downstream metadata edges: " + parent)
            expected.remove(alias)
        deps = owners[parent].get("dependencies")
        if (deps is None or len(deps) != len(aliases) or {d.get("alias") for d in deps} != set(aliases)
                or any(not _bound(d, keys[d["alias"]], [owners[d["alias"]]]) for d in deps)):
            raise AuditError("U3 downstream compiler edges: " + parent)


def check_u3_children(unit, units):
    from features import AuditError
    expected = _OUTGOING[tuple(unit["package"][:2])]
    deps = unit.get("dependencies")
    if (deps is None or len(deps) != len(expected) or {d["alias"] for d in deps} != expected.keys()
            or not all(_bound(d, expected[d["alias"]], units) for d in deps)):
        raise AuditError("unapproved U3 outgoing compiler edges: " + unit["package"][0])


def _metadata_edge(fields, parent, child, family):
    from features import AuditError
    for key in (parent, child):
        pkg = fields[1].get(fields[5].get(key), {})
        if key not in fields[4] or (pkg.get("name"), pkg.get("version")) != key[:2]:
            raise AuditError("unbound U3 " + family + " metadata edge")
    deps = fields[2][fields[5][parent]]["deps"]
    if sum(d["pkg"] == fields[5][child] and any(k["kind"] in (None, "normal") for k in d["dep_kinds"])
           for d in deps) != 1:
        raise AuditError("unbound U3 " + family + " metadata edge")


def _separate_contracts(fields, units, candidate):
    from baseline.backend_sources import U3_OLD, _NETDEV_WIN
    from features import AuditError
    for family, contract in (("Apple", _APPLE), ("HTTP", _H2_METADATA)):
        for key, pair in contract.items():
            if (fields[4].get(key) != pair[candidate] or any(
                    {k for k in table if k[:2] == key[:2]} != {key} for table in fields[4:6])):
                raise AuditError("unapproved U3 " + family + " metadata features")
    _metadata_edge(fields, _CONFIG, _SECURITY, "Apple")
    if not candidate:
        wlan = next(k for k in U3_OLD if k[0] == "objc2-core-wlan")
        _metadata_edge(fields, wlan, _SECURITY, "Apple")
        _metadata_edge(fields, _NETDEV_WIN, _OBJC, "Apple")

    # These metadata edges already exist on both sides. Only the target
    # compiler gains hyper's two externs; keep the shared child units intact.
    channel = _OUTGOING["netlink-proto", "0.13.0"]["futures_channel"]
    for parent, child in ((_HYPER_UTIL, _HYPER), (_HYPER, _H2), (_HYPER, channel)):
        _metadata_edge(fields, parent, child, "HTTP")
        alias = child[0].replace("-", "_")
        matches = [(u, d) for u in units if tuple(u["package"][:2]) == parent[:2]
                   for d in u.get("dependencies", [])
                   if d["alias"] == alias or d["unit"]["package"][0] == child[0]]
        if (len(matches) != int(candidate or parent == _HYPER_UTIL)
                or any(not _library(u, parent) or d["alias"] != alias or not _bound(d, child, units)
                       for u, d in matches)):
            raise AuditError("unbound U3 HTTP compiler edge")
    return {"h2", "futures_channel"} if candidate else set()


def retained_u3(fields, units, candidate, windows, edges):
    """Validate raw feature evidence independently; normalize only comparison copies."""
    from features import AuditError
    features = fields[4]
    strip = _separate_contracts(fields, units, candidate)
    retained_pairs = {p[:2] for p in _RETAINED}
    selected = {k for k in features if k[:2] in retained_pairs}
    if selected != _RETAINED.keys() or any(features[k] != pair[candidate] or k not in fields[5]
                                          for k, pair in _RETAINED.items()):
        raise AuditError("unapproved U3 retained metadata features")
    for key in _RETAINED:
        pid = fields[5][key]
        pkg = fields[1].get(pid, {})
        if (pkg.get("name"), pkg.get("version")) != key[:2]:
            raise AuditError("unbound U3 retained metadata identity: " + key[0])
    active = set(_COMPILER) - ({_SYS, _OLD_LINK} if windows else {_CHRONO})
    libraries, builds = {}, []
    for unit in units:
        key = _RETAINED_KEYS.get(tuple(unit["package"][:2]))
        if key is None:
            continue
        if key == _DNS and unit["kind"] == ["custom-build"]:
            if (tuple(unit["package"]) != _DNS or unit.get("target") != "build-script-build"
                    or unit.get("context") != "host" or unit.get("crate_types") != ["bin"]
                    or unit.get("dependencies") != [] or tuple(unit["features"]) != _RETAINED[_DNS][candidate]):
                raise AuditError("unapproved U3 resolver build")
            builds.append(unit)
            continue
        if (key not in active or key in libraries or not _library(unit, key)
                or tuple(unit["features"]) != _COMPILER[key][candidate]):
            raise AuditError("unapproved U3 retained compiler features: " + key[0])
        libraries[key] = unit
    if libraries.keys() != active or len(builds) != 1:
        raise AuditError("missing U3 retained compiler identity")
    # These shared owners must remain reachable independently of the
    # netwatch and relay edges being retargeted by this transition.
    for parent, alias, child in ((_RTNETLINK, "netlink_proto", _OLD_LINK), (_DNS, "lru", _CACHE)):
        if ((parent[:2], child[:2]) not in edges or parent not in features or child not in features
                or parent not in fields[5] or child not in fields[5]):
            raise AuditError("unbound U3 retained metadata edge: " + child[0])
        if windows and child == _OLD_LINK:
            continue
        incoming = [d for u in units if _library(u, parent) for d in u["dependencies"] if d["alias"] == alias]
        if len(incoming) != 1 or not _bound(incoming[0], child, units):
            raise AuditError("unbound U3 retained dependency owner: " + child[0])
    if candidate:
        required = {(_DNS[:2], _HTTP[:2]), (_HTTP[:2], _TLS[:2]), (_HTTP[:2], ("h2", "0.4.20")),
                    (("netlink-proto", "0.13.0"), _SYS[:2]), (_SYS[:2], _UTIL[:2]), (_SYS[:2], ("tokio", "1.54.1")),
                    (("netwatch", "0.19.3"), _CHRONO[:2]), (_CHRONO[:2], ("js-sys", "0.3.106")),
                    (_CHRONO[:2], ("wasm-bindgen", "0.2.129"))}
        if not required <= edges:
            raise AuditError("missing U3 retained feature metadata edge")
        drivers = [(_DNS[:2], _HTTP), (_HTTP[:2], _TLS),
                   (_HTTP[:2], _H2)]
        if windows:
            drivers.append((("netwatch", "0.19.3"), _CHRONO))
        else:
            drivers.extend([(_SYS[:2], _UTIL), (_SYS[:2], _pin("tokio", "1.54.1",
                            "b52fd3255258d26fac7264ab5a76b53c13367136dc011d3d6ad4f8ed070396a3"))])
        for parent, child in drivers:
            deps = [d for u in units if tuple(u["package"][:2]) == parent and u["kind"] == ["lib"]
                    for d in u["dependencies"] if d["alias"] == child[0].replace("-", "_")]
            if len(deps) != 1 or not _bound(deps[0], child, units):
                raise AuditError("missing U3 retained feature compiler edge: " + child[0])

    def normalize(owner):
        key = _RETAINED_KEYS.get(tuple(owner["package"][:2]))
        if key is None:
            return owner
        if (key not in active or not _library(owner, key) or owner.get("triple") != libraries[key]["triple"]
                or tuple(owner["features"]) != _COMPILER[key][candidate]
                or owner.get("sha256") != libraries[key].get("sha256")):
            raise AuditError("unapproved U3 retained dependency owner: " + key[0])
        return dict(owner, features=list(_COMPILER[key][0]))

    result = []
    for unit in units:
        form = dict(unit, features=list(_RETAINED[_DNS][0])) if unit is builds[0] else normalize(unit)
        deps = [dict(d, unit=normalize(d["unit"])) for d in unit.get("dependencies", [])
                if tuple(unit["package"]) != _HYPER or d["alias"] not in strip]
        result.append(dict(form, dependencies=deps))
    fields[4] = {**features, **{k: pair[0] for k, pair in {**_RETAINED, **_APPLE}.items()}}
    return result
