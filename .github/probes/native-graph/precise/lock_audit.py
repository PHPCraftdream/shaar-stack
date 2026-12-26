# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reviewed U1/U2 and U3 root lock transitions.

Split out of graph.audit_lock_delta to keep that file under the line limit; the
caller passes the parsed lock snapshots and the loaded precise-update tables."""
from __future__ import annotations

import hashlib

# U3 is a separate, complete transition from the parent of the 1.7 lock change.
# Commit both raw files, including ordered arrays, checksums and non-package fields.
# Do not derive either commitment from the inputs being audited.
U3_BASE = "5795cc8b5173e0dd7c75bd6a06f5a1575dab73a4"
U3_BEFORE = "1ae36b50bf95dfd4f65415dd5020604d48bb1be4dedf7c507d7fe635c68fabbf"
U3_AFTER = "85e9bdf69d26cbdc9d47570c811726f66efe173569d4a6a2864a7a52844fb39b"
U3_PATHS = {"iroh", "iroh-dns", "noq", "noq-proto", "simple-dns", "n0-mainline"}
U3_FAMILY = {"iroh", "iroh-base", "iroh-dns", "iroh-relay", "noq", "noq-proto", "noq-udp"}
U3_REMOVED = {(name, "1.3.0") for name in U3_FAMILY} | {
    ("aes", "0.8.4"), ("aes-gcm", "0.10.3"), ("ctr", "0.9.2"), ("ghash", "0.5.1"),
    ("n0-dns-resolver", "0.1.0"), ("n0-watcher", "1.0.0"), ("netdev", "0.45.1"),
    ("netdev", "0.46.3"), ("netlink-packet-route", "0.31.0"), ("netwatch", "0.19.3"),
    ("objc2-core-wlan", "0.3.2"), ("objc2-security-foundation", "0.3.2"),
    ("polyval", "0.6.2"), ("simple-dns", "0.12.0"), ("sorted-index-buffer", "0.2.1"),
}
U3_ADDED = {(name, "1.7.0") for name in U3_FAMILY} | {
    ("lru", "0.19.2"), ("n0-dns-resolver", "0.1.2"), ("n0-watcher", "1.0.1"),
    ("netdev", "0.48.1"), ("netlink-proto", "0.13.0"), ("netwatch", "0.20.3"),
    ("simple-dns", "0.13.1"), ("slotmap", "1.1.1"),
}
# Each old entry must occur exactly once. Replace in place, never sort or
# deduplicate dependencies. The syn retarget reverses the root U2 change.
U3_EDITS = {
    ("aes-gcm", "0.11.1"): {"aes 0.9.4": ("aes",), "ctr 0.10.1": ("ctr",),
                            "ghash 0.6.0": ("ghash",)},
    ("chrono", "0.4.45"): {"iana-time-zone": ("iana-time-zone", "js-sys"),
                           "serde": ("serde", "wasm-bindgen")},
    ("data-encoding-macro-internal", "0.1.19"): {"syn 2.0.119": ("syn 3.0.9",)},
    ("ghash", "0.6.0"): {"polyval 0.7.3": ("polyval",)},
    ("if-watch", "3.2.2"): {"netlink-proto": ("netlink-proto 0.12.2",)},
    ("n0-mainline", "0.7.0"): {"lru": ("lru 0.18.5",)},
    ("netlink-sys", "0.9.0"): {"bytes": ("bytes", "futures-util"), "log": ("log", "tokio")},
    ("objc2-foundation", "0.3.2"): {"libc": ()},
    ("reqwest", "0.13.5"): {"futures-util": ("futures-util", "h2")},
    ("rtnetlink", "0.20.0"): {"netlink-proto": ("netlink-proto 0.12.2",)},
    ("snow", "0.10.2"): {"aes-gcm 0.11.1": ("aes-gcm",)},
}


def is_u3_delta(added, removed):
    # A same-version DNS registry-to-path switch belongs to the legacy audit.
    return any(name in U3_FAMILY - {"iroh-dns"} for name, _, _ in added | removed)


def audit_u3_root(before_bytes, after_bytes, before, after, registry):
    def key(name, version):
        return name, version, "path" if name in U3_PATHS else registry

    if hashlib.sha256(before_bytes).hexdigest() != U3_BEFORE:
        raise ValueError("U3 historical root lock mismatch")
    added, removed = after.keys() - before.keys(), before.keys() - after.keys()
    if (added != {key(*pair) for pair in U3_ADDED}
            or removed != {key(*pair) for pair in U3_REMOVED}):
        raise ValueError("U3 root lock identity delta mismatch")
    changed = {k for k in before.keys() & after.keys() if before[k] != after[k]}
    if changed != {key(*pair) for pair in U3_EDITS}:
        raise ValueError("U3 retained root lock changes mismatch")
    for pair, edits in U3_EDITS.items():
        owner = key(*pair)
        deps = before[owner]["dependencies"]
        if any(deps.count(dep) != 1 for dep in edits):
            raise ValueError(f"U3 historical edge mismatch: {owner}")
        expected = [target for dep in deps for target in edits.get(dep, (dep,))]
        if after[owner] != dict(before[owner], dependencies=expected):
            raise ValueError(f"U3 retained record mismatch: {owner}")
    for owner, record in pq_s1_lock_records(registry).items():
        if after.get(owner) != record:
            raise ValueError(f"U3 retained PQ-S1 record mismatch: {owner}")
    if hashlib.sha256(after_bytes).hexdigest() != U3_AFTER:
        raise ValueError("U3 candidate root lock mismatch")
    # Resolve each spelling against its own complete snapshot only after both
    # commitments hold. A spelling-only change must not silently retarget.
    edges = []
    for packages in (before, after):
        names = {}
        for identity in packages:
            names.setdefault(identity[0], []).append(identity)
        edges.append({owner: lock_edges(owner, packages[owner]["dependencies"], names)
                      for owner in changed})
    # All other edited owners must preserve every resolved target.
    target_changes = {
        "chrono": (set(), {("js-sys", "0.3.106"), ("wasm-bindgen", "0.2.129")}),
        "data-encoding-macro-internal": ({("syn", "2.0.119")}, {("syn", "3.0.9")}),
        "n0-mainline": ({("noq-udp", "1.3.0")}, {("noq-udp", "1.7.0")}),
        "netlink-sys": (set(), {("futures-util", "0.3.34"), ("tokio", "1.54.1")}),
        "objc2-foundation": ({("libc", "0.2.191")}, set()),
        "reqwest": (set(), {("h2", "0.4.20")}),
    }
    for owner in changed:
        old, new = edges[0][owner].keys(), edges[1][owner].keys()
        drops, gains = target_changes.get(owner[0], ((), ()))
        if (old - new != {key(*pair) for pair in drops}
                or new - old != {key(*pair) for pair in gains}):
            raise ValueError(f"U3 normalized edge mismatch: {owner}")
    return {"added": sorted(added), "removed": sorted(removed), "source_changed": []}


# PQ-S1 (task #548) retained pin table: the hybrid-exchange route
# shaar -> rustls -> aws-lc-rs -> aws-lc-sys is bound to the exact reviewed root
# Cargo.lock identities. Checksums and dependency arrays are copied by hand from
# the reviewed lock bytes; the risk closed here is a registry re-upload that keeps
# name and version but changes the bytes. The records mirror the precise-update
# _lock_record shape; this file is loaded by path, so it cannot import that helper.
PQ_S1_RETAINED = (
    ("aws-lc-rs", "1.18.2",
     "faac5829c2b74c28f830747e7818ccfb684261b5f48a1118b1e2a13d36dfab13",
     ("aws-lc-sys", "zeroize")),
    ("aws-lc-sys", "0.46.0",
     "f1622d8446a2d4b2ce0c7eefc73dd43a99779028d5ee5c2dd8073a658ba8a2bc",
     ("cc", "cmake", "dunce", "fs_extra", "pkg-config")),
    ("rustls", "0.23.46",
     "48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf",
     ("aws-lc-rs", "log", "once_cell", "ring", "rustls-pki-types",
      "rustls-webpki", "subtle", "zeroize")),
)


def pq_s1_lock_records(registry: str) -> dict:
    """The pins as exact lock records, keyed by the parsed lock identity."""
    return {(name, version, registry):
            {"name": name, "version": version, "source": registry,
             "checksum": checksum, "dependencies": list(deps)}
            for name, version, checksum, deps in PQ_S1_RETAINED}


def lock_edges(identity: tuple, dependencies, names: dict) -> dict:
    """Map the package each dependency string names in its own lock to that string.

    `names` indexes the identities of that lock by package name."""
    edges = {}
    for dependency in sorted(dependencies):
        fields = dependency.split()
        found = [key for key in names.get(fields[0] if fields else "", ())
                 if (len(fields) < 2 or key[1] == fields[1])
                 and (len(fields) < 3 or key[2] == " ".join(fields[2:]).strip("()"))]
        if len(found) != 1 or found[0] in edges:
            raise ValueError(f"lock edge not uniquely identified: {identity}: {dependency}")
        edges[found[0]] = dependency
    return edges


def audit_reviewed_updates(updates, before: dict, after: dict, added: set, removed: set) -> tuple:
    """Fail closed unless the delta is exactly the reviewed U1 and/or U2 transition.

    Returns (u1_active, u2_active, u1_added_keys, u1_removed_keys,
    u1_edge_changes, u2_edge_changes, ktav_active, ktav_added_keys,
    ktav_removed_keys) for permitted-set and unchanged-identity checks."""
    U1_ADDED_PACKAGES = updates.U1_ADDED_PACKAGES
    U1_EDGE_CHANGES = updates.U1_EDGE_CHANGES
    U1_EDGE_RECORDS = updates.U1_EDGE_RECORDS
    U1_REMOVED_PACKAGES = updates.U1_REMOVED_PACKAGES
    ktav_old = ("ktav", "0.8.1", updates.graph.REGISTRY)
    ktav_new = ("ktav", "0.9.0", updates.graph.REGISTRY)
    ktav_active = bool((added | removed) & {ktav_old, ktav_new})
    ktav_removed = {ktav_old} if ktav_active else set()
    ktav_added = {ktav_new} if ktav_active else set()
    ktav_dependencies = ["bumpalo", "compact_str", "indexmap", "itoa", "memchr",
                         "rustc-hash", "ryu", "serde"]
    ktav_old_checksum = "7140dfe2fa6c320e74768cd6a637828c2d26f81746254f4fcd805f3993bd3fd5"
    ktav_new_checksum = "5ed1219a040fa93ca1071085fd6660c94912fa911de7125ae01e2a1ca8f51257"
    if ktav_active:
        if before.get(ktav_old, {}).get("checksum") != ktav_old_checksum:
            raise ValueError("ktav removed lock identity checksum mismatch")
        if after.get(ktav_new, {}).get("checksum") != ktav_new_checksum:
            raise ValueError("ktav added lock identity checksum mismatch")
        if (before[ktav_old].get("dependencies") != ktav_dependencies
                or after[ktav_new].get("dependencies") != ktav_dependencies):
            raise ValueError("ktav transition dependency array mismatch")
        expected_old = {"name": "ktav", "version": "0.8.1", "source": updates.graph.REGISTRY,
                        "checksum": ktav_old_checksum,
                        "dependencies": ktav_dependencies}
        expected_new = {"name": "ktav", "version": "0.9.0", "source": updates.graph.REGISTRY,
                        "checksum": ktav_new_checksum,
                        "dependencies": ktav_dependencies}
        if before[ktav_old] != expected_old or after[ktav_new] != expected_new:
            raise ValueError("ktav transition lock package fields mismatch")
    u1_removed_keys = set(U1_REMOVED_PACKAGES)
    u1_added_keys = set(U1_ADDED_PACKAGES)
    u1_edge_changes = {key: (list(old_dependencies), list(new_dependencies))
                       for key, (old_dependencies, new_dependencies) in U1_EDGE_CHANGES.items()}
    u1_active = bool((added | removed) & (u1_added_keys | u1_removed_keys))
    u2_edge_changes = {key: (list(old_dependencies), list(new_dependencies))
                       for key, (old_dependencies, new_dependencies) in updates.U2_EDGE_CHANGES.items()}
    u2_active = bool((added | removed) & (set(updates.U2_ADDED_PACKAGES) | set(updates.U2_REMOVED_PACKAGES)))
    if u2_active:
        # Every reviewed retained identity must exist on both sides (U1 adds rustix itself).
        for key in updates.U2_EDGE_CHANGES:
            if key not in after or (key not in before and not (u1_active and key in u1_added_keys)):
                raise ValueError(f"U2 reviewed retained identity missing from the lock: {key}")
    # Sequential composition: U1 moves before -> intermediate, U2 intermediate -> final.
    composed_edges = {}
    for key in set(u1_edge_changes) | set(u2_edge_changes) | u1_added_keys:
        u1_stage = False
        if u1_active and key in u1_edge_changes:
            start = list(u1_edge_changes[key][0])
            intermediate = list(u1_edge_changes[key][1])
            u1_stage = True
        elif u1_active and key in u1_added_keys:
            # U1 introduces the identity, so there is no before record to pin.
            start = None
            intermediate = list(U1_ADDED_PACKAGES[key].get("dependencies", []))
            u1_stage = True
        else:
            start = list(u2_edge_changes[key][0]) if key in u2_edge_changes else None
            intermediate = start
        end = intermediate
        if u2_active and key in u2_edge_changes:
            # Only a U1-produced intermediate is an independent claim about the
            # lock state U2 starts from; it must equal the reviewed U2 before.
            if u1_stage and intermediate != list(u2_edge_changes[key][0]):
                raise ValueError(f"U2 intermediate lock dependencies mismatch: {key}")
            end = list(u2_edge_changes[key][1])
        composed_edges[key] = (start, end)
    active_edge_keys = (set(u1_edge_changes) if u1_active else set()) | (set(u2_edge_changes) if u2_active else set())
    expected_retained = {key for key, (start, end) in composed_edges.items() if start != end and key in active_edge_keys and key in before and key in after}
    retained_changed = {key for key in set(before) & set(after) if before[key] != after[key]}
    # The shaar-platform record's dependency list gained exactly one retained
    # direct edge (libc). Accept only that exact transition alongside U1/U2/ktav.
    platform_key = ("shaar-platform", "0.1.0", "path")
    libc_key = ("libc", "0.2.191", updates.graph.REGISTRY)
    if (platform_key in retained_changed
            and {k for k in before if k[0] == "libc"} == {k for k in after if k[0] == "libc"} == {libc_key}
            and platform_key in before and platform_key in after
            and before[platform_key].get("dependencies") == ["windows-sys 0.61.2"]
            and after[platform_key].get("dependencies") == ["libc", "windows-sys 0.61.2"]
            and {k: v for k, v in before[platform_key].items() if k != "dependencies"}
            == {k: v for k, v in after[platform_key].items() if k != "dependencies"}):
        expected_retained = expected_retained | {platform_key}
    if (u1_active or u2_active or ktav_active) and retained_changed != expected_retained:
        mode = "U1" if u1_active and not u2_active else "U2" if u2_active else "ktav"
        raise ValueError(f"{mode} retained lock changes must match the reviewed edge set, got: {sorted(retained_changed ^ expected_retained)}")
    expected_added = (u1_added_keys if u1_active else set()) | (set(updates.U2_ADDED_PACKAGES) if u2_active else set()) | ktav_added
    expected_removed = (u1_removed_keys if u1_active else set()) | (set(updates.U2_REMOVED_PACKAGES) if u2_active else set()) | ktav_removed
    if (u1_active or u2_active or ktav_active) and (added != expected_added or removed != expected_removed):
        raise ValueError("lock delta must add exactly the reviewed set and must remove exactly the reviewed set, got: "
                         f"added {sorted(added ^ expected_added)} removed {sorted(removed ^ expected_removed)}")
    for label, added_table, removed_table, active in (
            ("U1", U1_ADDED_PACKAGES, U1_REMOVED_PACKAGES, u1_active),
            ("U2", updates.U2_ADDED_PACKAGES, updates.U2_REMOVED_PACKAGES, u2_active)):
        if not active:
            continue
        for key, expected in added_table.items():
            final = composed_edges[key][1] if key in composed_edges else None
            if "dependencies" in expected and final is not None:
                expected = dict(expected, dependencies=final)
            if after[key] != expected:
                raise ValueError(f"{label} added lock package fields mismatch: {key}")
        for key, expected in removed_table.items():
            if before[key] != expected:
                raise ValueError(f"{label} removed lock identity mismatch before removal: {key}")
    if u1_active:
        for key, (before_commit, after_commit) in U1_EDGE_RECORDS.items():
            if u2_active and key in u2_edge_changes:
                after_commit = dict(before_commit, dependencies=composed_edges[key][1])
            if before[key] != before_commit or after[key] != after_commit:
                raise ValueError(f"U1 retained lock record commitment mismatch: {key}")
        for key, (old_dependencies, new_dependencies) in u1_edge_changes.items():
            if u2_active and key in u2_edge_changes:
                continue
            old_record, new_record = before[key], after[key]
            if (old_record.get("dependencies") != old_dependencies
                    or new_record.get("dependencies") != new_dependencies):
                raise ValueError(f"U1 reviewed dependency-edge change mismatch: {key}")
            for field in set(old_record) | set(new_record):
                if field != "dependencies" and old_record.get(field) != new_record.get(field):
                    raise ValueError(f"U1 retained lock fields changed beyond dependency "
                                     f"edges: {key}: {field}")
    if u2_active:
        for key in active_edge_keys & set(u2_edge_changes):
            if key not in before or key not in after:
                continue
            start, end = composed_edges[key]
            old_record, new_record = before[key], after[key]
            if (old_record.get("dependencies") != start
                    or new_record.get("dependencies") != end):
                raise ValueError(f"U2 reviewed dependency-edge change mismatch: {key}")
            if key not in updates.U2_EDGE_RECORDS or (u1_active and key in u1_edge_changes):
                if ({k: v for k, v in old_record.items() if k != "dependencies"}
                        != {k: v for k, v in new_record.items() if k != "dependencies"}):
                    raise ValueError("U2 retained lock fields changed beyond dependency "
                                     f"edges: {key}")
            elif (old_record, new_record) != updates.U2_EDGE_RECORDS[key]:
                raise ValueError(f"U2 retained lock record commitment mismatch: {key}")
    # PQ-S1 (task #548): a pinned identity present in the after lock must carry its
    # reviewed checksum; absence from a snapshot is not an error, and an unchanged
    # lock passes because both sides carry the pinned checksums.
    for key, pinned in pq_s1_lock_records(updates.graph.REGISTRY).items():
        if key in after and after[key].get("checksum") != pinned["checksum"]:
            raise ValueError("retained PQ-S1 pinned lock checksum mismatch: "
                             f"{key[0]}@{key[1]}")
    return (u1_active, u2_active, u1_added_keys, u1_removed_keys, u1_edge_changes,
            u2_edge_changes, ktav_active, ktav_added, ktav_removed)
