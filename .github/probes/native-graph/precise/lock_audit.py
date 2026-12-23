# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reviewed U1/U2 root lock transitions: the composed retained, added and removed audit.

Split out of graph.audit_lock_delta to keep that file under the line limit; the
caller passes the parsed lock snapshots and the loaded precise-update tables."""
from __future__ import annotations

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


def lock_edges(identity: tuple, package: dict, names: dict) -> dict:
    """Map the package each dependency string names in its own lock to that string.

    `names` indexes the identities of that lock by package name."""
    edges = {}
    for dependency in package.get("dependencies", []):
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
