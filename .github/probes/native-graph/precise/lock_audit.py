# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reviewed U1/U2 root lock transitions: the composed retained, added and removed audit.

Split out of graph.audit_lock_delta to keep that file under the line limit; the
caller passes the parsed lock snapshots and the loaded precise-update tables."""
from __future__ import annotations


def audit_reviewed_updates(updates, before: dict, after: dict, added: set, removed: set) -> tuple:
    """Fail closed unless the delta is exactly the reviewed U1 and/or U2 transition.

    Returns (u1_active, u2_active, u1_added_keys, u1_removed_keys, u1_edge_changes,
    u2_edge_changes) for the caller's permitted-set and unchanged-identity checks."""
    U1_ADDED_PACKAGES = updates.U1_ADDED_PACKAGES
    U1_EDGE_CHANGES = updates.U1_EDGE_CHANGES
    U1_EDGE_RECORDS = updates.U1_EDGE_RECORDS
    U1_REMOVED_PACKAGES = updates.U1_REMOVED_PACKAGES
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
    if (u1_active or u2_active) and retained_changed != expected_retained:
        mode = "U1" if u1_active and not u2_active else "U2"
        raise ValueError(f"{mode} retained lock changes must match the reviewed edge set, got: {sorted(retained_changed ^ expected_retained)}")
    expected_added = (u1_added_keys if u1_active else set()) | (set(updates.U2_ADDED_PACKAGES) if u2_active else set())
    expected_removed = (u1_removed_keys if u1_active else set()) | (set(updates.U2_REMOVED_PACKAGES) if u2_active else set())
    if (u1_active or u2_active) and (added != expected_added or removed != expected_removed):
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
    return (u1_active, u2_active, u1_added_keys, u1_removed_keys, u1_edge_changes,
            u2_edge_changes)
