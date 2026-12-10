# SPDX-License-Identifier: MIT OR Apache-2.0
"""Identities, edge deltas and edge admissions of the reviewed U1 lock transition (task #530).

Everything derives from the precise-update tables; nothing outside those exact
declarations is admitted."""
from precise.updates import (U1_ADDED_PACKAGES, U1_EDGE_CHANGES, U1_EDGE_RETARGETS,
                             U1_REMOVED_PACKAGES)

# Task #530 U1: the reviewed root lock transition, re-bound at metadata and unit
# level. Identities, edges and checksums come only from the precise-update
# tables; the guards below admit nothing outside those exact declarations.
U1_ADDED_KEYS = frozenset((name, version) for name, version, _ in U1_ADDED_PACKAGES)
U1_REMOVED_KEYS = frozenset((name, version) for name, version, _ in U1_REMOVED_PACKAGES)
_U1_ADDED_BY_KEY = {key[:2]: record for key, record in U1_ADDED_PACKAGES.items()}
_U1_REMOVED_BY_KEY = {key[:2]: record for key, record in U1_REMOVED_PACKAGES.items()}

# Task #534: the Cargo.lock delta proves libp2p-noise 0.47.0 unchanged while its
# snow resolver bumps 0.10.0 -> 0.10.2. The exact incoming edge pair is admitted
# only as a matched old/new transition in check_edges; Cargo.lock carries no
# feature data, so no feature facts are admitted for these edges.
U1_NOISE = ("libp2p-noise", "0.47.0")
U1_NOISE_EDGE_OLD = (U1_NOISE, ("snow", "0.10.0"))
U1_NOISE_EDGE_NEW = (U1_NOISE, ("snow", "0.10.2"))


def _u1_specs(deps):
    return tuple((dep.partition(" ")[0], dep.partition(" ")[2] or None) for dep in deps)


# Only the DELTA of a retained owner is admitted: its whole dependency list would
# excuse every unrelated edge of that owner.
_U1_OLD_SPECS = {key[:2]: tuple(spec for spec in _u1_specs(old) if spec not in _u1_specs(new))
                 for key, (old, new) in U1_EDGE_CHANGES.items()}
_U1_NEW_SPECS = {key[:2]: tuple(spec for spec in _u1_specs(new) if spec not in _u1_specs(old))
                 for key, (old, new) in U1_EDGE_CHANGES.items()}


def _u1_spec_matches(spec, target):
    """A versionless lock dependency matches by name; a pinned spec needs the exact version."""
    name, version = spec
    return name == target[0] and (version is None or version == target[1])


def _u1_owner_edge(source, target, specs):
    return specs is not None and any(_u1_spec_matches(spec, target) for spec in specs)


def _u1_record_edge(source, target, records):
    record = records.get(source)
    if record is None or record["dependencies"] is None:
        return False
    return _u1_owner_edge(source, target, _u1_specs(record["dependencies"]))


def _u1_edge_added(edge):
    """Admit only an added package's declared dependency or a retained owner's exact new spec."""
    source, target = edge
    if _u1_owner_edge(source, target, _U1_NEW_SPECS.get(source)):
        return True
    if U1_EDGE_RETARGETS.get(source, (None, None))[1] == target:
        return True
    return _u1_record_edge(source, target, _U1_ADDED_BY_KEY)


def _u1_edge_removed(edge):
    """Admit only a removed package's declared dependency or a retained owner's exact old spec."""
    source, target = edge
    if _u1_owner_edge(source, target, _U1_OLD_SPECS.get(source)):
        return True
    if U1_EDGE_RETARGETS.get(source, (None, None))[0] == target:
        return True
    return _u1_record_edge(source, target, _U1_REMOVED_BY_KEY)


def _u1_name_edge_added(source, target):
    """Exact-record admission that resolves a replaced source version by name."""
    if _u1_edge_added((source, target)):
        return True
    return any(_u1_record_edge((source[0], version), target, _U1_ADDED_BY_KEY)
               for version in {key[1] for key in U1_ADDED_KEYS if key[0] == source[0]})
