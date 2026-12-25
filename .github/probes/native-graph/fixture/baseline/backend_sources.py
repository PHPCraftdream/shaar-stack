# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exact comparison-only identities for the owner-approved, default-off IP gate.

Fingerprints are retained by both OS proofs of CI 42894735758 and 42905449848.
Original proof bindings and digests remain unchanged; no arbitrary source drift
is normalized. Backend reversal controls independently validate the gate patch.

hickory-resolver 0.26.3 carries the target-conditional forbid(unsafe_code) of the
platform build leaf; its digests are read from the proofs of full CI run
43672795289 and keep their own version and recipe digests.
"""
OLD_RECIPE = "331d95d85eb52c0f6262e755a89e00f85fd4dc0f53c0b88938a7588b1e6b73a3"
NEW_RECIPE = "82a508bc813a93aaad2f7bbe8224dde46fed98293820ebc0a35d6cb47b34b42e"
# The control stays on the old release; the candidate carries the new one.
DEFAULT_VERSIONS = {"old": "1.3.0", "new": "1.7.0"}
SOURCES = {
    "iroh": {
        "old_archive": "885787b892b5e2507c701f132ecbd45d2bad4bbb75157a19427087c16dadb833",
        "new_archive": "1a77268a1eee8cc08d4379f5ec1fb141ed801e8d3b002cd2eaa339505dcb0359",
        "old_tree": "c8182c55a66810eed855e52543edb1d0691e6b4e2393d3025588c2da67615be6",
        "new_tree": "062359aacc3827c59ce8e197c22f379781c8bd2848f88101e62733a1e0ed0997",
        "old_manifest": "d9d5c5df6b0ee9358e9310f0d941cc58fb2bd03d9368c9c0215fff8011e831d1",
        "new_manifest": "760857b0c69a2156978a2d8388ff9a228bb7f40e3c813ac728d3df8dc7bde300",
    },
    "noq": {
        "old_archive": "b78be567e796cfa74bb9bdc4117790af2d505eb887019cf8803244353eb09d89",
        "new_archive": "89e91d0e85b20fd0d66cada5764e57c072812060005b731d4aa9513a11027753",
        "old_tree": "ea2455871fb6dda13c1d03218beea5f825105f467d753063f875635bf252afaf",
        "new_tree": "628061431ccba5d17b1fb4287c0d85a39c7a026507e339792e3e2a837217bf51",
        "old_manifest": "a49ba8ddcd1c5ad6d90a4d197f88fe97e831c0e40f50386f7a1eca51556b4975",
        "new_manifest": "48603798eec59fd01333f9c9169a25217a6d06a7ab6fc51edf847eea6100745d",
    },
    "noq-proto": {
        "old_archive": "7c1e5b6fe668491eca022f745a0a9402585626c73a7b839b3424ace15d6a9c8f",
        "new_archive": "554fa94a7dd9ef63d7b2dbf7d851466945d4ee6a0f76f512dba1f3a406d2a872",
        "old_tree": "0e7da31c77c716cd0a40386650d2fd8ba4fb86191fc00626e00d961bfebd263f",
        "new_tree": "131fc2abe7df52fef483b8cbb2c4383e34ead7b5019f118cb153f0ff0d4a002f",
        "old_manifest": "eb3d46d3486b825d9671b410de97613da59ef6c98365c89d83363e5569307dcb",
        "new_manifest": "f242f2171eec84e3021b03693669b2ba8314e0caa125b6d33a2bcece8882315e",
    },
    "hickory-resolver": {
        "version": "0.26.3",
        "archive": "3f3da5255c95d5a716857d54b5b8f4e8d67c3484d3beaaaae2ce25063b3ba981",
        "old_tree": "43bc8a184a781928828d3008196ccf16d422c5d4ee8ebdc70cc113418a247b17",
        "new_tree": "e20ad23d32bfac805e37681c094ee58454665c7cea35782f2f1d95e9525f9833",
        "old_manifest": "48a0056985f6acc707df022ce46da2e510a5b909fc5ec6cbdf842748e1523cbd",
        "new_manifest": "48a0056985f6acc707df022ce46da2e510a5b909fc5ec6cbdf842748e1523cbd",
        "old_recipe": "a1d7f5e10abd7b412822776eb6dfbb23a85399a4b6b586461e03979a512b0c55",
        "new_recipe": "6fe4847f188dd9c8ecbfe96f09ee61f8039032f401a8dee549cb047473431b97",
    },
}


# libp2p-kad is a separate, optional transition: the retained recipe on most trees, the FIND_NODE-only
# referral-filter recipe of RELAY-1b-A on others. Digests are read from the proofs of CI run 48274974198.
KAD = {
    "name": "libp2p-kad",
    "version": "0.49.0",
    "archive": "973caa45045e53f3cf1cf3d596888b82602b30640fd75485836c81aa66e7c38a",
    "manifest": "c6a505521e5668c69ef2ad4558b7c246859087809891aa327dbf360a5d26b490",
    "old_tree": "54958df9f15f1d3fa58dfc7fe467c73938ad7f016fbaa21622c5dad07d34e4f3",
    "new_tree": "08faa5d9611494538309edc21c423fb98ebfddfb82941b0d5147182bb361715b",
    "old_recipe": "dd83f6d780fcc05cabfe1fa046c5e2f14d35ecb54152b99ff35734e1d0872f53",
    "new_recipe": "ea4673411bddbe12daa04976eab42929e1d03dd8ab59bfe1033c683257eaac20",
}

# The one reviewed registry move of the serde family (1.0.229 is yanked): name -> (control, candidate) checksum.
SERDE_MOVE = {
    "serde": (
        "4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba",
        "8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9"),
    "serde_core": (
        "67dca2c9c51e58a4791a4b1ed58308b39c64224d349a935ab5039aa360942a48",
        "10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28"),
    "serde_derive": (
        "e7a5d71263a5a7d47b41f6b3f06ba276f10cc18b0931f1799f710578e2309348",
        "b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e"),
}
_SERDE_VERSIONS = ("1.0.229", "1.0.230")
_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def serde_key(name, side):
    """Stable identity of a moved package; side 0 is the control, 1 the candidate."""
    return (name, _SERDE_VERSIONS[side], _REGISTRY + ":" + SERDE_MOVE[name][side])


def serde_inputs(parsed, unitsets):
    """Comparison copies that carry the candidate serde family under its control identity.

    Package versions, feature keys and unit identities are renamed together; features
    and edges stay visible to the strict comparison. A partial or foreign move fails."""
    from features import AuditError
    control, candidate = parsed["approved_route"], parsed["candidate"]
    moved = {k for k in candidate[4] if k[0] in SERDE_MOVE and k[1] == _SERDE_VERSIONS[1]}
    if not moved:
        return parsed, unitsets
    for features, side, label in ((candidate[4], 1, "candidate"), (control[4], 0, "control")):
        if {k for k in features if k[0] in SERDE_MOVE} != {serde_key(n, side) for n in SERDE_MOVE}:
            raise AuditError("unapproved serde " + label + " identity set")
    remap = {serde_key(n, 1): serde_key(n, 0) for n in SERDE_MOVE}

    def _key(key):
        return remap.get(tuple(key), tuple(key))

    fields = list(candidate)
    fields[1] = {pid: dict(pkg, version=_SERDE_VERSIONS[0])
                 if pkg.get("name") in SERDE_MOVE and pkg.get("version") == _SERDE_VERSIONS[1] else pkg
                 for pid, pkg in candidate[1].items()}
    fields[4] = {_key(k): v for k, v in candidate[4].items()}
    units = [dict(unit, package=_key(unit["package"]),
                  dependencies=[dict(dep, unit=dict(dep["unit"], package=_key(dep["unit"]["package"])))
                                for dep in unit.get("dependencies", [])])
             for unit in unitsets["candidate"]]
    return dict(parsed, candidate=tuple(fields)), dict(unitsets, candidate=units)


def version(name, side):
    return SOURCES[name].get("version", DEFAULT_VERSIONS[side])


def archive(name, side):
    return SOURCES[name].get(side + "_archive", SOURCES[name].get("archive"))


def recipe(name, side):
    return SOURCES[name].get(side + "_recipe", OLD_RECIPE if side == "old" else NEW_RECIPE)


def key(name, side):
    source = SOURCES[name]
    return (name, version(name, side), f"path:prepared:{name}@{version(name, side)}:archive={archive(name, side)}:"
            f"tree={source[side + '_tree']}:recipe={recipe(name, side)}")


def backend_mapping(control, candidate, control_bindings, candidate_bindings):
    """Validate the entire exact transition before returning candidate->control keys."""
    from features import AuditError
    changed = any({k for k in control if k[0] == name} != {k for k in candidate if k[0] == name}
                  for name in SOURCES)
    if not changed:
        return {}
    result = {}
    for name, source in SOURCES.items():
        old, new = key(name, "old"), key(name, "new")
        if {k for k in control if k[0] == name} != {old} or {k for k in candidate if k[0] == name} != {new}:
            raise AuditError("unapproved backend source transition: " + name)
        for bindings, side in ((control_bindings, "old"), (candidate_bindings, "new")):
            matches = [b for b in bindings.values() if b.get("package") == name]
            expected = {
                "identity": "prepared", "package": name, "version": version(name, side),
                "archive_sha256": archive(name, side), "tree_sha256": source[side + "_tree"],
                "manifest_sha256": source[side + "_manifest"],
                "recipe_sha256": recipe(name, side),
            }
            if len(matches) != 1 or any(matches[0].get(k) != v for k, v in expected.items()):
                raise AuditError("unapproved backend source binding: " + name)
        if "shaar-native-gate" in candidate[new]:
            raise AuditError("native test gate is enabled in the normal comparison")
        result[new] = old
    return result


def kad_key(side):
    return (KAD["name"], KAD["version"], f"path:prepared:{KAD['name']}@{KAD['version']}:archive={KAD['archive']}:"
            f"tree={KAD[side + '_tree']}:recipe={KAD[side + '_recipe']}")


def kad_binding(side):
    return {"identity": "prepared", "package": KAD["name"], "version": KAD["version"],
            "archive_sha256": KAD["archive"], "tree_sha256": KAD[side + "_tree"],
            "manifest_sha256": KAD["manifest"], "recipe_sha256": KAD[side + "_recipe"]}


def kad_mapping(control, candidate, control_bindings, candidate_bindings):
    """Admit libp2p-kad unchanged or as the one exact old->new prepared-source transition."""
    from features import AuditError
    name = KAD["name"]
    have_control = {k for k in control if k[0] == name}
    have_candidate = {k for k in candidate if k[0] == name}
    if not have_control and not have_candidate:
        return {}
    old, new = kad_key("old"), kad_key("new")
    if have_control != {old} or have_candidate not in ({old}, {new}):
        raise AuditError("unapproved libp2p-kad source transition")
    moved = have_candidate == {new}
    for bindings, side in ((control_bindings, "old"), (candidate_bindings, "new" if moved else "old")):
        matches = [b for b in bindings.values() if b.get("package") == name]
        if len(matches) != 1 or any(matches[0].get(k) != v for k, v in kad_binding(side).items()):
            raise AuditError("unapproved libp2p-kad source binding")
    return {new: old} if moved else {}


def comparison_mapping(control, candidate, control_bindings, candidate_bindings):
    """Candidate->control keys of the backend transition plus the optional libp2p-kad transition."""
    result = backend_mapping(control, candidate, control_bindings, candidate_bindings)
    result.update(kad_mapping(control, candidate, control_bindings, candidate_bindings))
    return result

def comparison_inputs(parsed, unitsets):
    """Return comparison copies; never rewrite retained bindings or proof digests."""
    parsed, unitsets = serde_inputs(parsed, unitsets)
    control, candidate = parsed["approved_route"], parsed["candidate"]
    mapping = comparison_mapping(control[4], candidate[4], control[6], candidate[6])
    if not mapping:
        return parsed, unitsets
    fields = list(candidate)
    fields[4] = {mapping.get(k, k): v for k, v in candidate[4].items()}
    units = []
    for unit in unitsets["candidate"]:
        form = dict(unit, package=mapping.get(tuple(unit["package"]), tuple(unit["package"])))
        form["dependencies"] = [
            dict(dep, unit=dict(dep["unit"], package=mapping.get(
                tuple(dep["unit"]["package"]), tuple(dep["unit"]["package"]))))
            for dep in unit.get("dependencies", [])]
        units.append(form)
    return dict(parsed, candidate=tuple(fields)), dict(unitsets, candidate=units)
