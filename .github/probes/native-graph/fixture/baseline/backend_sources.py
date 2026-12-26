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
NEW_RECIPE = "e633370e2166107d3a78475eb89c8dd6e35d201b76187b4948c1979b92074bc1"
# The control stays on the old release; the candidate carries the new one.
DEFAULT_VERSIONS = {"old": "1.3.0", "new": "1.7.0"}
SOURCES = {
    "iroh": {
        "old_archive": "885787b892b5e2507c701f132ecbd45d2bad4bbb75157a19427087c16dadb833",
        "new_archive": "1a77268a1eee8cc08d4379f5ec1fb141ed801e8d3b002cd2eaa339505dcb0359",
        "old_tree": "c8182c55a66810eed855e52543edb1d0691e6b4e2393d3025588c2da67615be6",
        "new_tree": "9317570c3cb3a08b3461c3a54850946ac81caba0dd76eb82712e975f67b1a8ec",
        "old_manifest": "d9d5c5df6b0ee9358e9310f0d941cc58fb2bd03d9368c9c0215fff8011e831d1",
        "new_manifest": "760857b0c69a2156978a2d8388ff9a228bb7f40e3c813ac728d3df8dc7bde300",
    },
    "noq": {
        "old_archive": "b78be567e796cfa74bb9bdc4117790af2d505eb887019cf8803244353eb09d89",
        "new_archive": "89e91d0e85b20fd0d66cada5764e57c072812060005b731d4aa9513a11027753",
        "old_tree": "ea2455871fb6dda13c1d03218beea5f825105f467d753063f875635bf252afaf",
        "new_tree": "61d088be6d26301aca7a00bb1e518aed027111a612fdc9d2af14f35ac92f5e7a",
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
    fields[5] = {_key(k): pid for k, pid in candidate[5].items()}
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


def backend_binding(name, side):
    source = SOURCES[name]
    return {"identity": "prepared", "package": name, "version": version(name, side),
            "archive_sha256": archive(name, side), "tree_sha256": source[side + "_tree"],
            "manifest_sha256": source[side + "_manifest"], "recipe_sha256": recipe(name, side)}


def backend_mapping(control, candidate, control_bindings, candidate_bindings):
    """Validate the entire exact transition before returning candidate->control keys."""
    from features import AuditError
    changed = any({k for k in control if k[0] == name} != {k for k in candidate if k[0] == name}
                  for name in SOURCES)
    if not changed:
        return {}
    result = {}
    for name in SOURCES:
        old, new = key(name, "old"), key(name, "new")
        if {k for k in control if k[0] == name} != {old} or {k for k in candidate if k[0] == name} != {new}:
            raise AuditError("unapproved backend source transition: " + name)
        for bindings, side in ((control_bindings, "old"), (candidate_bindings, "new")):
            matches = [b for b in bindings.values() if b.get("package") == name]
            expected = backend_binding(name, side)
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

# All-platform metadata pairs netdev with 0.46.3. Compiler owners are target-specific.
def _registry(name, version, checksum):
    return name, version, _REGISTRY + ":" + checksum


U3_PAIRS = {
    _registry(name, new, after): _registry(name, old, before)
    for name, old, new, before, after in (
        ("iroh-base", "1.3.0", "1.7.0",
         "6ae9092be76c9f5429776ab3394f5a5a78dc19dc2524267e884a5b9781546c3f",
         "ab0fb09314c5b9f360363d7442fd8c0369e77f47bd47e8db9351e2cfd81a079e"),
        ("iroh-relay", "1.3.0", "1.7.0",
         "ee116a8233f84980574bb8d11e4517503080cd2c3605bafca04ee9c35d708bd9",
         "36c6094088fb626a7019c419a4fff6ee53d99aeab06146d3df173ec2c5e962aa"),
        ("noq-udp", "1.3.0", "1.7.0",
         "4dc50afea61aff926e150a36c31f06094608848e114a3fe667d76ec233163b1c",
         "644078bb3d5ba45fcc5319a86bef2edcfbfd513affa0ac0a4d81a0d7a9079684"),
        ("n0-dns-resolver", "0.1.0", "0.1.2",
         "535c99c9a786bee714155d2ee4fc2477405c2c43536e1bc6a51de09a0d1448f7",
         "bab01a5201f728edcdbd7cd33120f0e71367d34025074396b836f8a76080c33a"),
        ("n0-watcher", "1.0.0", "1.0.1",
         "bbc618745ad0b7414b149d0517ad8b5573b2fb4d4e2717add3d2446ce1fdd826",
         "64bf1ecb076a87e0e3f5edcf726e7d29e788c273bb0161ba30666b53f085906c"),
        ("netdev", "0.46.3", "0.48.1",
         "c3c52c2584961c68f5a6e3356797344061f818c93b8acc9cd6d7e284795e563e",
         "f5d2d03a8549713c9017d647eeb25c7e472c3fdb5ee35da3c2060c1b604b8ae8"),
        ("netwatch", "0.19.3", "0.20.3",
         "39da9cad5f23aa43401f09497d3b280e51b5feba115d9ffbf38ca35d6ff95e96",
         "e3e277344dc7e07c1e91ed254bf5cbc944feb2ab523caa9a7067de21ac6a0c18"),
    )
}
U3_NEW = {
    _registry("lru", "0.19.2", "d4e2a1b977b42ee8b53a2a4adbd1183431c493f1d1960b7ccd893e2f0b9407ba"),
    _registry("slotmap", "1.1.1", "bdd58c3c93c3d278ca835519292445cb4b0d4dc59ccfdf7ceadaab3f8aeb4038"),
    _registry("netlink-proto", "0.13.0", "97e03ae6247c6cdb499e8f14e98c72b83954d85822b687056e3a21150b438f2b"),
}
# Both OS metadata captures agree. Compiler units must independently match.
U3_FEATURES = {
    ("lru", "0.19.2"): ("default", "hashbrown"),
    ("netlink-proto", "0.13.0"): ("default", "tokio_socket"),
    ("slotmap", "1.1.1"): ("default", "std"),
}
_WINDOWS = "x86_64-pc-windows-msvc"
_LINUX = "x86_64-unknown-linux-gnu"
_NETDEV_WIN = _registry("netdev", "0.45.1", "096c44b66a9b09b99b4dd36b1c295ff3a492039ccecaf55466bd6ddcdba59968")
_NETDEV_NEW = _registry("netdev", "0.48.1", "f5d2d03a8549713c9017d647eeb25c7e472c3fdb5ee35da3c2060c1b604b8ae8")
_NETDEV_LINUX = _registry("netdev", "0.46.3", "c3c52c2584961c68f5a6e3356797344061f818c93b8acc9cd6d7e284795e563e")
_FOUNDATION = _registry("objc2-foundation", "0.3.2", "e3e0adef53c21f888deb4fa59fc59f7eb17404926ee8a6f59f5df0fd7f9f3272")
U3_OLD = {
    _NETDEV_WIN, _FOUNDATION,
    _registry("netlink-packet-route", "0.31.0", "e2288fcb784eb3defd5fb16f4c4160d5f477de192eac730f43e1d11c24d9a007"),
    _registry("objc2-core-wlan", "0.3.2", "c71e34919aba0d701380d911702455038a8a3587467fe0141d6a71501e7ffe48"),
    _registry("objc2-security-foundation", "0.3.2", "ef76382e9cedd18123099f17638715cc3d81dba3637d4c0d39ab69df2ef345a5"),
    _registry("sorted-index-buffer", "0.2.1", "ea06cc588e43c632923a55450401b8f25e628131571d4e1baea1bdfdb2b5ed06"),
}


def _u3_keys():
    from precise.updates import U1_EDGE_CHECKSUMS
    pairs = {("aes", "0.8.4"), ("aes-gcm", "0.10.3"), ("ctr", "0.9.2"),
             ("ghash", "0.5.1"), ("polyval", "0.6.2")}
    # Direct lookup: a missing U1 commitment must not shrink the U3 removal set.
    return U3_OLD | {_registry(n, v, U1_EDGE_CHECKSUMS[n, v, _REGISTRY]) for n, v in pairs}


def _u3_mapping(control, candidate, mapping):
    from features import AuditError
    old, new = _u3_keys() | set(U3_PAIRS.values()), U3_NEW | set(U3_PAIRS)
    names = {k[0] for k in U3_PAIRS} | {_FOUNDATION[0]}
    identities = {k[:2] for k in old | new}

    def selected(features):
        return {k for k in features if k[0] in names or k[:2] in identities}
    before, after = selected(control), selected(candidate)
    if before == after and key("iroh", "new") not in mapping:
        return False
    if key("iroh", "new") not in mapping or before != old or after != new:
        raise AuditError("unapproved U3 registry transition")
    mapping.update(U3_PAIRS)
    return True


DNS_NAMES = ("iroh-dns", "simple-dns")


def dns_key(binding):
    name, release = binding["package"], binding["version"]
    return (name, release, f"path:prepared:{name}@{release}:archive={binding['archive_sha256']}:"
            f"tree={binding['tree_sha256']}:recipe={binding['recipe_sha256']}")


def _dns_mapping(parsed, unitsets):
    from baseline import dns_binding
    from features import AuditError
    import subprocess
    keys = {}
    for role, side in (("approved_route", "old"), ("candidate", "new")):
        fields = parsed[role]
        keys[side] = {}
        for name in DNS_NAMES:
            try:
                expected = dns_binding(name, side)
            except (OSError, ValueError, subprocess.CalledProcessError) as error:
                raise AuditError("cannot verify U3 DNS inputs: " + name) from error
            identity = dns_key(expected)
            pid = fields[5].get(identity)
            records = [i for i, pkg in fields[1].items() if pkg.get("name") == name]
            bindings = [i for i, item in fields[6].items() if item.get("package") == name]
            if (pid is None or records != [pid] or bindings != [pid]
                    or fields[1][pid].get("version") != identity[1] or fields[1][pid].get("source") is not None
                    or {k for k in fields[4] if k[0] == name} != {identity}
                    or {k for k in fields[5] if k[0] == name} != {identity}
                    or any(fields[6][pid].get(k) != v for k, v in expected.items())):
                raise AuditError("unapproved U3 DNS metadata or binding: " + name)
            keys[side][name] = identity
        compiled = set()
        for unit in unitsets[role]:
            compiled.add(tuple(unit["package"]))
            for owner in [unit] + [dep["unit"] for dep in unit.get("dependencies", [])]:
                package = tuple(owner["package"])
                if package[0] in DNS_NAMES and package != keys[side][package[0]]:
                    raise AuditError("unapproved U3 DNS unit: " + package[0])
        if not set(keys[side].values()) <= compiled:
            raise AuditError("missing U3 DNS compiler unit")
    return {keys["new"][name]: keys["old"][name] for name in DNS_NAMES}


def _check_sources(parsed, unitsets, mapping):
    from features import AuditError
    moved = set(mapping) | set(mapping.values()) | _u3_keys() | U3_NEW
    identities = {k[:2] for k in moved}
    for role in ("approved_route", "candidate"):
        fields = parsed[role]
        expected = {k for k in fields[4] if k[:2] in identities}
        for unit in unitsets[role]:
            for owner in [unit] + [dep["unit"] for dep in unit.get("dependencies", [])]:
                package = tuple(owner["package"])
                if package[0] == _FOUNDATION[0]:
                    raise AuditError("unexpected U3 objc2-foundation compiler owner")
                if package[0].startswith("objc2") or package[0] in {"block2", "dispatch2"}:
                    raise AuditError("unexpected U3 Apple compiler owner")
                if package[:2] in identities and package not in expected:
                    raise AuditError("unapproved U3 unit identity: " + package[0])
        for pid, pkg in fields[1].items():
            pair = pkg["name"], pkg["version"]
            if pair in identities and not any(k[:2] == pair and fields[5].get(k) == pid for k in expected):
                raise AuditError("unapproved U3 metadata identity: " + pair[0])


# Only resolved deltas, expressed after the checksum-bound paired renames.
_RELAY = ("iroh-relay", "1.3.0")
_WATCH = ("netwatch", "0.19.3")
_PROTO = ("noq-proto", "1.3.0")
_LINK = ("netlink-proto", "0.13.0")
_LRU = ("lru", "0.19.2")
_SLOT = ("slotmap", "1.1.1")
_SYS = ("netlink-sys", "0.9.0")
_VERSION_CHECK = _registry("version_check", "0.9.5", "0b928f33d975fc6ad9f86c8f283853ad26bdd5b10b7f1542aa2fa15e2289105a")
_SLOT_BUILD = (_SLOT, _VERSION_CHECK[:2])
_U3_CHILDREN = {
    _LRU: {("hashbrown", "0.17.1")},
    _SLOT: set(),
    _LINK: {("bytes", "1.12.1"), ("futures-channel", "0.3.34"), ("futures-util", "0.3.34"),
            ("log", "0.4.34"), ("netlink-packet-core", "0.9.0"), _SYS, ("thiserror", "2.0.21")},
}
_U3_ADD = {
    (("iroh-base", "1.3.0"), ("tracing", "0.1.44")), (_RELAY, ("percent-encoding", "2.3.2")),
    (_RELAY, _LRU), (("n0-watcher", "1.0.0"), _SLOT), (_PROTO, ("aes-gcm", "0.11.1")),
    (_WATCH, ("chrono", "0.4.45")), (_WATCH, ("netlink-packet-core", "0.9.0")),
    (_WATCH, ("netlink-packet-route", "0.33.0")), (_WATCH, _LINK), (_WATCH, _SYS),
    (_SYS, ("futures-util", "0.3.34")), (_SYS, ("tokio", "1.54.1")),
    (("chrono", "0.4.45"), ("js-sys", "0.3.106")), (("chrono", "0.4.45"), ("wasm-bindgen", "0.2.129")),
    (("reqwest", "0.13.5"), ("h2", "0.4.20")),
} | {(src, dst) for src, children in _U3_CHILDREN.items() for dst in children}
_U3_DROP = {
    (_RELAY, ("iroh-metrics", "1.0.2")), (_RELAY, ("lru", "0.18.5")),
    (_PROTO, ("aes-gcm", "0.10.3")), (_PROTO, ("sorted-index-buffer", "0.2.1")),
    (_WATCH, ("time", "0.3.55")), (_WATCH, ("netdev", "0.45.1")),
    (_WATCH, ("netlink-packet-core", "0.8.2")), (_WATCH, ("netlink-packet-route", "0.31.0")),
    (_WATCH, ("netlink-proto", "0.12.2")), (_WATCH, ("netlink-sys", "0.8.8")),
}
_FOUNDATION_PARENTS = {("netdev", "0.45.1"), ("objc2-core-wlan", "0.3.2"), ("objc2-security-foundation", "0.3.2")}
_FOUNDATION_CHILDREN = {
    _registry("bitflags", "2.13.2", "3ded4057c258ba199e2d26386d3af3780957ecaee6c4ef4041c6b4b8b97c0b06"),
    _registry("block2", "0.6.2", "cdeb9d870516001442e364c5220d3574d2da8dc765554b4a617230d33fa58ef5"),
    _registry("libc", "0.2.191", "65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a"),
    _registry("objc2", "0.6.5", "08849bbd4767dfae9457696856ae1c84fe4e0281bbe4a7abff2d0e06fb7981f8"),
    _registry("objc2-core-foundation", "0.3.2", "2a180dd8642fa45cdb7dd721cd4c11b1cadd4929ce112ebd8b9f5803cc79d536"),
}
_REMOVED_CHILDREN = {
    _FOUNDATION[:2]: {k[:2] for k in _FOUNDATION_CHILDREN},
    ("aes", "0.8.4"): {("cfg-if", "1.0.5"), ("cipher", "0.4.4"), ("cpufeatures", "0.2.17")},
    ("aes-gcm", "0.10.3"): {("aead", "0.5.2"), ("aes", "0.8.4"), ("cipher", "0.4.4"),
                            ("ctr", "0.9.2"), ("ghash", "0.5.1"), ("subtle", "2.6.1")},
    ("ctr", "0.9.2"): {("cipher", "0.4.4")},
    ("ghash", "0.5.1"): {("opaque-debug", "0.3.1"), ("polyval", "0.6.2")},
    ("polyval", "0.6.2"): {("cfg-if", "1.0.5"), ("cpufeatures", "0.2.17"),
                           ("opaque-debug", "0.3.1"), ("universal-hash", "0.5.1")},
    ("netlink-packet-route", "0.31.0"): {("bitflags", "2.13.2"), ("libc", "0.2.191"),
                                        ("log", "0.4.34"), ("netlink-packet-core", "0.8.2")},
    ("netdev", "0.45.1"): {("block2", "0.6.2"), ("dispatch2", "0.3.1"), ("dlopen2", "0.8.2"),
        ("ipnet", "2.12.2"), ("jni", "0.21.1"), ("libc", "0.2.191"), ("mac-addr", "0.3.0"),
        ("ndk-context", "0.1.1"), ("netlink-packet-core", "0.8.2"), ("netlink-packet-route", "0.31.0"),
        ("netlink-sys", "0.8.8"), ("objc2", "0.6.5"), ("objc2-core-foundation", "0.3.2"),
        ("objc2-core-wlan", "0.3.2"), ("objc2-foundation", "0.3.2"), ("objc2-system-configuration", "0.3.2"),
        ("once_cell", "1.21.4"), ("plist", "1.10.3"), ("windows-sys", "0.61.2")},
    ("objc2-core-wlan", "0.3.2"): {("bitflags", "2.13.2"), ("objc2", "0.6.5"),
        ("objc2-core-foundation", "0.3.2"), ("objc2-foundation", "0.3.2"),
        ("objc2-security", "0.3.2"), ("objc2-security-foundation", "0.3.2")},
    ("objc2-security-foundation", "0.3.2"): {("objc2", "0.6.5"), ("objc2-foundation", "0.3.2")},
}
_U3_DROP.update((src, dst) for src, children in _REMOVED_CHILDREN.items() for dst in children)


def _foundation_edges(control, candidate):
    """The workspace lock retains this Apple crate, the candidate SDK does not."""
    from baseline import ygg_closure as y
    from features import AuditError
    pair = _FOUNDATION[:2]
    expected = {(p, pair) for p in _FOUNDATION_PARENTS} | {(pair, k[:2]) for k in _FOUNDATION_CHILDREN}
    for fields, old in ((control, True), (candidate, False)):
        for table in fields[4:6]:
            if {k for k in table if k[0] == pair[0]} != ({_FOUNDATION} if old else set()):
                raise AuditError("unapproved U3 objc2-foundation identity")
        incident = {edge for edge in y._normal_edges(fields) if any(p[0] == pair[0] for p in edge)}
        if incident != (expected if old else set()):
            raise AuditError("unapproved U3 objc2-foundation edges")
    # Check package IDs, not just collapsed name/version edges. Duplicate
    # normal dependency records must not disappear into the comparison set.
    keys = {_FOUNDATION} | _FOUNDATION_CHILDREN | {k for k in U3_OLD if k[:2] in _FOUNDATION_PARENTS}
    ids = {}
    for key in keys:
        pid = control[5].get(key)
        pkg = control[1].get(pid, {})
        if key not in control[4] or (pkg.get("name"), pkg.get("version")) != key[:2]:
            raise AuditError("unbound U3 objc2-foundation endpoint")
        ids[key[:2]] = pid
    for source in _FOUNDATION_PARENTS | {pair}:
        actual = [d["pkg"] for d in control[2][ids[source]]["deps"]
                  if (source == pair or d["pkg"] == ids[pair])
                  and any(k["kind"] in (None, "normal") for k in d["dep_kinds"])]
        wanted = {ids[t] for s, t in expected if s == source}
        if len(actual) != len(wanted) or set(actual) != wanted:
            raise AuditError("unapproved U3 objc2-foundation edges")


def u3_edges(control, candidate):
    """Only the complete, already mapped transition can use these edge deltas."""
    if not U3_NEW.intersection(candidate[4]):
        return set(), set()
    from features import AuditError
    if U3_NEW <= control[4].keys() and control[4].keys() == candidate[4].keys():
        return set(), set()
    common = set(U3_PAIRS.values()) | {key(n, "old") for n in SOURCES}
    old = _u3_keys()
    if not (common | old <= control[4].keys() and common | U3_NEW <= candidate[4].keys()
            and not old.intersection(candidate[4]) and not U3_NEW.intersection(control[4])):
        raise AuditError("incomplete U3 comparison identities")
    _foundation_edges(control, candidate)
    return _U3_DROP, _U3_ADD


def _compiler_target(unitsets):
    from features import AuditError
    triples = {u.get("triple") for role in ("approved_route", "candidate") for u in unitsets[role]}
    if triples not in ({_WINDOWS}, {_LINUX}):
        raise AuditError("unsupported or mixed U3 compiler targets")
    return triples.pop()


def _compiled_contract(unitsets):
    """Check raw evidence before any registry rename or edge removal."""
    from features import AuditError, _DEPENDENCY_OWNER_FIELDS
    from baseline.projection import transition_source
    linux = _compiler_target(unitsets) == _LINUX
    historical = _NETDEV_LINUX if linux else _NETDEV_WIN
    required = {
        _registry("lru", "0.19.2", "d4e2a1b977b42ee8b53a2a4adbd1183431c493f1d1960b7ccd893e2f0b9407ba"):
            (("iroh-relay", "1.7.0"), "lru"),
        _registry("slotmap", "1.1.1", "bdd58c3c93c3d278ca835519292445cb4b0d4dc59ccfdf7ceadaab3f8aeb4038"):
            (("n0-watcher", "1.0.1"), "slotmap"),
    }
    link = _registry("netlink-proto", "0.13.0", "97e03ae6247c6cdb499e8f14e98c72b83954d85822b687056e3a21150b438f2b")
    if linux:
        required[link] = (("netwatch", "0.20.3"), "netlink_proto")
    builds = []
    for role, netdev, watch in (("approved_route", historical, "0.19.3"), ("candidate", _NETDEV_NEW, "0.20.3")):
        units = unitsets[role]
        expected = dict(required) if role == "candidate" else {}
        expected[netdev] = (("netwatch", watch), "netdev")
        libraries, netdev_builds = {}, []
        for unit in units:
            package = tuple(unit["package"])
            if package[0] != "netdev" and package[:2] not in (_LINK, _LRU, _SLOT):
                continue
            if package not in expected:
                raise AuditError("wrong platform or U3 compiler identity: " + package[0])
            if unit["kind"] == ["custom-build"] and (package == netdev or package[:2] == _SLOT):
                if (unit.get("target") != "build-script-build" or unit.get("crate_types") != ["bin"]
                        or unit.get("context") != "host"):
                    raise AuditError("unreviewed U3 build shape: " + package[0])
                if package == netdev:
                    netdev_builds.append(unit)
                else:
                    builds.append(unit)
                continue
            if (package in libraries or unit["context"] != "target" or unit["kind"] != ["lib"]
                    or unit["crate_types"] != ["lib"] or unit["target"] != package[0].replace("-", "_")):
                raise AuditError("unreviewed U3 library: " + package[0])
            libraries[package] = unit
        if libraries.keys() != expected.keys():
            raise AuditError("missing U3 compiler library")
        # Keep both netdev units in strict comparison. Only the library owns
        # the netwatch extern; the host build has no external dependencies.
        if (len(netdev_builds) != 1 or netdev_builds[0].get("dependencies") != []
                or netdev_builds[0].get("features") != libraries[netdev]["features"]):
            raise AuditError("missing or unreviewed U3 netdev build")
        for package, (parent, alias) in expected.items():
            incoming = [(u, d) for u in units for d in u.get("dependencies", []) if tuple(d["unit"]["package"]) == package]
            if len(incoming) != 1:
                raise AuditError("missing or duplicate U3 incoming edge: " + package[0])
            source, dep = incoming[0]
            if (not transition_source(source, parent)
                    or dep["alias"] != alias or dep["kind"] != ["normal"]
                    or any(dep["unit"].get(k) != libraries[package].get(k) for k in _DEPENDENCY_OWNER_FIELDS)):
                raise AuditError("unbound U3 incoming edge: " + package[0])
    if len(builds) != 1 or len(builds[0].get("dependencies", [])) != 1:
        raise AuditError("missing or duplicate U3 slotmap build")
    build = builds[0]
    dep = build["dependencies"][0]
    if (dep["alias"] != "version_check" or dep["kind"] != ["build"]
            or tuple(dep["unit"]["package"]) != _VERSION_CHECK or dep["unit"]["context"] != "host"
            or dep["unit"]["kind"] != ["lib"] or dep["unit"]["target"] != "version_check"
            or dep["unit"]["crate_types"] != ["lib"] or dep["unit"]["features"] != []
            or not any(all(u.get(k) == dep["unit"].get(k) for k in _DEPENDENCY_OWNER_FIELDS)
                       for u in unitsets["candidate"])):
        raise AuditError("unbound U3 slotmap build")
    return historical


def _required_transitions(units, changes, windows, features, candidate):
    from baseline.projection import _bound, check_u3_children, transition_source
    from features import AuditError
    required = set()
    for source, target in changes:
        if _NETDEV_WIN[:2] in (source, target) or source[0].startswith("objc2") or source[0] == "chrono":
            continue
        if source == _WATCH and target[0] in {"time", "chrono"} and not windows:
            continue
        if windows and any(p[0].startswith("netlink-") for p in (source, target)):
            continue
        required.add((source, target))
    seen = set()
    forbidden = _U3_DROP if candidate else _U3_ADD
    for unit in units:
        parent = tuple(unit["package"])
        if windows and parent[:2] == ("netlink-packet-route", "0.31.0"):
            raise AuditError("wrong platform or U3 compiler identity: " + parent[0])
        if parent in U3_NEW and unit["kind"] == ["lib"]:
            check_u3_children(unit, units)
        for dep in unit.get("dependencies", []):
            child = tuple(dep["unit"]["package"])
            edge = parent[:2], child[:2]
            if edge in forbidden and not (windows and _NETDEV_WIN[:2] in edge):
                raise AuditError("U3 compiler edge on wrong side")
            if edge not in changes:
                continue
            if (edge not in required or edge in seen or parent not in features or child not in features
                    or not transition_source(unit, parent[:2]) or dep["alias"] != child[0].replace("-", "_")
                    or not _bound(dep, child, units)):
                raise AuditError("unbound U3 unit edge: " + parent[0])
            seen.add(edge)
    if required != seen:
        source, target = min(required - seen)
        raise AuditError("incomplete U3 compiler transitions: " + source[0] + " -> " + target[0])
    return required


def _unit_projection(units, exclusive, changes):
    from features import AuditError
    from baseline import ygg_closure as y
    y._index(units, "U3")
    result, edges = [], set()
    compiled = {tuple(unit["package"]) for unit in units}
    for unit in units:
        package = tuple(unit["package"])
        deps = []
        for dep in unit.get("dependencies", []):
            target = tuple(dep["unit"]["package"])
            edge = package[:2], target[:2]
            if edge == _SLOT_BUILD and package in U3_NEW:
                if target != _VERSION_CHECK or dep["kind"] != ["build"] or "custom-build" not in unit["kind"]:
                    raise AuditError("unapproved U3 slotmap build dependency")
                continue
            if edge not in changes:
                if target in exclusive or package in exclusive:
                    raise AuditError("unapproved U3 unit dependency: " + package[0])
                deps.append(dep)
                continue
            edges.add(edge)
        if package not in exclusive:
            result.append(dict(unit, dependencies=deps))
        elif package in U3_NEW:
            library = unit["kind"] == ["lib"] and unit["context"] == "target"
            build = package[:2] == _SLOT and unit["kind"] == ["custom-build"] and unit["context"] == "host"
            if tuple(unit["features"]) != U3_FEATURES[package[:2]] or not (library or build):
                raise AuditError("unreviewed U3 unit: " + package[0])
    incoming = {target for _, target in edges}
    if any(k[:2] not in incoming for k in compiled & U3_NEW):
        raise AuditError("unreferenced U3 compiler unit")
    return result, edges


def _paired_edges(before, after):
    from features import AuditError
    for source, old, new in ((_RELAY, ("lru", "0.18.5"), _LRU), (_PROTO, ("aes-gcm", "0.10.3"), ("aes-gcm", "0.11.1")),
                             (_WATCH, ("netlink-proto", "0.12.2"), _LINK),
                             (_WATCH, ("netlink-packet-core", "0.8.2"), ("netlink-packet-core", "0.9.0")),
                             (_WATCH, ("netlink-packet-route", "0.31.0"), ("netlink-packet-route", "0.33.0")),
                             (_WATCH, ("netlink-sys", "0.8.8"), _SYS)):
        if ((source, old) in before) != ((source, new) in after):
            raise AuditError("partial U3 retarget: " + source[0])


def u3_forms(parsed, unitsets):
    """Project only exclusive identities and proven edge differences, on copies."""
    from features import AuditError
    from baseline import ygg_closure as y
    control, candidate = parsed["approved_route"], parsed["candidate"]
    drops, adds = u3_edges(control, candidate)
    if not adds:
        return parsed, unitsets
    from baseline.projection import check_replacement, retained_u3
    check_replacement(candidate, unitsets["candidate"], key("noq-proto", "old"))
    before, after = y._normal_edges(control), y._normal_edges(candidate)
    if drops & after or adds & before:
        raise AuditError("U3 metadata edge on wrong side")
    _paired_edges(before, after)
    for edges, exclusive in ((before, _u3_keys()), (after, U3_NEW)):
        targets = {dst for _, dst in edges}
        if not {k[:2] for k in exclusive} <= targets:
            raise AuditError("U3 registry identity lacks a reachable metadata edge")
    if any(candidate[4][k] != U3_FEATURES[k[:2]] for k in U3_NEW):
        raise AuditError("unreviewed U3 registry features")
    result, forms, unit_edges = dict(parsed), dict(unitsets), []
    windows = _compiler_target(unitsets) == _WINDOWS
    for role, exclusive, changes, delta in (("approved_route", _u3_keys(), drops, before - after),
                                            ("candidate", U3_NEW, adds, after - before)):
        fields = list(parsed[role])
        # The Windows library and its edges are shared, not removed. Leave
        # them visible to strict comparison even though metadata drops 0.45.1.
        removed = exclusive
        if role == "approved_route" and windows:
            removed = exclusive - {_NETDEV_WIN}
            changes = {edge for edge in changes if _NETDEV_WIN[:2] not in edge}
        is_candidate = role == "candidate"
        units = retained_u3(fields, unitsets[role], is_candidate, windows, after if is_candidate else before)
        required = _required_transitions(unitsets[role], changes, windows, parsed[role][4], is_candidate)
        forms[role], seen = _unit_projection(units, removed, changes)
        if seen != required or not seen <= delta:
            raise AuditError("U3 compiler edge lacks metadata delta")
        fields[4] = {k: v for k, v in fields[4].items() if k not in exclusive}
        fields[5] = {k: pid for k, pid in fields[5].items() if k not in exclusive}
        unit_edges.append(seen)
        result[role] = tuple(fields)
    _paired_edges(*unit_edges)
    return result, forms


def comparison_inputs(parsed, unitsets):
    """Return comparison copies; never rewrite retained bindings or proof digests."""
    parsed, unitsets = serde_inputs(parsed, unitsets)
    control, candidate = parsed["approved_route"], parsed["candidate"]
    mapping = comparison_mapping(control[4], candidate[4], control[6], candidate[6])
    active = _u3_mapping(control[4], candidate[4], mapping)
    if not mapping:
        return parsed, unitsets
    if active:
        mapping.update(_dns_mapping(parsed, unitsets))
        _check_sources(parsed, unitsets, mapping)
    fields = list(candidate)
    versions = {new[:2]: old[1] for new, old in mapping.items() if new[1] != old[1]}
    fields[1] = {pid: dict(pkg, version=versions[(pkg['name'], pkg['version'])])
                 if (pkg.get('name'), pkg.get('version')) in versions else pkg
                 for pid, pkg in candidate[1].items()}
    fields[4] = {mapping.get(k, k): v for k, v in candidate[4].items()}
    fields[5] = {mapping.get(k, k): pid for k, pid in candidate[5].items()}
    if active:
        mapping = {**mapping, _NETDEV_NEW: _compiled_contract(unitsets)}
    units = []
    for unit in unitsets["candidate"]:
        form = dict(unit, package=mapping.get(tuple(unit["package"]), tuple(unit["package"])))
        form["dependencies"] = [
            dict(dep, unit=dict(dep["unit"], package=mapping.get(
                tuple(dep["unit"]["package"]), tuple(dep["unit"]["package"]))))
            for dep in unit.get("dependencies", [])]
        units.append(form)
    return dict(parsed, candidate=tuple(fields)), dict(unitsets, candidate=units)
