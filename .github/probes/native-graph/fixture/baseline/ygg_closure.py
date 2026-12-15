# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exact Yggdrasil closure that P10 leaf 2a adds to the approved route.

Historical identities and edges were read from the Linux and Windows graph
jobs (CI run 42068466717). The four direct shaar-ygg declarations are reviewed
additions awaiting CI evidence. The closure is all or nothing.
"""
import json

from precise.u1_edges import (PQ_S1_FEATURE_ADDS, PQ_S1_SHARED_UNITS, PQ_S1_UNIT_EDGES, U1_ADDED_KEYS, U1_NOISE_EDGE_NEW,
                              U1_NOISE_EDGE_OLD, index_units, variant_suffix, U1_REMOVED_KEYS, _U1_ADDED_BY_KEY, _u1_edge_added,
                              _u1_edge_removed, _u1_name_edge_added, _u1_spec_matches,
                              _u1_specs)
from precise.updates import (U1_ADDED_PACKAGES, U1_EDGE_CHECKSUMS, U1_FEATURE_ADDS,
                             U1_FEATURE_DROPS, U1_REMOVED_PACKAGES, U1_REPLACEMENT_FEATURES,
                             U1_UNIT_ADDS, U1_UNIT_DROPS, U1_UNIT_EDGE_DROPS,
                             U2_ADDED_PACKAGES, U2_EDGE_CHANGES, U2_REMOVED_PACKAGES)

_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
# Edge-removal tolerances of the approved multibase transition. The Yggdrasil
# closure itself is root-lock agnostic; base45 only ever appears in the root
# lock (registry multibase dependency) and never in the nested closure below.
_EMOJI = frozenset({"base256emoji", "const-str", "match-lookup", "base45"})
_VOLATILE = ("features", "dependencies", "owner", "sha256")
PREPARED = {"ironwood": "0.2.1", "yggdrasil": "0.3.1"}
WORKSPACE = ("shaar-ygg-core", "0.1.0")

# Locked crates.io archives added by the closure.
REG = {
    ('bit-vec', '0.9.1'): "b71798fca2c1fe1086445a7258a4bc81e6e49dcd24c8d0dd9a1e57395b603f51",
    ('blake2', '0.11.0'): "5b5d4d889834ee8ecfc0f8426ad30faf7cdcb10f741a8e6d7224d95325479f6f",
    ('const-oid', '0.9.6'): "c2459377285ad874054d797f3ccebf984978aa39129f6eafde5cdc8315b612f8",
    ('crypto_box', '0.9.1'): "16182b4f39a82ec8a6851155cc4c0cda3065bb1db33651726a29e1951de0f009",
    ('crypto_secretbox', '0.1.1'): "b9d6cf87adf719ddf43a805e92c6870a531aedda35ff640442cbaf8674e141e1",
    ('der', '0.7.10'): "e7c1832837b905bbfb5101e07cc24c8deddf52f93225eee6ead5f4d63d53ddcb",
    ('ed25519', '2.2.3'): "115531babc129696a58c64a4fef0a8bf9e9698629fb97e9e40767d235cfbcd53",
    ('ed25519-dalek', '2.2.0'): "70e796c081cee67dc755e1a36a0a172b897fab85fc3f6bc48307991f64e4eca9",
    ('getifaddrs', '0.6.2'): "a542e1b7ac1f3d62c5777d430d66eca9cb59e813c46b86e29fa9ce94ff9a4810",
    ('getopts', '0.2.24'): "cfe4fbac503b8d1f88e6676011885f34b7174f46e59956bba534ba83abded4df",
    ('glob-match', '0.2.1'): "9985c9503b412198aa4197559e9a318524ebc4519c229bfa05a535828c950b9d",
    ('murmur3', '0.5.2'): "9252111cf132ba0929b6f8e030cac2a24b507f3a4d6db6fb2896f27b354c714b",
    ('num_threads', '0.1.8'): "cabcc654086861f9e1bc5115258de62ef92c79b20f4615a1b0cc57c4e82027d4",
    ('pem', '4.0.0'): "d354a98a3d1251555de99e8fdd8afda05573c31b82f59063a7b0a29b5527f120",
    ('pkcs8', '0.10.2'): "f950b2377845cebe5cf8b5165cb3cc1a5e0fa5cfa3e1f7f55707d8fd82e0a7b7",
    ('ppv-lite86', '0.2.21'): "85eae3c4ed2f50dcfe72643da4befc30deadb458a9b590d720cde2f2b1e97da9",
    ('rand', '0.8.8'): "e058c7de0b26af77780c769414d6257830bb240f3c38477dbc2c16e5f54d6d4c",
    ('rand_chacha', '0.3.1'): "e6c10a63a0fa32252be49d21e7709d4d4baf8d231c2dbce1eaa8141b9b127d88",
    ('rand_core', '0.6.4'): "ec0be4795e2f6a28069bec0b5ff3e2ac9bafc99e6a9a7dc3547996c5c816922c",
    ('rcgen', '0.14.10'): "8774e05a7d0de114588e6a28fe7e71694b82614ed569d86d8b389dfbc98b8ad8",
    ('salsa20', '0.10.2'): "97a22f5af31f73a954c10289c93e8a50cc23d971e80ee446f1f6f7137a088213",
    ('serde_json', '1.0.154'): "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6",
    ('serde_spanned', '1.1.2'): "4e7523beb55eece201a2356bee0bbca0d1ab466c14c07703b2e0ee6d42cb0c2c",
    ('signature', '2.2.0'): "77549399552de45a898a580c1b41d445bf730df867cc44e6c0233bbc4b8329de",
    ('spki', '0.7.3'): "d91ed6c858b01f942cd56b37a94b3e0a1798290327d1236e4d9cf4eaca44d29d",
    ('toml', '1.2.0+spec-1.1.0'): "c5ffcdf8f50436dbbfd675c1fe1b8e0854f42b7defea8584bdebe1aee900e561",
    ('toml_writer', '1.2.0+spec-1.1.0'): "009dbb7700f11c55ef83aebbe4c0e9cf1f1ac0844bd8d6f00dc38f302026e13a",
    ('unicode-width', '0.2.3'): "ca718471876992059f251e33aafc334346ada08042b7661dd1fe313a9bced557",
    ('windows-service', '0.8.1'): "857224b3b211c6f3616921f081ee54721ee3ad2ace2fac6a6337e032f7b4dcf2",
    ('zmij', '1.0.23'): "29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b",
}

PREPARED_ARCHIVE = "4d978c1a8714e0569fd0a3782adab2f6b81b9c9e54d733dbeaa023aaebae96c1"
PREPARED_RECIPE = "1fde87853a5dfdccdc9770569952dcd0cd9fea7e7a97fb7a7b0f723b2256c93f"

FEATURE_ADDS = {  # a 3-tuple key binds its entry to one exact source and checksum only
    ('aead', '0.5.2'): frozenset(('alloc', 'getrandom', 'rand_core')),
    # Leaf L3b: the sealed address uses the Vec-returning AEAD API; snow enables no feature of it.
    ('chacha20poly1305', '0.10.1'): frozenset(('alloc',)),
    ('cipher', '0.4.4'): frozenset(('zeroize',)),
    ('crypto-common', '0.1.7'): frozenset(('getrandom', 'rand_core')),
    ('curve25519-dalek', '4.1.3'): frozenset(('alloc', 'digest', 'precomputed-tables', 'zeroize')),
    ('displaydoc', '0.2.7'): frozenset(('default', 'std')),
    ('generic-array', '0.14.7'): frozenset(('zeroize',)),
    ('getrandom', '0.2.17'): frozenset(('std',)),
    ('hex', '0.4.3'): frozenset(('default',)),
    ('log', '0.4.34'): frozenset(('alloc', 'std')),
    ('num-traits', '0.2.19'): frozenset(('i128',)),
    ('rustls', '0.23.46', _REGISTRY + ':48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf'): frozenset(('aws-lc-rs', 'aws_lc_rs')),
    ('time', '0.3.55'): frozenset(('formatting', 'local-offset', 'macros', 'parsing')),
    ('tokio', '1.54.1'): frozenset(('full', 'parking_lot', 'process', 'signal', 'signal-hook-registry')),
    ('toml_datetime', '1.1.2+spec-1.1.0'): frozenset(('serde',)),
    ('toml_edit', '0.25.17+spec-1.1.0'): frozenset(('default', 'display')),
    ('tracing-core', '0.1.36'): frozenset(('default',)),
    ('tracing-subscriber', '0.3.20'): frozenset(('local-time', 'time')),
    ('windows', '0.62.2'): frozenset(('Win32_System_LibraryLoader',)),
    ('windows-sys', '0.61.2'): frozenset(('Win32_System_Console', 'Win32_System_Power', 'Win32_System_RemoteDesktop', 'Win32_System_Services', 'Win32_UI', 'Win32_UI_WindowsAndMessaging')),
    ('x509-parser', '0.18.1'): frozenset(('ring', 'verify')),
    ('yasna', '0.6.0'): frozenset(('std', 'time')),
    ('zerocopy', '0.8.63'): frozenset(('simd',)),
}
FEATURE_ADDS.update(PQ_S1_FEATURE_ADDS)

# Native payload-loss observation uses the already locked production-transitive Stream trait.
NATIVE_OBSERVER_EDGE = (('shaar', '0.1.0'), ('futures', '0.3.34'))

# Encrypted address publication (leaf L3b): the seal is ChaCha20-Poly1305 under a key derived by
# HKDF-SHA256, so the package gains these three direct edges to already locked registry packages.
SEALED_ADDRESS_EDGES = (
    (('shaar', '0.1.0'), ('chacha20poly1305', '0.10.1')),
    (('shaar', '0.1.0'), ('hkdf', '0.13.0')),
    (('shaar', '0.1.0'), ('sha2', '0.11.1')),
)

METADATA_EDGES = frozenset({
    NATIVE_OBSERVER_EDGE,
    (('curve25519-dalek', '4.1.3'), ('digest', '0.10.7')),
    (('curve25519-dalek', '4.1.3'), ('zeroize', '1.9.1')),
    (('generic-array', '0.14.7'), ('zeroize', '1.9.1')),
    *SEALED_ADDRESS_EDGES,
    (('shaar', '0.1.0'), ('url', '2.5.8')),
    (('shaar-ygg', '0.1.0'), ('iroh', '1.3.0')),
    (('shaar-ygg', '0.1.0'), ('iroh-base', '1.3.0')),
    (('shaar-ygg', '0.1.0'), ('n0-watcher', '1.0.0')),
    (('shaar-ygg', '0.1.0'), ('noq-udp', '1.3.0')),
    (('shaar-ygg', '0.1.0'), ('tokio', '1.54.1')),
    (('shaar-ygg-core', '0.1.0'), ('zeroize', '1.9.1')),
    (('time', '0.3.55'), ('libc', '0.2.191')),
    (('tokio', '1.54.1'), ('parking_lot', '0.12.5')),
    (('tracing-subscriber', '0.3.20'), ('time', '0.3.55')),
    (('x509-parser', '0.18.1'), ('ring', '0.17.14')),
    (('yasna', '0.6.0'), ('time', '0.3.55')),
})

UNIT_EDGES = frozenset({
    NATIVE_OBSERVER_EDGE,
    (('cipher', '0.4.4'), ('zeroize', '1.9.1')),
    (('generic-array', '0.14.7'), ('zeroize', '1.9.1')),
    *SEALED_ADDRESS_EDGES,
    (('shaar', '0.1.0'), ('url', '2.5.8')),
    (('shaar-ygg', '0.1.0'), ('iroh', '1.3.0')),
    (('shaar-ygg', '0.1.0'), ('iroh-base', '1.3.0')),
    (('shaar-ygg', '0.1.0'), ('n0-watcher', '1.0.0')),
    (('shaar-ygg', '0.1.0'), ('noq-udp', '1.3.0')),
    (('shaar-ygg', '0.1.0'), ('tokio', '1.54.1')),
    (('shaar-ygg-core', '0.1.0'), ('zeroize', '1.9.1')),
    (('time', '0.3.55'), ('libc', '0.2.191')),
    (('tokio', '1.54.1'), ('parking_lot', '0.12.5')),
}) | PQ_S1_UNIT_EDGES

FIRST_UNITS = frozenset({
    ('asn1-rs', '0.7.2'),
    ('asn1-rs-derive', '0.6.0'),
    ('asn1-rs-impl', '0.2.0'),
    # Leaf L3b: the sealed-address AEAD and its stream cipher compile for the first time.
    ('chacha20', '0.9.1'),
    ('chacha20poly1305', '0.10.1'),
    ('curve25519-dalek', '4.1.3'),
    ('der-parser', '10.0.0'),
    ('errno', '0.3.14'),
    ('lazy_static', '1.5.1'),
    ('matchers', '0.2.0'),
    ('minimal-lexical', '0.2.1'),
    ('nom', '7.1.3'),
    ('nu-ansi-term', '0.50.3'),
    ('num-bigint', '0.4.8'),
    ('num-integer', '0.1.47'),
    ('oid-registry', '0.8.1'),
    ('poly1305', '0.8.0'),
    ('regex-automata', '0.4.18'),
    ('regex-syntax', '0.8.11'),
    ('rusticata-macros', '4.1.0'),
    ('sharded-slab', '0.1.7'),
    ('signal-hook-registry', '1.4.8'),
    ('synstructure', '0.13.2'),
    ('thread_local', '1.1.10'),
    ('time-macros', '0.2.32'),
    ('tracing-log', '0.2.0'),
    ('tracing-subscriber', '0.3.20'),
    ('x509-parser', '0.18.1'),
    ('yasna', '0.6.0'),
    ('zerocopy', '0.8.63'),
})

NEW_SHARED_UNITS = frozenset({
    ('num-conv', '0.2.2', 'host'),
    ('time-core', '0.1.9', 'host'),
    ('toml_datetime', '1.1.2+spec-1.1.0', 'target'),
    ('toml_edit', '0.25.17+spec-1.1.0', 'target'),
    ('toml_parser', '1.1.5+spec-1.1.0', 'target'),
    ('winnow', '1.0.4', 'target'),
}) | PQ_S1_SHARED_UNITS

CLOSURE = frozenset(REG) | frozenset(PREPARED.items()) | {WORKSPACE}
NEW_UNIT_PACKAGES = CLOSURE | FIRST_UNITS

# Stage 1 of task #509: SDK lane growth. Exact edge pairs admitted by
# check_edges; deliberately distinct from CLOSURE and never admitted there.
SDK_GROWTH_EDGES = frozenset({
    (('argon2', '0.6.0'), ('base64ct', '1.8.3')),
    (('argon2', '0.6.0'), ('cpufeatures', '0.3.1')),
    (('argon2', '0.6.0'), ('zeroize', '1.9.1')),
    (('rpassword', '7.5.5'), ('libc', '0.2.191')),
    (('rpassword', '7.5.5'), ('rtoolbox', '0.0.6')),
    (('rpassword', '7.5.5'), ('windows-sys', '0.61.2')),
    (('rtoolbox', '0.0.6'), ('libc', '0.2.191')),
    (('rtoolbox', '0.0.6'), ('windows-sys', '0.61.2')),
    (('shaar', '0.1.0'), ('argon2', '0.6.0')),
    (('shaar', '0.1.0'), ('bs58', '0.5.1')),
    (('shaar', '0.1.0'), ('h2', '0.4.20')),
    (('shaar', '0.1.0'), ('http', '1.5.0')),
    (('shaar', '0.1.0'), ('netwatch', '0.19.3')),
    (('shaar', '0.1.0'), ('reqwest', '0.13.5')),
    (('shaar', '0.1.0'), ('rpassword', '7.5.5')),
    (('shaar', '0.1.0'), ('rustls', '0.23.46')),
    (('shaar', '0.1.0'), ('tokio-rustls', '0.26.6')),
    (('shaar', '0.1.0'), ('tracing', '0.1.44')),
    (('shaar', '0.1.0'), ('webpki-roots', '1.0.10')),
})

# Stage 2: units the SDK growth compiles for the first time, and the shaar unit edges
# to units the control already builds. Distinct from FIRST_UNITS and never in CLOSURE.
SDK_FIRST_UNITS = frozenset({
    ('argon2', '0.6.0'),
    ('h2', '0.4.20'),
    ('rpassword', '7.5.5'),
    ('rtoolbox', '0.0.6'),
})
SDK_UNIT_EDGES = frozenset(edge for edge in SDK_GROWTH_EDGES
                           if edge[0] == ('shaar', '0.1.0') and edge[1] not in SDK_FIRST_UNITS)

# Checksum-bound registry growth identities of the same lane.
SDK_GROWTH = {
    ('argon2', '0.6.0'): "134c52ddac6d63c576bef8168db10c83c49c26444ecbc68060fef078925a901c",
    ('rpassword', '7.5.5'): "1fa2c5d9304b618df61ff17f3d3485c6e1854a3d94902a49abbb8d43dfbe0464",
    ('rtoolbox', '0.0.6'): "9a1efe12a1469752d0e6ff5ebec0b6ef4924cc5c4c71046b0ec730040535819d",
}

# The single approved ktav registry transition, bound on both sides by lock
# checksums; both versions carry the same eight dependency targets. The OLD side is the
# pinned approved route (the control proof), which stays at 0.8.0; the NEW side is the
# candidate lock (0.8.1 was the candidate before 0.9.0).
KTAV_OLD = ("ktav", "0.8.0", _REGISTRY + ":"
            + "961a8932a06e7f2c02a301b70978c190b746925d615f20035a3e07c584282655")
KTAV_NEW = ("ktav", "0.9.0", _REGISTRY + ":"
            + "5ed1219a040fa93ca1071085fd6660c94912fa911de7125ae01e2a1ca8f51257")
KTAV_DEPS = (
    ("bumpalo", "3.20.3"), ("compact_str", "0.9.1"), ("indexmap", "2.14.2"),
    ("itoa", "1.0.18"), ("memchr", "2.8.3"), ("rustc-hash", "2.1.3"),
    ("ryu", "1.0.23"), ("serde", "1.0.229"),
)
_KTAV_OLD_EDGES = frozenset({(("shaar", "0.1.0"), KTAV_OLD[:2])}
                            | {(KTAV_OLD[:2], dep) for dep in KTAV_DEPS})
_KTAV_NEW_EDGES = frozenset({(("shaar", "0.1.0"), KTAV_NEW[:2])}
                            | {(KTAV_NEW[:2], dep) for dep in KTAV_DEPS})

def _u1_added_unit_edges(unit, problems, u2=False):
    """A U1 added unit compiles only dependencies its lock record declares (optional ones may be off)."""
    ident = tuple(unit["package"][:2])
    declared = set(_u1_specs(_U1_ADDED_BY_KEY[ident].get("dependencies") or ()))
    if u2 and ident in _U2_CHANGED:
        declared = (declared - _U2_CHANGED[ident][1]) | _U2_CHANGED[ident][0]
    for dep in unit.get("dependencies", []):
        owner = dep["unit"]["package"][:2]
        if not any(_u1_spec_matches(spec, owner) for spec in declared):
            problems.append("unapproved U1 added unit dependency: " + _label(unit)
                            + " -> " + owner[0])

def _need(ok, message):
    if not ok:
        from features import AuditError
        raise AuditError(message)

def _need_all(problems):
    """Raise one error naming every problem; a single problem keeps its exact message."""
    if problems:
        from features import AuditError
        raise AuditError("; ".join(sorted(set(problems))))

def _source_ok(key):
    name, version, source = key
    if (name, version) in REG:
        return source == _REGISTRY + ":" + REG[(name, version)]
    if PREPARED.get(name) == version:
        return (source.startswith("path:prepared:" + name + "@" + version + ":archive=" + PREPARED_ARCHIVE + ":")
                and source.endswith(":recipe=" + PREPARED_RECIPE))
    return source == "path:workspace:" + name + "@" + version

# Reviewed U2 transition: precise/updates.py pins each moved crate's exact old and new identity; no other version move is normalized.
U2_OLD_KEYS = {key[0]: key[:2] + (key[2] + ":" + record["checksum"],) for key, record in U2_REMOVED_PACKAGES.items()}
U2_NEW_KEYS = {key[0]: key[:2] + (key[2] + ":" + record["checksum"],) for key, record in U2_ADDED_PACKAGES.items()}
U2_PAIRS = {name: (old, U2_NEW_KEYS[name]) for name, old in U2_OLD_KEYS.items()}
U2_NEW_BY_IDENTITY = {new[:2]: (old[:2], new) for old, new in U2_PAIRS.values()}
# precise/updates.py U2_EDGE_CHANGES exact deltas; syn retarget stays U2_EDGE_RETARGET.
U2_EDGE_RETARGET = ("data-encoding-macro-internal", "0.1.19"), ("syn", "3.0.9"), ("syn", "2.0.119")
_U2_CHANGED = {k[:2]: (set(_u1_specs(n)) - set(_u1_specs(o)),
                       set(_u1_specs(o)) - set(_u1_specs(n)))
               for k, (o, n) in U2_EDGE_CHANGES.items() if k[:2] != U2_EDGE_RETARGET[0]}
_U2_ADD_EDGES = frozenset((s, (n, v)) for s, (new, _) in _U2_CHANGED.items()
                          for n, v in new if v)
_U2_DROP_EDGES = frozenset((s, (n, v)) for s, (_, old) in _U2_CHANGED.items()
                           for n, v in old if v)

def _u2_identity(identity, feats):
    """Map an exact reviewed U2 new identity onto its control identity."""
    pair = U2_NEW_BY_IDENTITY.get(identity)
    return pair[0] if pair is not None and pair[1] in feats else identity

def _remap_units(units, remap):
    """Units with every mapped package identity replaced, dependency targets included."""
    return [dict(unit, package=remap.get(unit["package"], unit["package"]),
                 dependencies=[dict(dep, unit=dict(dep["unit"], package=remap.get(
                     dep["unit"]["package"], dep["unit"]["package"])))
                     for dep in unit.get("dependencies", [])])
            for unit in units]

def _u2_forms(parsed, unitsets):
    """Map the checksum-bound U2 candidate identities onto the control identities."""
    control, candidate = parsed["approved_route"], parsed["candidate"]
    new = {key for key in candidate[4] if key[:2] in U2_NEW_BY_IDENTITY}
    if not new:
        return parsed, unitsets
    old = {key[:2] for key in U2_OLD_KEYS.values()}
    _need(new == set(U2_NEW_KEYS.values()) and not any(key[:2] in old for key in candidate[4]),
          "U2 candidate identity set is not the reviewed new identity set")
    _need({key for key in control[4] if key[:2] in old} == {key for key, _ in U2_PAIRS.values() if key[:2] not in CLOSURE}
          and not any(key[:2] in U2_NEW_BY_IDENTITY for key in control[4]), "U2 control identity set is not the reviewed old identity set")
    remap = {new: old for old, new in U2_PAIRS.values()}
    fields = list(candidate)
    fields[4] = {remap.get(key, key): feats for key, feats in candidate[4].items()}
    return (dict(parsed, candidate=tuple(fields)),
            dict(unitsets, candidate=_remap_units(unitsets["candidate"], remap)))

def present(features):
    """True when the candidate carries any closure identity."""
    return any(key[:2] in CLOSURE for key in features)

def reduce_metadata(control, candidate, u1=False):
    """Return the candidate package features without the declared closure and feature growth.

    With u1 the feature drops and adds of the reviewed U1 transition are admitted too."""
    added = {key for key in candidate if key[:2] in CLOSURE}
    if not added:
        return candidate
    _need({key[:2] for key in added} == CLOSURE and len(added) == len(CLOSURE),
          "yggdrasil closure identities differ from the declaration")
    _need(not any(key[:2] in CLOSURE for key in control), "yggdrasil closure already present in the control")
    for key in added:
        _need(_source_ok(key), "unapproved yggdrasil closure source: " + key[0])
    reduced, problems = {}, []
    for key, features in candidate.items():
        if key in added:
            continue
        base = control.get(key)
        if base is None:
            reduced[key] = features
            continue
        extra, lost = set(features) - set(base), set(base) - set(features)
        allowed = FEATURE_ADDS.get(key[:2], frozenset()) | FEATURE_ADDS.get(key, frozenset())
        if key[0] == "rustls" and "aws_lc_rs" in extra and key not in FEATURE_ADDS:
            problems.append("unapproved rustls aws_lc_rs source identity: " + ",".join(map(str, key[2:])))
        dropped = frozenset()
        if u1:
            allowed = allowed | U1_FEATURE_ADDS.get(key[:2], frozenset())
            dropped = U1_FEATURE_DROPS.get(key[:2], frozenset())
        if not (lost <= dropped and extra <= allowed):
            problems.append("unapproved feature change: " + key[0] + " +" + ",".join(sorted(extra))
                            + " -" + ",".join(sorted(lost)))
        reduced[key] = base
    _need_all(problems)
    return reduced

def _normal_edges(parsed):
    packages, nodes, root = parsed[1], parsed[2], parsed[3]
    # A vacuous graph (no metadata root) has no edges: it is compared, never skipped.
    # Reviewed U2 target identities canonicalize only with the exact checksum-bound new identity.
    feats = parsed[4]
    seen, stack, edges = set(), [root["id"]] if root else [], set()
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        source = _u2_identity((packages[pid]["name"], packages[pid]["version"]), feats)
        for dep in nodes[pid].get("deps", []):
            if any(kind.get("kind") in (None, "normal") for kind in dep.get("dep_kinds", [])):
                target = packages[dep["pkg"]]
                edges.add((source, _u2_identity((target["name"], target["version"]), feats)))
                stack.append(dep["pkg"])
    return edges

def check_edges(control, candidate):
    """Normal metadata edges may grow only through the closure, declared pairs
    or the checksum-bound ktav transition; removals stay emoji/ktav-bound."""
    before, after = _normal_edges(control), _normal_edges(candidate)
    ktav = (_KTAV_OLD_EDGES <= before - after and _KTAV_NEW_EDGES <= after - before
            and KTAV_OLD in control[4] and KTAV_NEW in candidate[4])
    added, removed = after - before, before - after
    u2_old = {(U2_EDGE_RETARGET[0], U2_EDGE_RETARGET[1])}
    u2_new = {(U2_EDGE_RETARGET[0], U2_EDGE_RETARGET[2])}
    u2_active = all(key in candidate[4] for key in U2_NEW_KEYS.values())
    u2_retarget = u2_new <= added and u2_old <= removed and u2_active
    noise_new = U1_NOISE_EDGE_NEW in added
    noise_ok = noise_new == (U1_NOISE_EDGE_OLD in removed)
    problems = []
    for edge in added:
        if not (edge[0] in CLOSURE or edge[1] in CLOSURE or edge in METADATA_EDGES
                or edge in SDK_GROWTH_EDGES or (ktav and edge in _KTAV_NEW_EDGES)
                or (noise_ok and edge == U1_NOISE_EDGE_NEW) or (u2_retarget and edge in u2_new)
                or (u2_active and edge in _U2_ADD_EDGES) or _u1_edge_added(edge)):
            problems.append("unapproved dependency edge: " + edge[0][0] + " -> " + edge[1][0])
    for edge in removed:
        if not (edge[0][0] in _EMOJI or edge[1][0] in _EMOJI
                or (ktav and edge in _KTAV_OLD_EDGES) or (u2_retarget and edge in u2_old)
                or (noise_ok and edge == U1_NOISE_EDGE_OLD) or u2_active and edge in _U2_DROP_EDGES
                or _u1_edge_removed(edge)):
            problems.append("unapproved dependency edge removal: " + edge[0][0] + " -> " + edge[1][0])
    _need_all(problems)

def comparison_inputs(parsed, unitsets):
    """Comparison-only ktav and SDK growth normalization; proof untouched.

    Maps the checksum-bound candidate ktav identity onto the control one in the
    feature map and in candidate unit identities/dependency targets, and strips
    only the three exact SDK-growth registry keys. An already-matching ktav
    identity with no growth leaves the inputs untouched. ktav feature deltas
    stay visible to the strict comparison.
    """
    parsed, unitsets = _u2_forms(parsed, unitsets)
    control, candidate = parsed["approved_route"], parsed["candidate"]
    ktav_old = [k for k in control[4] if k[0] == "ktav"]
    ktav_new = [k for k in candidate[4] if k[0] == "ktav"]
    growth = [k for k in candidate[4] if k[:2] in SDK_GROWTH]
    growth_keys = sorted((n, v, _REGISTRY + ":" + c) for (n, v), c in SDK_GROWTH.items())
    if not growth and ktav_old == [KTAV_OLD] and ktav_new == [KTAV_OLD]:
        return parsed, unitsets
    if not ktav_new and not growth:
        return parsed, unitsets
    _need(ktav_old == [KTAV_OLD], "unapproved ktav control identity")
    _need(ktav_new == [KTAV_NEW], "unapproved ktav candidate identity")
    _need(sorted(growth) == growth_keys, "unapproved SDK growth registry identity")

    def _remap(key):
        return KTAV_OLD if tuple(key) == KTAV_NEW else tuple(key)

    fields = list(candidate)
    fields[4] = {KTAV_OLD if key == KTAV_NEW else key: feats
                 for key, feats in candidate[4].items() if key[:2] not in SDK_GROWTH}
    units = []
    for unit in unitsets["candidate"]:
        form = dict(unit, package=_remap(unit["package"]))
        form["dependencies"] = [
            dict(dep, unit=dict(dep["unit"], package=_remap(dep["unit"]["package"])))
            for dep in unit.get("dependencies", [])]
        units.append(form)
    return dict(parsed, candidate=tuple(fields)), dict(unitsets, candidate=units)

def bind_u1(parsed, unitsets, raw=None):
    """Admit only the exact checksum-bound U1 transition; False when it is absent.
    When admitted it returns the inputs with the transition undone (see undo_u1).

    Rejects a wrong checksum, a missing or partial delta, an unrelated package
    addition or removal, any feature drift, any unapproved metadata edge, any
    unit that still compiles a removed identity, and any unapproved unit. Every
    stage runs and one error names all problems.
    When raw is given (the pre-normalization comparison inputs from
    features._candidate_matches_control), the raw edge sets are validated
    first, so a ktav or SDK transition hidden by the comparison normalization
    cannot slip past check_edges. Direct callers that pass no raw inputs
    self-check their own edge sets.
    """
    from features import AuditError
    control, candidate = parsed["approved_route"], parsed["candidate"]
    cf, raw_xf = control[4], candidate[4]
    raw_feats = (raw[0] if raw is not None else parsed)["candidate"][4]
    u2_active = all(key in raw_feats for key in U2_NEW_KEYS.values())
    if raw is not None:
        # Never let a caller claim the ktav/SDK comparison normalization:
        # the inputs must be exactly what comparison_inputs derives from raw.
        proven, proven_units = comparison_inputs(raw[0], raw[1])
        _need(parsed == proven and unitsets == proven_units,
              "comparison inputs do not match the raw normalization")
    removed = {k for k in cf if k[:2] in U1_REMOVED_KEYS}
    added = {k for k in raw_xf if k[:2] in U1_ADDED_KEYS}
    if not added and removed == {k for k in raw_xf if k[:2] in U1_REMOVED_KEYS}:
        # No transition: nothing added and every control removal identity is still
        # in the candidate. A partial delta (removals without additions) falls through.
        return False
    problems = []

    def need(ok, message):
        if not ok:
            problems.append(message)

    def attempt(check, *args, **kwargs):
        try:
            return check(*args, **kwargs)
        except AuditError as error:
            problems.append(str(error))
            return None

    # The control lock predates the Yggdrasil closure, so closure identities exist only
    # in the candidate; the feature comparison runs on the reduced candidate map.
    closure = present(raw_xf)
    xf = attempt(reduce_metadata, cf, raw_xf, True) if closure else raw_xf
    if xf is None:
        xf = {k: v for k, v in raw_xf.items() if k[:2] not in CLOSURE}
    expected_removed = {(n, v, _REGISTRY + ":" + rec["checksum"])
                        for (n, v, _), rec in U1_REMOVED_PACKAGES.items()}
    expected_added = {(n, v, _REGISTRY + ":" + rec["checksum"])
                      for (n, v, _), rec in U1_ADDED_PACKAGES.items()}
    need(removed == expected_removed, "U1 removed control identities mismatch: "
         + ",".join(sorted(k[0] for k in removed ^ expected_removed)))
    need(added == expected_added, "U1 added candidate identities mismatch: "
         + ",".join(sorted(k[0] for k in added ^ expected_added)))
    stale = sorted({k[0] for k in xf if k[:2] in U1_REMOVED_KEYS})
    need(not stale, "U1 removed identity still in candidate features: " + ",".join(stale))
    premature = sorted({k[0] for k in cf if k[:2] in U1_ADDED_KEYS})
    need(not premature, "U1 added identity already in control features: " + ",".join(premature))
    for key, checksum in U1_EDGE_CHECKSUMS.items():
        bound = None if checksum is None else _REGISTRY + ":" + checksum
        sides = (("control", [k for k in cf if k[:2] == key[:2]]),
                 ("candidate", [k for k in raw_xf if k[:2] == key[:2]]))
        if key[:2] in CLOSURE:
            # Retained across the lock delta, but the control predates the closure.
            ok = not sides[0][1] and len(sides[1][1]) == (1 if closure else 0)
        else:
            # Identities outside the normal graph (and SDK growth) are absent from both maps.
            ok = len(sides[0][1]) == len(sides[1][1]) <= 1
        need(ok, "U1 retained identity missing or duplicated: " + key[0] + " (control "
             + str(len(sides[0][1])) + ", candidate " + str(len(sides[1][1])) + ")")
        for label, found in sides:
            for item in found[:1]:
                need(bound is None or item[2] == bound,
                     "U1 retained " + label + " checksum mismatch: " + key[0])

    def _retained(feats):
        # The approved multibase transition is validated by the comparison after the undo.
        return {k: v for k, v in feats.items()
                if k[:2] not in U1_ADDED_KEYS and k[:2] not in U1_REMOVED_KEYS
                and k[0] not in _EMOJI and k[0] != "multibase"}
    kept_c, kept_x = _retained(cf), _retained(xf)
    need(kept_x == kept_c, "candidate package features differ across the U1 transition: "
         + ",".join(sorted({k[0] for k in kept_c.keys() ^ kept_x.keys()}
                           | {k[0] for k in kept_c.keys() & kept_x.keys()
                              if kept_c[k] != kept_x[k]})))
    raw_parsed = raw[0] if raw is not None else parsed
    attempt(check_edges, raw_parsed["approved_route"], raw_parsed["candidate"])
    # The noise resolver edge is mandatory, not merely optional: if both exact
    # edges are absent, no noise edge delta exists and check_edges passes
    # silently, so bind_u1 itself must require each side to carry its edge.
    need(U1_NOISE_EDGE_OLD in _normal_edges(raw_parsed["approved_route"]),
         "U1 transition missing the exact libp2p-noise -> snow 0.10.0 edge")
    need(U1_NOISE_EDGE_NEW in _normal_edges(raw_parsed["candidate"]),
         "U1 transition missing the exact libp2p-noise -> snow 0.10.2 edge")
    units = unitsets["candidate"]
    stale = sorted({u["package"][0] for u in units if u["package"][:2] in U1_REMOVED_KEYS})
    need(not stale, "U1 removed package still compiles: " + ",".join(stale))
    stale = sorted({dep["unit"]["package"][0] for unit in units
                    for dep in unit.get("dependencies", [])
                    if dep["unit"]["package"][:2] in U1_REMOVED_KEYS})
    need(not stale, "U1 retained unit still depends on a removed package: " + ",".join(stale))
    for name, old_version in U1_REMOVED_KEYS:
        if not any(u["package"][:2] == (name, old_version)
                   for u in unitsets["approved_route"]):
            continue
        if not any(key[0] == name for key in U1_ADDED_KEYS):
            # Unpaired removal (e.g. blake2 0.10.6 superseded by the already
            # retained blake2 0.11.0): no added replacement unit is expected.
            continue
        # The replacement unit must actually compile under its added identity:
        # a removed control unit alone is excused, so the added package being
        # merely present must never silence the compiler-unit comparison.
        need(any(u["package"][0] == name and u["package"][:2] in U1_ADDED_KEYS
                 for u in units),
             "U1 removed identity's replacement unit is missing: " + name)
    for unit in units:
        if tuple(unit["package"][:2]) in U1_ADDED_KEYS:
            _u1_added_unit_edges(unit, problems, u2_active)
    attempt(check_units, _multibase_neutral(unitsets["approved_route"]),
            _multibase_neutral(_u1_retarget(cf, xf, units)), u1=True, u2=u2_active)
    _need_all(problems)
    return undo_u1(parsed, unitsets)

def _multibase_neutral(units):
    """The units without the approved multibase transition (helper units and edges dropped, the
    multibase identity unified): the comparison after the undo validates that transition."""
    def package(value):
        return ("multibase", "0.9.3", "transition") if tuple(value[:2]) == ("multibase", "0.9.3") \
            else value
    forms = []
    for unit in units:
        if unit["package"][0] in _EMOJI:
            continue
        form = dict(unit, package=package(unit["package"]))
        form["dependencies"] = [
            dict(dep, unit=dict(dep["unit"], package=package(dep["unit"]["package"])))
            for dep in unit.get("dependencies", []) if dep["unit"]["package"][0] not in _EMOJI]
        forms.append(form)
    return forms


def _u1_retarget(cf, xf, units):
    """The units with every added identity mapped back onto the removed one it replaces."""
    remap = {}
    for name, old_version in U1_REMOVED_KEYS:
        control_key = next((k for k in cf if k[:2] == (name, old_version)), None)
        candidate_key = next((k for k in xf if k[0] == name and k[:2] in U1_ADDED_KEYS), None)
        if control_key is not None and candidate_key is not None:
            remap[candidate_key] = control_key
    return _remap_units(units, remap)


_U1_TABLE_IDENTS = frozenset(U1_FEATURE_DROPS) | frozenset(U1_FEATURE_ADDS) | frozenset(U1_UNIT_EDGE_DROPS)


def undo_u1(parsed, unitsets):
    """The inputs as if the proven U1 transition had not happened, so that the rest of the
    comparison (Yggdrasil closure, multibase) runs as before. Only for inputs bind_u1 accepted."""
    control, candidate = parsed["approved_route"], parsed["candidate"]
    cf, xf = control[4], candidate[4]
    features = {key: cf[key] if key in cf and key[:2] in _U1_TABLE_IDENTS else feats
                for key, feats in xf.items() if key[:2] not in U1_ADDED_KEYS}
    features.update({key: feats for key, feats in cf.items() if key[:2] in U1_REMOVED_KEYS})
    touched = U1_ADDED_KEYS | U1_REMOVED_KEYS | U1_UNIT_DROPS | U1_UNIT_ADDS | _U1_TABLE_IDENTS
    kept = [unit for unit in _u1_retarget(cf, xf, unitsets["candidate"])
            if tuple(unit["package"][:2]) not in touched]
    kept += [unit for unit in unitsets["approved_route"] if tuple(unit["package"][:2]) in touched]
    fields = list(candidate)
    fields[4] = features
    return dict(parsed, candidate=tuple(fields)), dict(unitsets, candidate=kept)


def u2_active(parsed):
    return all(key in parsed["candidate"][4] for key in U2_NEW_KEYS.values())

def _label(form):
    name, version = form["package"][:2]
    return name + "@" + version + " " + str(form.get("target")) + " " + str(form.get("context"))

def _index(forms, role):
    return index_units(forms, role, _VOLATILE, _need, _label)

def _edges(form):
    return {(dep["alias"], tuple(dep["kind"]), tuple(dep["unit"]["package"][:2]),
             json.dumps({k: v for k, v in dep["unit"].items() if k not in ("features", "sha256")},
                        sort_keys=True))
            for dep in form.get("dependencies", [])}


def check_units(control, candidate, u1=False, u2=False):
    """Candidate units must embed the control units; every extra is declared."""
    before, after = _index(control, "control"), _index(candidate, "candidate")
    problems, matched = [], set()
    for key, old in before.items():
        used = key if key in after else key + variant_suffix(old)
        new = after.get(used)
        matched.add(used)
        if new is None:
            if not (u1 and tuple(old["package"][:2]) in U1_REMOVED_KEYS | U1_UNIT_DROPS):
                problems.append("control unit missing from candidate: " + _label(old))
            continue
        ident, package = tuple(old["package"][:2]), tuple(new["package"])
        extra = set(new["features"]) - set(old["features"])
        lost = set(old["features"]) - set(new["features"])
        allowed = FEATURE_ADDS.get(ident, frozenset()) | FEATURE_ADDS.get(package, frozenset())
        dropped = frozenset()
        if ident[0] == "rustls" and "aws_lc_rs" in extra and package not in FEATURE_ADDS:
            problems.append("unapproved rustls aws_lc_rs source identity: " + ",".join(map(str, package[2:])))
        if u1:
            allowed = allowed | U1_FEATURE_ADDS.get(ident, frozenset())
            dropped = U1_FEATURE_DROPS.get(ident, frozenset())
        pinned = U1_REPLACEMENT_FEATURES.get(ident) if u1 else None
        if pinned is not None:
            feature_ok = set(new["features"]) == pinned
        else:
            feature_ok = lost <= dropped and extra <= allowed
        if not feature_ok:
            problems.append("unapproved unit feature change: " + _label(old) + " +"
                            + ",".join(sorted(extra)) + " -" + ",".join(sorted(lost)))
        # U1 remaps a removed identity onto an added same-name one (snow 0.10.0 ->
        # snow 0.10.2), so the old unit's outgoing edges cannot all survive. The
        # replacement's exact dependency set is checked against its added lock record
        # by _u1_added_unit_edges before remap, so a paired replacement skips both
        # edge comparisons here: the remapped targets (e.g. curve25519-dalek 5.1.0
        # -> 5.0.0) would reject the pinned specs already exact-checked in bind_u1 --
        # not a permissive bypass. The feature comparison above stays in force; unpaired
        # removals such as blake2 0.10.6 still require the old-edge subset and approval.
        paired_replacement = (u1 and ident in U1_REMOVED_KEYS
                              and any(key[0] == ident[0] for key in U1_ADDED_KEYS))
        had, has = _edges(old), _edges(new)
        gone = U1_UNIT_EDGE_DROPS.get(ident, frozenset()) if u1 else frozenset()
        retarget = u2 and ident == U2_EDGE_RETARGET[0]
        gone = gone | {U2_EDGE_RETARGET[1]} if retarget else gone
        if not paired_replacement and any(edge[2] not in gone for edge in had - has):
            problems.append("control dependency missing from candidate: " + _label(old))
        if not paired_replacement:
            for _, _, owner, _ in has - had:
                if not (owner in NEW_UNIT_PACKAGES or owner in SDK_FIRST_UNITS
                        or (ident, owner) in UNIT_EDGES or (ident, owner) in SDK_UNIT_EDGES
                        or (retarget and owner == U2_EDGE_RETARGET[2])
                        or (u1 and _u1_name_edge_added(ident, owner))):
                    problems.append("unapproved unit dependency: " + _label(old) + " -> " + owner[0])
    for key, unit in after.items():
        if key not in before and key not in matched:
            ident = tuple(unit["package"][:2])
            if not (ident in NEW_UNIT_PACKAGES or ident in SDK_FIRST_UNITS
                    or ident + (unit.get("context"),) in NEW_SHARED_UNITS
                    or (u1 and ident in U1_ADDED_KEYS | U1_UNIT_ADDS)):
                problems.append("unapproved candidate unit: " + _label(unit))
            elif u1 and ident in U1_ADDED_KEYS:
                _u1_added_unit_edges(unit, problems, u2)
    _need_all(problems)
