# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Precise lock update routing, handoff, and evidence for candidate resolution."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tomllib
from pathlib import Path

NATIVE_GRAPH = Path(__file__).resolve().parents[1]
for _entry in (str(NATIVE_GRAPH), str(NATIVE_GRAPH / "fixture")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)
import graph

ROOT_MANIFEST = "Cargo.toml"
IROH_MANIFEST = ".github/probes/iroh-paths/Cargo.toml"
ARTIFACT_KEYS = ("cwd", "stdout_log", "stdout_sha256", "stderr_log", "stderr_sha256")
SUMMARY: dict | None = None

PRECISE_MANIFESTS = ("Cargo.toml", "crates/shaar-ygg-core/Cargo.toml",
                     ".github/probes/iroh-paths/Cargo.toml")
PRECISE_VERSION = re.compile(
    r"(?P<core>(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"
    r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")


# Reviewed U1 precise-update root lock delta, bound to the exact lock records
# and checksums from the reviewed candidate receipt (native-graph ci-receipt.json).
def _lock_record(key, checksum, dependencies):
    record = {"name": key[0], "version": key[1], "source": key[2], "checksum": checksum}
    if dependencies is not None:
        record["dependencies"] = list(dependencies)
    return record


U1_ADDED_PACKAGES = {
    key: _lock_record(key, checksum, deps)
    for key, checksum, deps in (
        (("aead", "0.6.1", graph.REGISTRY),
         "1973cfbc1a2daf9cf550e74e1f088c28e7f7d8c1e1418fb6c9dc5184b7e84c99",
         ("crypto-common 0.2.2", "inout 0.2.6")),
        (("aes", "0.9.4", graph.REGISTRY),
         "fc0fc36d7440d015b45468ba08a21e80e056ebbd014c611c6298bb7503e04bd1",
         ("cipher 0.5.2", "cpubits", "cpufeatures 0.3.1")),
        (("aes-gcm", "0.11.1", graph.REGISTRY),
         "7f2b8006a0c83f52b62ba44a97b58bf76fe2f70a329e588f67f89691d93d498f",
         ("aead 0.6.1", "aes 0.9.4", "cipher 0.5.2", "ctr 0.10.1", "ctutils",
          "ghash 0.6.0")),
        (("chacha20poly1305", "0.11.0", graph.REGISTRY),
         "9b89e1c441e926b9c82a8d023f6e1b7ae0adcfaa7d621814e4d60789bac751cb",
         ("aead 0.6.1", "chacha20 0.10.2", "cipher 0.5.2", "poly1305 0.9.1")),
        (("cipher", "0.5.2", graph.REGISTRY),
         "e8cf2a2c93cd704877c0858356ed03480ff301ee950b43f1cbe4573b088bfa6c",
         ("block-buffer 0.12.1", "crypto-common 0.2.2", "inout 0.2.6")),
        (("cpubits", "0.1.1", graph.REGISTRY),
         "15b85f9c39137c3a891689859392b1bd49812121d0d61c9caf00d46ed5ce06ae", None),
        (("ctr", "0.10.1", graph.REGISTRY),
         "baaca1c4b237092596f64d571e9db6ce4109c4ef9742e27590f1709594461f21",
         ("cipher 0.5.2",)),
        (("ctutils", "0.4.8", graph.REGISTRY),
         "261af4dc7a06ea8a527a8717d8cbba3417530d6ea14e1edb3de6b67806be474f",
         ("cmov",)),
        (("curve25519-dalek", "5.1.0", graph.REGISTRY),
         "94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f",
         ("cfg-if", "cpufeatures 0.3.1", "curve25519-dalek-derive", "digest 0.11.3",
          "fiat-crypto 0.3.0", "rand_core 0.10.1", "rustc_version", "serde", "subtle",
          "zeroize")),
        (("ghash", "0.6.0", graph.REGISTRY),
         "2eecf2d5dc9b66b732b97707a0210906b1d30523eb773193ab777c0c84b3e8d5",
         ("polyval 0.7.3",)),
        (("inout", "0.2.6", graph.REGISTRY),
         "3a580c13f0ffc335ef42dd3f6b1a41b726051c5e1656d9a3aa6fddb3c5dfbbf9",
         ("hybrid-array",)),
        (("poly1305", "0.9.1", graph.REGISTRY),
         "6e2d0073b297041425c7c3df6eb4792d598a15323fe63346852b092eca02904c",
         ("cpufeatures 0.3.1", "universal-hash 0.6.1")),
        (("polyval", "0.7.3", graph.REGISTRY),
         "f0fa31d631f2b2cb2a544d0aa321ce847a94764d701ca2becc411138b93d49cd",
         ("cpubits", "cpufeatures 0.3.1", "universal-hash 0.6.1")),
        (("rustix", "1.1.6", graph.REGISTRY),
         "e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa",
         ("bitflags", "errno", "libc", "linux-raw-sys", "windows-sys 0.52.0")),
        (("snow", "0.10.2", graph.REGISTRY),
         "dd7f01aca7063954ab1efe91709da064b8f069ca38324e163472b29c6a2ea445",
         ("aes-gcm 0.11.1", "blake2", "chacha20poly1305 0.11.0", "curve25519-dalek 5.1.0",
          "getrandom 0.4.3", "ring", "rustc_version", "sha2 0.11.1", "subtle")),
        (("universal-hash", "0.6.1", graph.REGISTRY),
         "f4987bdc12753382e0bec4a65c50738ffaabc998b9cdd1f952fb5f39b0048a96",
         ("crypto-common 0.2.2", "ctutils")),
    )
}


U1_REMOVED_PACKAGES = {
    key: _lock_record(key, checksum, deps)
    for key, checksum, deps in (
        (("blake2", "0.10.6", graph.REGISTRY),
         "46502ad458c9a52b69d4d4d32775c788b7a1b85e8bc9d482d92250fc0e3f8efe",
         ("digest 0.10.7",)),
        (("ctutils", "0.4.3", graph.REGISTRY),
         "03bb0e1cc970d482d121d9a1744999169b69a07470b3d644a7894e53fcaf4574", ("cmov",)),
        (("curve25519-dalek", "5.0.0", graph.REGISTRY),
         "b5eed333089e2e1c1ac8c6c0398e5e2497b4c9926ca6d0365ed1e099afa5bc23",
         ("cfg-if", "cpufeatures 0.3.1", "curve25519-dalek-derive", "digest 0.11.3",
          "fiat-crypto 0.3.0", "rand_core 0.10.1", "rustc_version", "serde", "subtle",
          "zeroize")),
        (("rustix", "1.1.5", graph.REGISTRY),
         "891efababe418670775f199f0d233d84843c227a0949a883ce15b37c78d6629d",
         ("bitflags", "errno", "libc", "linux-raw-sys", "windows-sys 0.61.2")),
        (("snow", "0.10.0", graph.REGISTRY),
         "599b506ccc4aff8cf7844bc42cf783009a434c1e26c964432560fb6d6ad02d82",
         ("aes-gcm", "blake2 0.10.6", "chacha20poly1305", "curve25519-dalek 4.1.3",
          "getrandom 0.3.4", "ring", "rustc_version", "sha2 0.10.9", "subtle")),
    )
}


U1_EDGE_CHANGES = {
    ("aes", "0.8.4", graph.REGISTRY): (
        ("cfg-if", "cipher", "cpufeatures 0.2.17"),
        ("cfg-if", "cipher 0.4.4", "cpufeatures 0.2.17")),
    ("aes-gcm", "0.10.3", graph.REGISTRY): (
        ("aead", "aes", "cipher", "ctr", "ghash", "subtle"),
        ("aead 0.5.2", "aes 0.8.4", "cipher 0.4.4", "ctr 0.9.2", "ghash 0.5.1", "subtle")),
    ("argon2", "0.6.0", graph.REGISTRY): (
        ("base64ct", "blake2 0.11.0", "cpufeatures 0.3.1", "zeroize"),
        ("base64ct", "blake2", "cpufeatures 0.3.1", "zeroize")),
    ("chacha20", "0.9.1", graph.REGISTRY): (
        ("cfg-if", "cipher", "cpufeatures 0.2.17"),
        ("cfg-if", "cipher 0.4.4", "cpufeatures 0.2.17")),
    ("chacha20", "0.10.2", graph.REGISTRY): (
        ("cfg-if", "cpufeatures 0.3.1", "rand_core 0.10.1"),
        ("cfg-if", "cipher 0.5.2", "cpufeatures 0.3.1", "rand_core 0.10.1")),
    ("chacha20poly1305", "0.10.1", graph.REGISTRY): (
        ("aead", "chacha20 0.9.1", "cipher", "poly1305", "zeroize"),
        ("aead 0.5.2", "chacha20 0.9.1", "cipher 0.4.4", "poly1305 0.8.0", "zeroize")),
    ("cipher", "0.4.4", graph.REGISTRY): (
        ("crypto-common 0.1.7", "inout", "zeroize"),
        ("crypto-common 0.1.7", "inout 0.1.4", "zeroize")),
    ("crypto_box", "0.9.1", graph.REGISTRY): (
        ("aead", "crypto_secretbox", "curve25519-dalek 4.1.3", "salsa20", "subtle", "zeroize"),
        ("aead 0.5.2", "crypto_secretbox", "curve25519-dalek 4.1.3", "salsa20", "subtle",
         "zeroize")),
    ("crypto_secretbox", "0.1.1", graph.REGISTRY): (
        ("aead", "cipher", "generic-array", "poly1305", "salsa20", "subtle", "zeroize"),
        ("aead 0.5.2", "cipher 0.4.4", "generic-array", "poly1305 0.8.0", "salsa20", "subtle",
         "zeroize")),
    ("ctr", "0.9.2", graph.REGISTRY): (("cipher",), ("cipher 0.4.4",)),
    ("digest", "0.10.7", graph.REGISTRY): (
        ("block-buffer 0.10.4", "crypto-common 0.1.7", "subtle"),
        ("block-buffer 0.10.4", "crypto-common 0.1.7")),
    ("ed25519-dalek", "3.0.0", graph.REGISTRY): (
        ("curve25519-dalek 5.0.0", "ed25519 3.0.0", "rand_core 0.10.1", "serde",
         "sha2 0.11.1", "signature 3.0.0", "subtle", "zeroize"),
        ("curve25519-dalek 5.1.0", "ed25519 3.0.0", "rand_core 0.10.1", "serde",
         "sha2 0.11.1", "signature 3.0.0", "subtle", "zeroize")),
    ("errno", "0.3.14", graph.REGISTRY): (
        ("libc", "windows-sys 0.61.2"), ("libc", "windows-sys 0.52.0")),
    ("ghash", "0.5.1", graph.REGISTRY): (
        ("opaque-debug", "polyval"), ("opaque-debug", "polyval 0.6.2")),
    ("iroh-base", "1.3.0", graph.REGISTRY): (
        ("curve25519-dalek 5.0.0", "data-encoding", "data-encoding-macro", "derive_more",
         "ed25519-dalek 3.0.0", "getrandom 0.4.3", "n0-error", "rand 0.10.3", "serde", "url",
         "zeroize"),
        ("curve25519-dalek 5.1.0", "data-encoding", "data-encoding-macro", "derive_more",
         "ed25519-dalek 3.0.0", "getrandom 0.4.3", "n0-error", "rand 0.10.3", "serde", "url",
         "zeroize")),
    ("ironwood", "0.2.1", "path"): (
        ("async-trait", "bytes", "crypto_box", "curve25519-dalek 5.0.0",
         "ed25519-dalek 2.2.0", "hex", "murmur3", "rand 0.8.8", "rustc-hash", "sha2 0.11.1",
         "thiserror 2.0.21", "tokio", "tokio-util", "tracing"),
        ("async-trait", "bytes", "crypto_box", "curve25519-dalek 5.1.0",
         "ed25519-dalek 2.2.0", "hex", "murmur3", "rand 0.8.8", "rustc-hash", "sha2 0.11.1",
         "thiserror 2.0.21", "tokio", "tokio-util", "tracing")),
    ("noq-proto", "1.3.0", "path"): (
        ("aes-gcm", "bytes", "derive_more", "enum-assoc", "getrandom 0.4.3", "identity-hash",
         "lru-slab", "rand 0.10.3", "rand_pcg", "ring", "rustc-hash", "rustls",
         "rustls-pki-types", "slab", "sorted-index-buffer", "thiserror 2.0.21", "tinyvec",
         "tracing", "web-time"),
        ("aes-gcm 0.10.3", "bytes", "derive_more", "enum-assoc", "getrandom 0.4.3",
         "identity-hash", "lru-slab", "rand 0.10.3", "rand_pcg", "ring", "rustc-hash",
         "rustls", "rustls-pki-types", "slab", "sorted-index-buffer", "thiserror 2.0.21",
         "tinyvec", "tracing", "web-time")),
    ("poly1305", "0.8.0", graph.REGISTRY): (
        ("cpufeatures 0.2.17", "opaque-debug", "universal-hash"),
        ("cpufeatures 0.2.17", "opaque-debug", "universal-hash 0.5.1")),
    ("polyval", "0.6.2", graph.REGISTRY): (
        ("cfg-if", "cpufeatures 0.2.17", "opaque-debug", "universal-hash"),
        ("cfg-if", "cpufeatures 0.2.17", "opaque-debug", "universal-hash 0.5.1")),
    ("quinn-udp", "0.5.16", graph.REGISTRY): (
        ("cfg_aliases", "libc", "once_cell", "socket2", "tracing", "windows-sys 0.61.2"),
        ("cfg_aliases", "libc", "once_cell", "socket2", "tracing", "windows-sys 0.52.0")),
    ("rustls-platform-verifier", "0.7.1", graph.REGISTRY): (
        ("core-foundation 0.10.1", "core-foundation-sys", "jni 0.22.4", "log", "once_cell",
         "rustls", "rustls-native-certs", "rustls-platform-verifier-android",
         "rustls-webpki", "security-framework", "security-framework-sys",
         "webpki-root-certs", "windows-sys 0.61.2"),
        ("core-foundation 0.10.1", "core-foundation-sys", "jni 0.22.4", "log", "once_cell",
         "rustls", "rustls-native-certs", "rustls-platform-verifier-android",
         "rustls-webpki", "security-framework", "security-framework-sys",
         "webpki-root-certs", "windows-sys 0.52.0")),
    ("salsa20", "0.10.2", graph.REGISTRY): (("cipher",), ("cipher 0.4.4",)),
    ("shaar", "0.1.0", "path"): (
        ("argon2", "bs58", "chacha20poly1305", "futures", "h2", "hkdf", "http", "iroh",
         "iroh-base", "iroh-dns", "iroh-mainline-address-lookup", "ktav", "libp2p",
         "libp2p-identity", "n0-future", "n0-mainline", "netwatch", "rcgen 0.13.2",
         "reqwest", "rpassword", "rustls", "serde", "serde_bencode", "sha2 0.11.1",
         "shaar-p2p", "shaar-platform", "shaar-ygg", "simple-dns", "tokio", "tokio-rustls",
         "tokio-util", "tracing", "tracing-subscriber", "url", "webpki-roots", "zeroize"),
        ("argon2", "bs58", "chacha20poly1305 0.10.1", "futures", "h2", "hkdf", "http",
         "iroh", "iroh-base", "iroh-dns", "iroh-mainline-address-lookup", "ktav", "libp2p",
         "libp2p-identity", "n0-future", "n0-mainline", "netwatch", "rcgen 0.13.2",
         "reqwest", "rpassword", "rustls", "serde", "serde_bencode", "sha2 0.11.1",
         "shaar-p2p", "shaar-platform", "shaar-ygg", "simple-dns", "tokio", "tokio-rustls",
         "tokio-util", "tracing", "tracing-subscriber", "url", "webpki-roots", "zeroize")),
    ("winapi-util", "0.1.11", graph.REGISTRY): (
        ("windows-sys 0.61.2",), ("windows-sys 0.52.0",)),
    ("x25519-dalek", "3.0.0", graph.REGISTRY): (
        ("curve25519-dalek 5.0.0", "rand_core 0.10.1", "zeroize"),
        ("curve25519-dalek 5.1.0", "rand_core 0.10.1", "zeroize")),
    ("yggdrasil", "0.3.1", "path"): (
        ("arc-swap", "blake2 0.11.0", "ed25519-dalek 2.2.0", "getifaddrs", "getopts",
         "glob-match", "hex", "ipnet", "ironwood", "libc", "rand 0.8.8", "rcgen 0.14.10",
         "rustc-hash", "rustls", "salsa20", "serde", "serde_json", "socket2",
         "thiserror 2.0.21", "time", "tokio", "tokio-rustls", "tokio-util", "toml",
         "toml_edit", "tracing", "tracing-subscriber", "url", "windows", "windows-service",
         "x509-parser"),
        ("arc-swap", "blake2", "ed25519-dalek 2.2.0", "getifaddrs", "getopts",
         "glob-match", "hex", "ipnet", "ironwood", "libc", "rand 0.8.8", "rcgen 0.14.10",
         "rustc-hash", "rustls", "salsa20", "serde", "serde_json", "socket2",
         "thiserror 2.0.21", "time", "tokio", "tokio-rustls", "tokio-util", "toml",
         "toml_edit", "tracing", "tracing-subscriber", "url", "windows", "windows-service",
         "x509-parser")),
}


# Checksum commitment for every retained changed U1 identity, copied from the
# exact root Cargo.lock bytes (before: `git show origin/main:Cargo.lock`,
# after: the working-tree Cargo.lock). Path packages carry no checksum field
# in either lock file, so their entry is None and the full-record commitment
# below pins name/version/dependencies instead.
U1_EDGE_CHECKSUMS = {
    ("aes", "0.8.4", graph.REGISTRY):
        "b169f7a6d4742236a0a00c541b845991d0ac43e546831af1249753ab4c3aa3a0",
    ("aes-gcm", "0.10.3", graph.REGISTRY):
        "831010a0f742e1209b3bcea8fab6a8e149051ba6099432c8cb2cc117dec3ead1",
    ("argon2", "0.6.0", graph.REGISTRY):
        "134c52ddac6d63c576bef8168db10c83c49c26444ecbc68060fef078925a901c",
    ("chacha20", "0.9.1", graph.REGISTRY):
        "c3613f74bd2eac03dad61bd53dbe620703d4371614fe0bc3b9f04dd36fe4e818",
    ("chacha20", "0.10.2", graph.REGISTRY):
        "65c35e4b699c7e15ccbe7ee35c005e4fc0a278d22238a2857e6ce2dadeda1b06",
    ("chacha20poly1305", "0.10.1", graph.REGISTRY):
        "10cd79432192d1c0f4e1a0fef9527696cc039165d729fb41b3f4f4f354c2dc35",
    ("cipher", "0.4.4", graph.REGISTRY):
        "773f3b9af64447d2ce9850330c473515014aa235e6a783b02db81ff39e4a3dad",
    ("crypto_box", "0.9.1", graph.REGISTRY):
        "16182b4f39a82ec8a6851155cc4c0cda3065bb1db33651726a29e1951de0f009",
    ("crypto_secretbox", "0.1.1", graph.REGISTRY):
        "b9d6cf87adf719ddf43a805e92c6870a531aedda35ff640442cbaf8674e141e1",
    ("ctr", "0.9.2", graph.REGISTRY):
        "0369ee1ad671834580515889b80f2ea915f23b8be8d0daa4bbaf2ac5c7590835",
    ("digest", "0.10.7", graph.REGISTRY):
        "9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292",
    ("ed25519-dalek", "3.0.0", graph.REGISTRY):
        "6ebaa1a2bf1290ab3bfe5a7b771d050ebffab2711c19a81691c683a5144a25de",
    ("errno", "0.3.14", graph.REGISTRY):
        "39cab71617ae0d63f51a36d69f866391735b51691dbda63cf6f96d042b63efeb",
    ("ghash", "0.5.1", graph.REGISTRY):
        "f0d8a4362ccb29cb0b265253fb0a2728f592895ee6854fd9bc13f2ffda266ff1",
    ("iroh-base", "1.3.0", graph.REGISTRY):
        "6ae9092be76c9f5429776ab3394f5a5a78dc19dc2524267e884a5b9781546c3f",
    ("ironwood", "0.2.1", "path"): None,
    ("noq-proto", "1.3.0", "path"): None,
    ("poly1305", "0.8.0", graph.REGISTRY):
        "8159bd90725d2df49889a078b54f4f79e87f1f8a8444194cdca81d38f5393abf",
    ("polyval", "0.6.2", graph.REGISTRY):
        "9d1fe60d06143b2430aa532c94cfe9e29783047f06c0d7fd359a9a51b729fa25",
    ("quinn-udp", "0.5.16", graph.REGISTRY):
        "af66907df18639dcf4db56ca65490cabc4b27a97dbadd96f2926cca73298f016",
    ("rustls-platform-verifier", "0.7.1", graph.REGISTRY):
        "1167586491e2b18b8bfbb293e8180ec17c201c4f076d7cb3070ca964e7598f98",
    ("salsa20", "0.10.2", graph.REGISTRY):
        "97a22f5af31f73a954c10289c93e8a50cc23d971e80ee446f1f6f7137a088213",
    ("shaar", "0.1.0", "path"): None,
    ("winapi-util", "0.1.11", graph.REGISTRY):
        "c2a7b1c03c876122aa43f3020e6c3c3ee5c05081c9a00739faf7503aeba10d22",
    ("x25519-dalek", "3.0.0", graph.REGISTRY):
        "e7e8131a03190127fb2263afc72b322ecadae46b6ff8c6f399ff5d02f5559af6",
    ("yggdrasil", "0.3.1", "path"): None,
}


def _edge_record(key, checksum, dependencies):
    """Exact lock record for a retained identity, as parsed from lock bytes."""
    record = {"name": key[0], "version": key[1]}
    if checksum is not None:
        record["source"] = graph.REGISTRY
        record["checksum"] = checksum
    record["dependencies"] = list(dependencies)
    return record


# Full before/after record commitment per retained changed identity: pins the
# committed checksum in both locks plus the exact dependency arrays, and
# forbids any extra or missing field on either side.
U1_EDGE_RECORDS = {
    key: (_edge_record(key, U1_EDGE_CHECKSUMS[key], old_deps),
          _edge_record(key, U1_EDGE_CHECKSUMS[key], new_deps))
    for key, (old_deps, new_deps) in U1_EDGE_CHANGES.items()
}


# Reviewed U2 root lock delta, independent of U1: exact records and checksums of
# the second reviewed candidate receipt. data-encoding-macro-internal has no
# reviewed checksum commitment, so only its dependency arrays and the stability
# of its other fields are pinned.
U2_ADDED_PACKAGES = {
    key: _lock_record(key, checksum, deps)
    for key, checksum, deps in (
        (("form_urlencoded", "1.2.3", graph.REGISTRY),
         "afa489199eaffb1211795df1c6236ce1ad0d41a6fa45250add73e3b02420f06e",
         ("percent-encoding",)),
        (("serde_json", "1.0.157", graph.REGISTRY),
         "debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc",
         ("itoa", "memchr", "serde", "serde_core", "zmij")),
        (("url", "2.5.9", graph.REGISTRY),
         "f00cd2407bb42c0ef17be88d4cf020f5cceffd121665bac9b8b9493a369b3b1a",
         ("form_urlencoded", "idna", "percent-encoding", "serde", "serde_derive")),
    )
}
U2_REMOVED_PACKAGES = {
    key: _lock_record(key, checksum, deps)
    for key, checksum, deps in (
        (("form_urlencoded", "1.2.2", graph.REGISTRY),
         "cb4cb245038516f5f85277875cdaa4f7d2c9a0fa0468de06ed190163b1581fcf",
         ("percent-encoding",)),
        (("serde_json", "1.0.154", graph.REGISTRY),
         "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6",
         ("itoa", "memchr", "serde", "serde_core", "zmij")),
        (("url", "2.5.8", graph.REGISTRY),
         "ff67a8a4397373c3ef660812acab3268222035010ab8680ec4215f38ba3d0eed",
         ("form_urlencoded", "idna", "percent-encoding", "serde", "serde_derive")),
    )
}
U2_EDGE_CHANGES = {
    ("data-encoding-macro-internal", "0.1.19", graph.REGISTRY):
        (("data-encoding", "syn 3.0.9"), ("data-encoding", "syn 2.0.119")),
    ("errno", "0.3.14", graph.REGISTRY):
        (("libc", "windows-sys 0.52.0"), ("libc", "windows-sys 0.61.2")),
    ("quinn-udp", "0.5.16", graph.REGISTRY):
        (("cfg_aliases", "libc", "once_cell", "socket2", "tracing", "windows-sys 0.52.0"),
         ("cfg_aliases", "libc", "once_cell", "socket2", "tracing", "windows-sys 0.61.2")),
    ("rustix", "1.1.6", graph.REGISTRY):
        (("bitflags", "errno", "libc", "linux-raw-sys", "windows-sys 0.52.0"),
         ("bitflags", "errno", "libc", "linux-raw-sys", "windows-sys 0.61.2")),
    ("rustls-platform-verifier", "0.7.1", graph.REGISTRY):
        (("core-foundation 0.10.1", "core-foundation-sys", "jni 0.22.4", "log", "once_cell",
          "rustls", "rustls-native-certs", "rustls-platform-verifier-android",
          "rustls-webpki", "security-framework", "security-framework-sys",
          "webpki-root-certs", "windows-sys 0.52.0"),
         ("core-foundation 0.10.1", "core-foundation-sys", "jni 0.22.4", "log", "once_cell",
          "rustls", "rustls-native-certs", "rustls-platform-verifier-android",
          "rustls-webpki", "security-framework", "security-framework-sys",
          "webpki-root-certs", "windows-sys 0.61.2")),
    ("winapi-util", "0.1.11", graph.REGISTRY):
        (("windows-sys 0.52.0",), ("windows-sys 0.61.2",)),
}
U2_EDGE_RECORDS = {
    key: (_edge_record(key, U1_EDGE_CHECKSUMS[key], old_deps),
          _edge_record(key, U1_EDGE_CHECKSUMS[key], new_deps))
    for key, (old_deps, new_deps) in U2_EDGE_CHANGES.items() if key in U1_EDGE_CHECKSUMS
}
U2_STANDALONE_VARIANTS = {
    "root": {"url": ("form_urlencoded", "idna", "percent-encoding", "serde", "serde_derive"),
             "serde_json": ("itoa", "memchr", "serde", "serde_core", "zmij"),
             "edges": ("data-encoding-macro-internal", "errno", "quinn-udp", "rustix",
                       "rustls-platform-verifier", "winapi-util")},
    "ygg": {"url": ("form_urlencoded", "idna", "percent-encoding", "serde"),
            "serde_json": ("itoa", "memchr", "serde", "serde_core", "zmij"), "edges": ()},
    "iroh": {"url": ("form_urlencoded", "idna", "percent-encoding", "serde", "serde_derive"),
             "serde_json": ("foldhash", "indexmap", "itoa", "memchr", "serde",
                            "serde_core", "zmij"),
             "edges": ("data-encoding-macro-internal",)},
}


def u2_standalone_tables(variant: str) -> tuple[dict, dict, tuple]:
    """Exact U2 added/removed tables and retained edge names for one lock variant."""
    spec = U2_STANDALONE_VARIANTS.get(variant)
    if spec is None:
        raise ValueError(f"unknown U2 standalone lock variant: {variant!r}")
    def rebuild(table, overrides):
        rebuilt = {}
        for key, record in table.items():
            deps = overrides.get(key[1])
            rebuilt[key] = _lock_record(key, record["checksum"], deps) if deps else record
        return rebuilt
    return (rebuild(U2_ADDED_PACKAGES, {"2.5.9": spec["url"], "1.0.157": spec["serde_json"]}),
            rebuild(U2_REMOVED_PACKAGES, {"2.5.8": spec["url"], "1.0.154": spec["serde_json"]}),
            spec["edges"])


def audit_u2_lock_delta(before_bytes: bytes, after_bytes: bytes, *, variant: str) -> dict:
    """Strict standalone U2 audit of one exact lock variant; fail closed. Declared
    for the root, ygg and iroh standalone locks only; no pipeline path invokes it
    (ci.py runs no standalone audit; graph.audit_lock_delta has its own root U2)."""
    added_packages, removed_packages, edge_names = u2_standalone_tables(variant)
    before = graph.lock_packages(tomllib.loads(before_bytes.decode("utf-8")))
    after = graph.lock_packages(tomllib.loads(after_bytes.decode("utf-8")))
    removed = set(before) - set(after)
    added = set(after) - set(before)
    if removed != set(removed_packages):
        raise ValueError(f"U2 {variant} lock delta must remove exactly the reviewed set, got: "
                         f"{sorted(removed ^ set(removed_packages))}")
    if added != set(added_packages):
        raise ValueError(f"U2 {variant} lock delta must add exactly the reviewed set, got: "
                         f"{sorted(added ^ set(added_packages))}")
    for key, expected in added_packages.items():
        if after[key] != expected:
            raise ValueError(f"U2 {variant} added lock package fields mismatch: {key}")
    for key, expected in removed_packages.items():
        if before[key] != expected:
            raise ValueError(f"U2 {variant} removed lock identity mismatch before removal: {key}")
    edge_keys = {key for key in U2_EDGE_CHANGES if key[0] in edge_names}
    retained_changed = {key for key in before.keys() & after.keys() if before[key] != after[key]}
    if retained_changed != edge_keys:
        raise ValueError(f"U2 {variant} retained lock changes must match the reviewed edge set, "
                         f"got: {sorted(retained_changed ^ edge_keys)}")
    for key in edge_keys:
        old_record, new_record = before[key], after[key]
        old_deps, new_deps = U2_EDGE_CHANGES[key]
        if (old_record.get("dependencies") != list(old_deps)
                or new_record.get("dependencies") != list(new_deps)):
            raise ValueError(f"U2 {variant} reviewed dependency-edge change mismatch: {key}")
        commitment = U2_EDGE_RECORDS.get(key)
        if commitment is not None:
            if (old_record, new_record) != commitment:
                raise ValueError(f"U2 {variant} retained lock record commitment mismatch: {key}")
        elif ({k: v for k, v in old_record.items() if k != "dependencies"}
                != {k: v for k, v in new_record.items() if k != "dependencies"}):
            raise ValueError(f"U2 {variant} retained lock fields changed beyond dependency "
                             f"edges: {key}")
    return {"added": sorted(added), "removed": sorted(removed)}


# Real graph facts of the U1 transition, read from the consumer graphs of CI run
# 48464781201 (cargo metadata is platform independent; the compiled units are the Linux
# ones). Names are (package, version) of the control identity.
# Features the transition removes from retained identities (the old snow, blake2 and
# rustix chains enabled them) and features it adds beyond the Yggdrasil closure growth.
U1_FEATURE_DROPS = {
    ("digest", "0.10.7"): frozenset({"mac", "subtle"}),
    ("getrandom", "0.3.4"): frozenset({"std"}),
    ("ring", "0.17.14"): frozenset({"std"}),
    ("subtle", "2.6.1"): frozenset({"std"}),
    ("windows-sys", "0.61.2"): frozenset({"Win32_Security_Cryptography",
                                          "Win32_System_Diagnostics",
                                          "Win32_System_Diagnostics_Debug"}),
}
U1_FEATURE_ADDS = {
    ("chacha20", "0.10.2"): frozenset({"cipher", "xchacha"}),
    ("windows-sys", "0.52.0"): frozenset({
        "Win32_Networking", "Win32_Networking_WinSock", "Win32_Security",
        "Win32_Security_Cryptography", "Win32_Storage", "Win32_Storage_FileSystem",
        "Win32_System_Console", "Win32_System_Diagnostics",
        "Win32_System_Diagnostics_Debug", "Win32_System_IO",
        "Win32_System_SystemInformation"}),
}
# Compiled units that vanish while their package stays in the lock, units the Windows
# graph compiles for the first time (windows-sys 0.52 and its target crates), and the
# owner edges that vanish from retained units with them.
U1_UNIT_DROPS = frozenset({("getrandom", "0.3.4")})
U1_UNIT_ADDS = frozenset({("windows-sys", "0.52.0"), ("windows-targets", "0.52.6"),
                          ("windows_x86_64_msvc", "0.52.6")})
U1_UNIT_EDGE_DROPS = {
    ("digest", "0.10.7"): frozenset({("subtle", "2.6.1")}),
    # Windows: the verifier moves to windows-sys 0.52 (its new edge is a lock spec delta).
    ("rustls-platform-verifier", "0.7.1"): frozenset({("windows-sys", "0.61.2")}),
}
# Retained owners whose resolved target moves although their lock spec text does not change
# (an unversioned `rustix` or `ctutils`): owner -> (old target, new target), both exact.
U1_EDGE_RETARGETS = {
    ("async-io", "2.6.0"): (("rustix", "1.1.5"), ("rustix", "1.1.6")),
    ("polling", "3.11.0"): (("rustix", "1.1.5"), ("rustix", "1.1.6")),
    ("digest", "0.11.3"): (("ctutils", "0.4.3"), ("ctutils", "0.4.8")),
    ("iroh", "1.3.0"): (("ctutils", "0.4.3"), ("ctutils", "0.4.8")),
}
# The added snow no longer enables the blake2, getrandom, sha2 and std chains: its
# compiled units carry exactly these features (keyed by the removed control identity).
U1_REPLACEMENT_FEATURES = {("snow", "0.10.0"): frozenset({"ring", "ring-resolver"})}


def request_entries() -> list[dict]:
    """Parsed dispatch entries; empty input means the legacy root-only route."""
    text = os.environ.get("PRECISE_UPDATES", "")
    return parse_precise_updates(text) if text else []


def includes_root(entries: list[dict]) -> bool:
    return not entries or any(entry["manifest"] == ROOT_MANIFEST for entry in entries)


def lock_path(manifest: str, root: Path) -> Path:
    return (root / manifest).parent / "Cargo.lock"


def _precise_version_valid(version: str) -> bool:
    match = PRECISE_VERSION.fullmatch(version)
    if match is None:
        return False
    prerelease, plus, build = version[match.end("core"):].partition("+")
    if plus and any(re.fullmatch(r"[0-9A-Za-z-]+", p) is None for p in build.split(".")):
        return False
    for part in (prerelease[1:].split(".") if prerelease else []):
        if (part == "" or re.fullmatch(r"[0-9A-Za-z-]+", part) is None
                or (part.isdigit() and len(part) > 1 and part[0] == "0")):
            return False
    return True


def parse_precise_updates(text: str) -> list[dict]:
    """Strictly parse '<manifest>|<name>@<old>|<new>' entries; fail closed."""
    if not isinstance(text, str) or not text:
        raise ValueError("precise updates input must be a non-empty string")
    entries: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for raw in text.split(";"):
        if not raw:
            raise ValueError("precise updates contain an empty entry")
        fields = raw.split("|")
        if len(fields) != 3:
            raise ValueError(f"precise entry must be <manifest>|<name>@<old>|<new>: {raw!r}")
        manifest, package_spec, new_version = fields
        if manifest not in PRECISE_MANIFESTS or ".." in manifest or manifest.startswith("/"):
            raise ValueError(f"precise manifest is not an allowed relative path: {manifest!r}")
        name, separator, old_version = package_spec.partition("@")
        if separator == "" or re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name) is None:
            raise ValueError(f"precise package must be a valid <name>@<old>: {package_spec!r}")
        for version in (old_version, new_version):
            if not _precise_version_valid(version):
                raise ValueError(f"precise versions must be exact SemVer: {version!r}")
        if (manifest, name) in seen:
            raise ValueError(f"duplicate precise package entry: {manifest} {name}")
        seen.add((manifest, name))
        entries.append({"manifest": manifest, "name": name,
                        "old": old_version, "new": new_version})
    if len(entries) > 8:
        raise ValueError("at most 8 precise update entries are allowed")
    return entries


def precise_update_argv(entry: dict) -> list[str]:
    return ["cargo", "update", "--manifest-path", entry["manifest"],
            "-p", f"{entry['name']}@{entry['old']}", "--precise", entry["new"]]


def precise_identity_changes(before_bytes: bytes, after_bytes: bytes) -> list[dict]:
    """Changed package identities (name, version, checksum) between lock bytes."""
    def identities(lock_bytes: bytes) -> set[tuple]:
        document = tomllib.loads(lock_bytes.decode("utf-8"))
        return {(package.get("name"), package.get("version"), package.get("checksum"))
                for package in document.get("package", [])}
    def sort_key(item: tuple) -> tuple:
        return (item[0], item[1], item[2] if item[2] is not None else "")
    before = identities(before_bytes)
    after = identities(after_bytes)
    removed = [{"name": name, "version": version, "checksum": checksum, "status": "removed"}
               for name, version, checksum in sorted(before - after, key=sort_key)]
    added = [{"name": name, "version": version, "checksum": checksum, "status": "added"}
             for name, version, checksum in sorted(after - before, key=sort_key)]
    return removed + added


def _bootstrap(manifest: str, *, root: Path, run) -> None:
    if manifest == IROH_MANIFEST and not lock_path(manifest, root).is_file():
        argv = ["cargo", "generate-lockfile", "--manifest-path", manifest]
        _, code = run(argv, log_name="precise-iroh-lock-bootstrap.log")
        if code:
            raise RuntimeError("iroh probe lock bootstrap failed before precise updates")


def write_precise_evidence(logs: Path, entries: list[dict], records: list[dict],
                           originals: dict[str, bytes], read_after) -> dict:
    logs.mkdir(parents=True, exist_ok=True)
    recorded = {record["index"] for record in records}
    for index, entry in enumerate(entries):
        if index not in recorded:
            records.append(dict(entry, index=index, argv=None, exit_code=None,
                                status="not_run", log=None))
    records.sort(key=lambda record: record["index"])
    workspace_deltas: dict[str, dict] = {}
    for manifest in sorted({entry["manifest"] for entry in entries} | set(originals)):
        before_bytes = originals.get(manifest)
        current = None
        if before_bytes is not None:
            try:
                current = read_after(manifest)
            except (OSError, ValueError):
                current = None
        changed = []
        changed_error = None
        if before_bytes is not None and current is not None:
            try:
                changed = precise_identity_changes(before_bytes, current)
            except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
                changed_error = f"{type(error).__name__}: {error}"
        before_sha = None if before_bytes is None else hashlib.sha256(before_bytes).hexdigest()
        after_sha = None if current is None else hashlib.sha256(current).hexdigest()
        workspace_deltas[manifest] = {"before_sha256": before_sha, "after_sha256": after_sha,
                                      "changed": changed, "changed_error": changed_error}
        slug = manifest[:-5].replace("/", "__")
        for suffix, data in (("before", before_bytes), ("after", current)):
            if data is not None:
                (logs / f"precise-{slug}.{suffix}.lock").write_bytes(data)
    lines = [f"{record['manifest']} {record['argv']} status={record['status']} "
             f"exit={record['exit_code']}" for record in records]
    (logs / "precise-updates.argv.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {"accepted": False, "entries": records,
               "workspace_deltas": workspace_deltas}
    write_summary(logs, summary)
    return summary


def write_summary(logs: Path, summary: dict) -> None:
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "precise-updates.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8")


def rewrite_root_delta(summary: dict, before: bytes, candidate: bytes) -> dict:
    """Bind raw candidate root delta data (SHA-256 and identities) to exact bytes.

    Does not run graph.audit_lock_delta; the audited delta is attached later
    by the caller once product metadata audits succeed.
    """
    workspace = dict(summary.get("workspace_deltas") or {})
    record = {
        "before_sha256": hashlib.sha256(before).hexdigest(),
        "after_sha256": hashlib.sha256(candidate).hexdigest(),
        "delta": None,
        "changed": [],
        "changed_error": None,
    }
    # Hashes above are final regardless of parsing; never let a malformed
    # candidate raise out of the evidence rewrite.
    try:
        record["changed"] = precise_identity_changes(before, candidate)
    except (ValueError, tomllib.TOMLDecodeError, KeyError, TypeError, AttributeError) as error:
        record["changed_error"] = type(error).__name__
    workspace[ROOT_MANIFEST] = record
    summary["workspace_deltas"] = workspace
    return summary


def apply(root_lock: bytes, *, root: Path, logs: Path, commands: list, run) -> dict | None:
    """Apply dispatched precise lock updates; empty input keeps the legacy route."""
    global SUMMARY
    SUMMARY = None
    entries = request_entries()
    if not entries:
        return None
    originals: dict[str, bytes] = {}
    if includes_root(entries):
        originals[ROOT_MANIFEST] = root_lock
    records: list[dict] = []
    try:
        for entry in entries:
            manifest = entry["manifest"]
            if manifest in originals:
                continue
            try:
                _bootstrap(manifest, root=root, run=run)
                originals[manifest] = graph.read_lock(lock_path(manifest, root))
            except (OSError, ValueError, RuntimeError) as error:
                detail = f"({entry['name']} {entry['old']} -> {entry['new']}): {error}"
                raise RuntimeError(f"cannot capture {entry['manifest']} {detail}") from error
        for index, entry in enumerate(entries):
            argv = precise_update_argv(entry)
            log_name = f"precise-{index:02d}-{entry['name']}.log"
            _, code = run(argv, log_name=log_name)
            record = dict(entry, index=index, argv=argv, exit_code=code,
                          status="succeeded" if code == 0 else "failed", log=log_name)
            saved = next((item for item in reversed(commands)
                          if item.get("stdout_log") == log_name), {})
            record.update({key: saved.get(key) for key in ARTIFACT_KEYS})
            records.append(record)
            if code:
                detail = f"{entry['manifest']}: {entry['name']} {entry['old']} -> {entry['new']}"
                raise RuntimeError(f"precise update failed for {detail} (exit {code})")
    finally:
        SUMMARY = write_precise_evidence(
            logs, entries, records, originals,
            lambda manifest: graph.read_lock(lock_path(manifest, root)))
    return SUMMARY
