# SPDX-License-Identifier: MIT OR Apache-2.0
"""Closure contracts and archive-bound backend comparison tests."""
import copy
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from baseline import backend_sources as b, dns_binding, ygg_closure as y
from features import AuditError
from baseline.test_ygg_closure import _REG, _TOKIO, _SHAAR, _candidate, _control, _parsed, _form, _dep
from unittest.mock import patch


GCM = ("aes-gcm", "0.11.1")
CHILDREN = {
    ("aead", "0.6.1"): (), ("aes", "0.9.4"): (),
    ("cipher", "0.5.2"): ("block-buffer", "stream-wrapper"),
    ("ctr", "0.10.1"): (), ("ctutils", "0.4.8"): (), ("ghash", "0.6.0"): (),
}
COMMON, CMOV = ("crypto-common", "0.2.2"), ("cmov", "0.5.4")
CPU, BUFFER, ARRAY = ("cpufeatures", "0.3.1"), ("block-buffer", "0.12.1"), ("hybrid-array", "0.4.15")
SHARED = {COMMON: ("rand_core",), CMOV: (), CPU: (), BUFFER: (), ARRAY: ()}
BITS, INOUT = ("cpubits", "0.1.1"), ("inout", "0.2.6")
POLYVAL, UNIVERSAL = ("polyval", "0.7.3"), ("universal-hash", "0.6.1")
DEEP = {BITS: (), INOUT: (), POLYVAL: ("hazmat",), UNIVERSAL: ()}
REPLACEMENT = {GCM: ("aes",), **CHILDREN, **DEEP}
DOWNSTREAM = {
    ("aead", "0.6.1"): (COMMON, INOUT),
    ("aes", "0.9.4"): (("cipher", "0.5.2"), BITS, CPU),
    ("cipher", "0.5.2"): (BUFFER, COMMON, INOUT),
    ("ctr", "0.10.1"): (("cipher", "0.5.2"),),
    ("ctutils", "0.4.8"): (CMOV,),
    ("ghash", "0.6.0"): (POLYVAL,),
    INOUT: (ARRAY,), BITS: (), POLYVAL: (BITS, CPU, UNIVERSAL),
    UNIVERSAL: (COMMON, ("ctutils", "0.4.8")),
}
CPU_GATE = {
    "aes": 'cfg(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "x86"))',
    "polyval": 'cfg(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64"))',
}


def _compare(parsed, units):
    # This fixture stops at U3: the new AES library is a U1 addition, but
    # the rest of the unrelated U1 replacement graph is deliberately absent.
    raw, forms = b.comparison_inputs(parsed, units)
    projected, forms = b.u3_forms(raw, forms)
    y.check_edges(raw["approved_route"], raw["candidate"])
    candidate = projected["candidate"][4]
    control = projected["approved_route"][4]
    expected = dict(control)
    for pair, enabled in REPLACEMENT.items():
        key, = (k for k in candidate if k[:2] == pair)
        expected[key] = enabled
    if y.reduce_metadata(control, candidate) != expected:
        raise AuditError("candidate package features differ from approved route")
    y.check_units(forms["approved_route"], forms["candidate"], u1=True)


def _shared(forms):
    return [u for u in forms if u["package"][:2] not in REPLACEMENT]


class BackendSourceTests(unittest.TestCase):
    platforms = ("x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc")

    @classmethod
    def setUpClass(cls):
        cls.dns = {(n, s): dns_binding(n, s) for n in b.DNS_NAMES for s in ("old", "new")}
        root = Path(__file__).resolve().parents[6]
        before = subprocess.check_output(["git", "show", "b2f1d5f82edc84d152f85534d4b550db328c159b:Cargo.lock"], cwd=root)
        cls.locks = {}
        for side, data in (("old", before), ("new", (root / "Cargo.lock").read_bytes())):
            cls.locks[side] = {(p["name"], p["version"]): p["source"] + ":" + p["checksum"]
                               for p in tomllib.loads(data.decode())["package"] if "checksum" in p}
        for triple in cls.platforms:
            _compare(*cls().inputs(triple))

    def setUp(self):
        if self._testMethodName not in ("test_combined_replacement", "test_exact_transition_is_wired_into_metadata_and_unit_comparison_without_mutation",
                                        "test_kad_transition_and_retained_identity_pass", "test_unchanged_graph_is_returned_without_copies"):
            self.enterContext(patch("baseline.dns_binding", lambda n, s: self.dns[n, s]))

    @staticmethod
    def transitions(old, linux, lib, package, connect, compiled, edges, base, relay, watch):
        def library(pair):
            return compiled.get(pair) or lib(*pair)

        def transition(parent, pair, historical, active=True):
            if active:
                child = library(pair)
                if old == historical:
                    connect(parent, child["target"], child)
            else:
                package(*pair)
                if old == historical:
                    edges.append((parent["package"][:2], pair))

        transition(base, ("tracing", "0.1.44"), False)
        transition(relay, ("percent-encoding", "2.3.2"), False)
        transition(relay, ("iroh-metrics", "1.0.2"), True)
        transition(watch, ("time", "0.3.55"), True, not linux)
        for pair, historical in ((("netlink-packet-core", "0.8.2"), True), (("netlink-packet-core", "0.9.0"), False),
                                 (("netlink-sys", "0.8.8"), True), (("netlink-packet-route", "0.33.0"), False)):
            transition(watch, pair, historical, linux)
        if not old and linux:
            transition(watch, ("netlink-sys", "0.9.0"), False)

        # Keep shared leaves on both sides even when their historical parent disappears.
        cipher, cpu, cfg = ("cipher", "0.4.4"), ("cpufeatures", "0.2.17"), ("cfg-if", "1.0.5")
        debug = ("opaque-debug", "0.3.1")
        removed = {
            ("aes-gcm", "0.10.3"): (("aead", "0.5.2"), ("aes", "0.8.4"), cipher, ("ctr", "0.9.2"),
                                   ("ghash", "0.5.1"), ("subtle", "2.6.1")),
            ("aes", "0.8.4"): (cfg, cipher, cpu), ("ctr", "0.9.2"): (cipher,),
            ("ghash", "0.5.1"): (debug, ("polyval", "0.6.2")),
            ("polyval", "0.6.2"): (cfg, cpu, debug, ("universal-hash", "0.5.1")),
        }
        if linux:
            route = ("netlink-packet-route", "0.31.0")
            removed[route] = (("bitflags", "2.13.2"), ("libc", "0.2.191"), ("log", "0.4.34"), ("netlink-packet-core", "0.8.2"))
            if old:
                connect(watch, "netlink_packet_route", library(route))
        elif old:
            edges.append((watch["package"][:2], ("netlink-packet-route", "0.31.0")))
        for parent, children in removed.items():
            for pair in children:
                if old:
                    connect(library(parent), pair[0].replace("-", "_"), library(pair))
                elif pair not in removed:
                    library(pair)

    def inputs(self, triple=platforms[0]):
        units, parsed = {}, {}
        for side, role in (("old", "approved_route"), ("new", "candidate")):
            bindings, units[role] = {}, []
            old, linux = side == "old", triple == self.platforms[0]
            lock, values, edges, compiled = self.locks[side], {}, [], {}
            def package(name, version, enabled=()):
                identity = (name, version, lock[name, version])
                self.assertEqual(values.setdefault(identity, enabled), enabled)
                return identity
            def lib(name, version, enabled=(), context="target"):
                identity = package(name, version, enabled)
                unit = dict(_form(name, version, enabled, context=context), package=identity,
                            target=name.replace("-", "_"), triple=triple)
                compiled[name, version] = unit
                return unit
            def connect(parent, alias, child):
                parent["dependencies"].append(_dep(alias, child))
                edges.append((parent["package"][:2], child["package"][:2]))
            family = "1.3.0" if old else "1.7.0"
            base, relay = lib("iroh-base", family), lib("iroh-relay", family)
            relay.update(kind=["cdylib", "lib"], crate_types=["cdylib", "lib"])
            watch = lib("netwatch", "0.19.3" if old else "0.20.3")
            watcher = lib("n0-watcher", "1.0.0" if old else "1.0.1")
            package("noq-udp", family)
            dns = lib("n0-dns-resolver", "0.1.0" if old else "0.1.2", ("tls-ring", "transport-https") +
                      (() if old else ("transport-https-http1", "transport-https-http2")) + ("transport-tls",))
            compiled["resolver", "build"] = dict(dns, context="host", target="build-script-build", kind=["custom-build"],
                                                  crate_types=["bin"], dependencies=[], features=list(dns["features"]))
            http2 = () if old else ("http2",)
            http = lib("reqwest", "0.13.5", ("__rustls", "__tls") + http2 + ("rustls-no-provider", "stream"))
            connect(dns, "reqwest", http)
            connect(http, "hyper_rustls", lib("hyper-rustls", "0.27.10", ("http1",) + http2 + ("tls12",)))
            h2 = lib("h2", "0.4.20")
            channel = lib("futures-channel", "0.3.34")
            hyper = lib("hyper", "1.12.0", ("client", "default", "http1", "http2", "server"))
            util = lib("hyper-util", "0.1.21", ("client", "client-legacy", "client-proxy", "default", "http1", "http2", "tokio"))
            if old:
                for unit in (hyper, util):
                    unit["features"].remove("http2")
            connect(http, "hyper_util", util)
            connect(util, "hyper", hyper)
            for child in (h2, channel):
                if old:
                    edges.append((hyper["package"][:2], child["package"][:2]))
                else:
                    connect(hyper, child["target"], child)
            if not old:
                connect(http, "h2", h2)
            clock = ("alloc", "clock", "iana-time-zone", "now", "serde", "std", "winapi", "windows-link")
            if not old:
                clock = tuple(sorted(clock + ("default", "oldtime", "wasmbind", "js-sys", "wasm-bindgen")))
            chrono = package("chrono", "0.4.45", clock)
            edges.append((_SHAAR[:2], chrono[:2]))
            if not linux:
                time = lib("chrono", "0.4.45", clock)
                if not old:
                    connect(watch, "chrono", time)
            if not old:
                edges += [(chrono[:2], ("js-sys", "0.3.106")), (chrono[:2], ("wasm-bindgen", "0.2.129")),
                          (watch["package"][:2], chrono[:2])]
            edges.extend((_SHAAR[:2], u["package"][:2]) for u in (base, relay, watch, watcher, dns))
            device = lib("netdev", ("0.46.3" if linux else "0.45.1") if old else "0.48.1")
            connect(watch, "netdev", device)
            compiled["netdev", "build"] = dict(device, context="host", kind=["custom-build"], crate_types=["bin"],
                                                 target="build-script-build", dependencies=[], features=list(device["features"]))
            for name, version in (("ipnet", "2.12.2"), ("mac-addr", "0.3.0")):
                connect(device, name.replace("-", "_"), lib(name, version))
                if old:
                    edges.append((("netdev", "0.45.1" if linux else "0.46.3"), (name, version)))
            common = (("bitflags", "2.13.2"), ("block2", "0.6.2"), ("libc", "0.2.191"), ("objc2", "0.6.5"), ("objc2-core-foundation", "0.3.2"))
            objc = package("objc2", "0.6.5", ("alloc", "default", "std") if old else ("alloc", "std"))[:2]
            security = package("objc2-security", "0.3.2", ("Authorization",) + (("SecBase",) if old else ()) + ("bitflags", "objc2"))[:2]
            config = package("objc2-system-configuration", "0.3.2")[:2]
            edges.extend([(_SHAAR[:2], config), (config, security), (config, objc), (security, objc)])
            edges.extend((_SHAAR[:2], package(*p)[:2]) for p in common if p != objc)
            edges.append((_SHAAR[:2], ("noq-proto", family)))
            if old:
                edges.extend([(("netdev", "0.45.1"), objc), (("objc2-core-wlan", "0.3.2"), security)])
                apple = package("objc2-foundation", "0.3.2")[:2]
                edges.extend((p, apple) for p in (("netdev", "0.45.1"), ("objc2-core-wlan", "0.3.2"), ("objc2-security-foundation", "0.3.2")))
                edges.extend((apple, p) for p in common)
                other = package("netdev", "0.45.1" if linux else "0.46.3")
                edges.append((watch["package"][:2], other[:2]))
                for parent, child in ((("netdev", "0.45.1"), ("netlink-packet-route", "0.31.0")),
                                      (("netdev", "0.45.1"), ("objc2-core-wlan", "0.3.2")),
                                      (("objc2-core-wlan", "0.3.2"), ("objc2-security-foundation", "0.3.2"))):
                    edges.append((parent, package(*child)[:2]))
            cache = lib("lru", "0.18.5", ("default", "hashbrown"))
            brown = lib("hashbrown", "0.17.1")
            connect(cache, "hashbrown", brown)
            check = lib("version_check", "0.9.5", context="host")
            connect(dns, "lru", cache)
            enabled = ("default", "tokio_socket") if old else ("tokio_socket",)
            route = package("rtnetlink", "0.20.0", ("tokio", "tokio_socket"))
            edges.extend([(_SHAAR[:2], route[:2]), (route[:2], package("netlink-proto", "0.12.2", enabled)[:2])])
            if linux:
                link = lib("netlink-proto", "0.12.2", enabled)
                connect(lib(*route[:2], values[route]), "netlink_proto", link)
            if not old:
                cache = lib("lru", "0.19.2", ("default", "hashbrown"))
                connect(cache, "hashbrown", brown)
                slot = lib("slotmap", "1.1.1", ("default", "std"))
                connect(watcher, "slotmap", slot)
                compiled["slotmap", "build"] = dict(slot, context="host", kind=["custom-build"], crate_types=["bin"],
                    target="build-script-build", dependencies=[dict(_dep("version_check", check), kind=["build"])])
                if linux:
                    link = lib("netlink-proto", "0.13.0", ("default", "tokio_socket"))
            connect(relay, "lru", cache)
            sys_features = ("default",) if old else ("default", "futures-util", "tokio", "tokio_socket")
            system = package("netlink-sys", "0.9.0", sys_features)
            edges.append((("netdev", "0.46.3" if old else "0.48.1"), system[:2]))
            if not old:
                edges.append((watch["package"][:2], ("netlink-sys", "0.9.0")))
                edges.extend([(("netlink-proto", "0.13.0"), system[:2]), (system[:2], ("futures-util", "0.3.34")),
                              (system[:2], ("tokio", "1.54.1"))])
            if linux:
                tokio = lib("tokio", "1.54.1")
                connect(watch, "netlink_proto", link)
                for name, version in (("bytes", "1.12.1"), ("futures-channel", "0.3.34"), ("futures-util", "0.3.34"),
                                      ("log", "0.4.34"), ("netlink-packet-core", "0.9.0"), ("netlink-sys", "0.9.0"),
                                      ("thiserror", "2.0.21")):
                    child = compiled.get((name, version)) or lib(name, version, sys_features if name == "netlink-sys" else ())
                    if name == "netlink-sys":
                        connect(device, "netlink_sys", child)
                        if not old:
                            connect(child, "futures_util", compiled["futures-util", "0.3.34"])
                            connect(child, "tokio", tokio)
                    if not old:
                        connect(link, name.replace("-", "_"), child)
            else:
                version = "0.12.2" if old else "0.13.0"
                edges.append((watch["package"][:2], package("netlink-proto", version, ("default", "tokio_socket"))[:2]))
            for name in b.SOURCES:
                key = b.key(name, side)
                values[key], bindings[name] = (), b.backend_binding(name, side)
                units[role].append(dict(_form(*key[:2]), package=key, target=name.replace("-", "_"), triple=triple))
            proto = next(u for u in units[role] if u["package"][0] == "noq-proto")
            gcm = lib("aes-gcm", "0.10.3") if old else lib(*GCM, REPLACEMENT[GCM])
            connect(proto, "aes_gcm", gcm)
            for pair, enabled in SHARED.items():
                lib(*pair, enabled)
            # A host build with different features cannot satisfy a target edge.
            compiled["crypto-common", "host"] = dict(compiled[COMMON], context="host", features=[], dependencies=[])
            if not old:
                for pair, enabled in CHILDREN.items():
                    connect(gcm, pair[0], lib(*pair, enabled))
                for pair, enabled in DEEP.items():
                    lib(*pair, enabled)
                for parent, children in DOWNSTREAM.items():
                    for child in children:
                        alias = "common" if child == COMMON else compiled[child]["target"]
                        connect(compiled[parent], alias, compiled[child])
            if old:
                connect(proto, "sorted_index_buffer", lib("sorted-index-buffer", "0.2.1"))
            self.transitions(old, linux, lib, package, connect, compiled, edges, base, relay, watch)
            for name in b.DNS_NAMES:
                binding = self.dns[name, side]
                key = b.dns_key(binding)
                bindings[key[:2]], values[key] = dict(binding), ()
                units[role].append(dict(_form(*key[:2]), package=key, triple=triple))
            units[role].extend(dict(package=package("num-traits", "0.2.19"), kind=["auxiliary-stdin-probe"],
                                    source=source, counter=i, status=0, context="target", triple=triple, features=[], owner="a" * 64)
                               for i, source in enumerate(("", "pub fn probe() { let _ = 1f64.total_cmp(&2f64); }")))
            units[role].extend(compiled.values())
            deps = (_dep("iroh", units[role][0]), _dep("iroh_base", base))
            units[role].append(dict(_form("shaar", "0.1.0", deps=deps), triple=triple))
            values.update(_control() if old else _candidate())
            values.pop(_TOKIO, None)
            edges += [(_SHAAR[:2], k[:2]) for k in values if k[0] in b.DNS_NAMES]
            fields = list(_parsed(set(edges), values))
            fields[5].update({k: k[:2] for k in values if k[:2] in fields[1]})
            for parent in (config, security, apple) if old else (config, security):
                fields[1][parent]["dependencies"] = [dict(name="objc2", kind=None, features=["std"], uses_default_features=False)]
            if old:
                fields[1]["netdev", "0.45.1"]["dependencies"] = [dict(name="objc2", kind=None, features=[], uses_default_features=True)]
            if not old:
                for pair, enabled in (REPLACEMENT | SHARED).items():
                    fields[2][pair]["features"] = list(enabled)
                for parent in (proto["package"][:2], GCM, *DOWNSTREAM):
                    for dep in fields[2][parent]["deps"]:
                        child = dep["pkg"]
                        dep["name"] = "common" if child == COMMON else child[0].replace("-", "_")
                        if child == CPU:
                            dep["dep_kinds"][0]["target"] = CPU_GATE[parent[0]]
            parsed[role] = (*fields[:6], bindings, fields[7])
        return parsed, units

    def test_exact_transition_is_wired_into_metadata_and_unit_comparison_without_mutation(self):
        for triple, version in zip(self.platforms, ("0.46.3", "0.45.1")):
            with self.subTest(triple=triple):
                parsed, units = self.inputs(triple)
                original = copy.deepcopy((parsed, units))
                normalized, forms = b.comparison_inputs(parsed, units)
                _, projected = b.u3_forms(normalized, forms)
                self.assertEqual(_shared(projected["candidate"]), projected["approved_route"])
                self.assertEqual((parsed, units), original)
                self.assertNotEqual(normalized["candidate"][4], parsed["candidate"][4])
                y.check_edges(normalized["approved_route"], normalized["candidate"])
                self.assertEqual([k[1] for k in normalized["candidate"][4] if k[0] == "netdev"], ["0.46.3"])
                for role in ("candidate", "approved_route"):
                    device = [u for u in forms[role] if u["package"][0] == "netdev"]
                    self.assertEqual([u["context"] for u in device], ["target", "host"])
                    self.assertEqual({u["package"] for u in device}, {("netdev", version, self.locks["old"]["netdev", version])})
                _compare(parsed, units)

    def test_replacement_evidence(self):
        from baseline.test_ygg_closure.replacement import mutations
        for triple in self.platforms:
            parsed, units = self.inputs(triple)
            _compare(parsed, units)
            for reason, *case in mutations(parsed["candidate"], units["candidate"]):
                with self.subTest(triple=triple, case=case), self.assertRaisesRegex(AuditError, reason):
                    _compare(parsed, units)

    def test_combined_replacement(self):
        import features
        from baseline.test_ygg_closure.replacement import combined, downstream_mutations
        for triple in self.platforms:
            with self.subTest(triple=triple):
                parsed, units = combined(*self.inputs(triple), triple)
                features._candidate_matches_control(parsed, units)
                library, = (u for u in units["candidate"] if u["package"][:2] == GCM)
                deps = library["dependencies"]
                self.assertCountEqual([d["unit"]["package"][:2] for d in deps], CHILDREN.keys())
                for omitted in [*CHILDREN, None]:
                    library["dependencies"] = [d for d in deps if omitted and d["unit"]["package"][:2] != omitted]
                    with self.subTest(omitted=omitted), self.assertRaisesRegex(AuditError, "U3 replacement compiler edges"):
                        features._candidate_matches_control(parsed, units)
                library["dependencies"] = deps
                for reason, *case in downstream_mutations(parsed["candidate"], units["candidate"]):
                    with self.subTest(case=case), self.assertRaisesRegex(AuditError, reason):
                        features._candidate_matches_control(parsed, units)
                # Keep the U3 evidence intact and independently exercise U1 binding.
                noise = parsed["candidate"][2]["libp2p-noise", "0.47.0"]
                noise["deps"] = []
                with self.assertRaisesRegex(AuditError, "U1 transition missing the exact libp2p-noise"):
                    features._candidate_matches_control(parsed, units)

    def test_retained_features_and_exact_outgoing_edges(self):
        from baseline.test_projection import u3_mutations
        for triple in self.platforms:
            parsed, units = self.inputs(triple)
            _compare(parsed, units)
            for reason, *mutation in u3_mutations(parsed, units):
                with self.subTest(triple=triple, mutation=mutation), self.assertRaisesRegex(AuditError, reason):
                    _compare(parsed, units)

    def test_retained_metadata_and_compiler_boundaries(self):
        from baseline.test_ygg_closure.mutations import retained
        for triple in self.platforms:
            parsed, units = self.inputs(triple)
            for reason, *case in retained(parsed, units):
                with self.subTest(triple=triple, case=case), self.assertRaisesRegex(AuditError, reason):
                    _compare(parsed, units)

    def test_required_transitions_cannot_disappear_from_compiler_records(self):
        from baseline.test_ygg_closure.mutations import transitions
        for triple in self.platforms:
            parsed, units = self.inputs(triple)
            for reason, *case in transitions(parsed, units, triple == self.platforms[0]):
                with self.subTest(triple=triple, case=case), self.assertRaisesRegex(AuditError, reason):
                    _compare(parsed, units)

    def test_required_compiler_units_and_incoming_edges(self):
        for triple in self.platforms:
            required = [("lru", "0.19.2"), ("slotmap", "1.1.1"), ("netdev", "0.48.1")]
            if triple == self.platforms[0]:
                required.append(("netlink-proto", "0.13.0"))
            for pair in required:
                for mutation in ("unit", "edge", "both", "alias", "identity", "features", "owner", "triple"):
                    with self.subTest(triple=triple, pair=pair, mutation=mutation):
                        parsed, units = self.inputs(triple)
                        forms = units["candidate"]
                        unit = next(u for u in forms if u["package"][:2] == pair and u["context"] == "target")
                        parent, dep = next((u, d) for u in forms for d in u.get("dependencies", []) if d["unit"]["package"][:2] == pair)
                        if mutation in ("unit", "both"):
                            forms.remove(unit)
                        if mutation in ("edge", "both"):
                            parent["dependencies"].remove(dep)
                        if mutation == "alias":
                            dep["alias"] += "_wrong"
                        if mutation == "identity":
                            unit["package"] = dep["unit"]["package"] = (*pair, _REG + ":" + "0" * 64)
                        if mutation == "features":
                            unit["features"].append("extra")
                        if mutation == "owner":
                            dep["unit"]["context"] = "host"
                        if mutation == "triple":
                            unit["triple"] = "unsupported"
                        reason = {"unit": "missing U3 compiler library", "both": "missing U3 compiler library",
                                  "edge": "missing or duplicate U3 incoming edge: " + pair[0],
                                  "identity": "unapproved U3 unit identity: " + pair[0],
                                  "features": "netdev build" if pair[0] == "netdev" else "unreviewed U3 unit: " + pair[0],
                                  "triple": "unsupported or mixed U3 compiler targets"}
                        with self.assertRaisesRegex(AuditError, reason.get(mutation, "unbound U3 incoming edge: " + pair[0])):
                            _compare(parsed, units)

    def test_wrong_platform_even_with_matching_metadata(self):
        for triple, wrong in zip(self.platforms, ("0.45.1", "0.46.3")):
            parsed, units = self.inputs(triple)
            for unit in units["approved_route"]:
                for owner in [unit] + [dep["unit"] for dep in unit.get("dependencies", [])]:
                    if owner["package"][0] == "netdev":
                        owner["package"] = ("netdev", wrong, self.locks["old"]["netdev", wrong])
            with self.subTest(triple=triple), self.assertRaisesRegex(AuditError, "wrong platform"):
                _compare(parsed, units)
        parsed, units = self.inputs(self.platforms[1])
        _, linux = self.inputs()
        link = next(u for u in linux["candidate"] if u["package"][:2] == ("netlink-proto", "0.13.0"))
        link.update(triple=self.platforms[1], dependencies=[])
        units["candidate"].append(link)
        watch = next(u for u in units["candidate"] if u["package"][0] == "netwatch")
        watch["dependencies"].append(_dep("netlink_proto", link))
        with self.assertRaisesRegex(AuditError, "wrong platform"):
            _compare(parsed, units)

    def test_netdev_build_is_required_and_strict(self):
        for triple in self.platforms:
            for role in ("approved_route", "candidate"):
                for change in ({"target": "other"}, {"context": "target"}, {"crate_types": ["lib"]},
                               {"features": ["extra"]}, {"kind": ["bin"]}, "missing", "duplicate", "dependency"):
                    parsed, units = self.inputs(triple)
                    forms = units[role]
                    build = next(u for u in forms if u["package"][0] == "netdev" and u["context"] == "host")
                    if change == "missing":
                        forms.remove(build)
                    elif change == "duplicate":
                        forms.append(dict(build))
                    elif change == "dependency":
                        build["dependencies"].append(_dep("iroh", forms[0]))
                    else:
                        build.update(change)
                    with self.subTest(triple=triple, role=role, change=change), self.assertRaisesRegex(AuditError, "netdev"):
                        _compare(parsed, units)

    def test_netdev_outgoing_edges_remain_strict(self):
        for triple in self.platforms:
            parsed, units = self.inputs(triple)
            device = next(u for u in units["candidate"] if u["package"][0] == "netdev")
            device["dependencies"].pop()
            with self.subTest(triple=triple), self.assertRaisesRegex(AuditError, "dependency missing.*netdev"):
                _compare(parsed, units)

    def test_slotmap_requires_exact_build_and_host_dependency(self):
        for change in ("build", "dependency", "alias", "kind", "host", "features", "identity"):
            parsed, units = self.inputs()
            forms = units["candidate"]
            build = next(u for u in forms if u["package"][0] == "slotmap" and u["kind"] == ["custom-build"])
            dep = build["dependencies"][0]
            mutations = {"build": lambda: forms.remove(build), "dependency": lambda: build["dependencies"].clear(),
                         "host": lambda: forms.remove(next(u for u in forms if u["package"][0] == "version_check")),
                         "features": lambda: build.update(features=[]), "alias": lambda: dep.update(alias="wrong"),
                         "identity": lambda: dep["unit"].update(package=("version_check", "0.9.5", "wrong")),
                         "kind": lambda: dep.update(kind=["normal"])}
            mutations[change]()
            with self.subTest(change=change), self.assertRaisesRegex(AuditError, "slotmap"):
                _compare(parsed, units)

    def test_u3_wrong_checksum_or_partial_transition_fails(self):
        for key in set(b.U3_PAIRS) | b.U3_NEW:
            parsed, units = self.inputs()
            del parsed["candidate"][4][key]
            with self.subTest(key=key), self.assertRaisesRegex(AuditError, "U3 registry"):
                b.comparison_inputs(parsed, units)
            parsed["candidate"][4][key[:2] + (key[2] + "0",)] = ()
            with self.assertRaisesRegex(AuditError, "U3 registry"):
                b.comparison_inputs(parsed, units)

    def test_u3_feature_drift(self):
        for key in b.U3_NEW:
            parsed, units = self.inputs()
            enabled = parsed["candidate"][4][key]
            parsed["candidate"][4][key] = ()
            with self.assertRaisesRegex(AuditError, "U3 registry features"):
                _compare(parsed, units)
            parsed["candidate"][4][key] = enabled
            unit = next(u for u in units["candidate"] if u["package"] == key)
            unit["features"].append("extra")
            with self.assertRaisesRegex(AuditError, "unreviewed U3 unit"):
                _compare(parsed, units)

    def test_source_identity_drift_and_partial_transition_are_rejected(self):
        for name in b.SOURCES:
            for field in ("version", "source", "missing", "unchanged"):
                with self.subTest(name=name, field=field):
                    parsed, units = self.inputs()
                    values = parsed["candidate"][4]
                    key = b.key(name, "new")
                    value = values.pop(key)
                    if field == "version":
                        values[(name, key[1] + "-drift", key[2])] = value
                    elif field == "source":
                        values[(name, key[1], key[2] + "-drift")] = value
                    elif field == "unchanged":
                        values[b.key(name, "old")] = value
                    with self.assertRaisesRegex(AuditError, "backend source transition"):
                        b.comparison_inputs(parsed, units)

    def test_every_frozen_binding_field_is_checked_on_both_sides(self):
        for role in ("approved_route", "candidate"):
            for name in b.SOURCES:
                for field in ("identity", "version", "archive_sha256", "tree_sha256",
                              "manifest_sha256", "recipe_sha256"):
                    with self.subTest(role=role, name=name, field=field):
                        parsed, units = self.inputs()
                        parsed[role][6][name][field] = "forged"
                        with self.assertRaisesRegex(AuditError, "backend source binding"):
                            b.comparison_inputs(parsed, units)

    def test_test_gate_and_other_feature_growth_are_not_normalized_away(self):
        for feature in ("shaar-native-gate", "unreviewed-feature"):
            with self.subTest(feature=feature):
                parsed, units = self.inputs()
                parsed["candidate"][4][b.key("iroh", "new")] = (feature,)
                with self.assertRaisesRegex(AuditError, "native test gate|unapproved feature change: iroh"):
                    _compare(parsed, units)

    def test_unit_source_and_feature_drift_are_not_normalized_away(self):
        for field in ("package", "dependency", "features"):
            with self.subTest(field=field):
                parsed, units = self.inputs()
                candidate = units["candidate"]
                if field == "features":
                    candidate[0]["features"].append("unreviewed-feature")
                else:
                    owner = candidate[0] if field == "package" else candidate[-1]["dependencies"][0]["unit"]
                    key = owner["package"]
                    owner["package"] = key[:2] + (key[2] + "-drift",)
                with self.assertRaisesRegex(AuditError, "unit identity: iroh|unit feature change: iroh"):
                    _compare(parsed, units)

    def test_unchanged_graph_is_returned_without_copies(self):
        parsed, units = self.inputs()
        parsed["candidate"], units["candidate"] = parsed["approved_route"], units["approved_route"]
        same_parsed, same_units = b.comparison_inputs(parsed, units)
        self.assertIs(same_parsed, parsed)
        self.assertIs(same_units, units)

    def test_sources_keep_their_own_version_and_recipe_digests(self):
        self.assertEqual([b.version(n, s) for n in ("iroh", "hickory-resolver") for s in ("old", "new")], ["1.3.0", "1.7.0", "0.26.3", "0.26.3"])
        self.assertTrue(b.key("iroh", "new")[2].endswith(":recipe=" + b.NEW_RECIPE))
        for side in ("old", "new"):
            with self.subTest(side=side):
                self.assertTrue(b.key("hickory-resolver", side)[2].endswith(
                    ":recipe=" + b.SOURCES["hickory-resolver"][side + "_recipe"]))
                self.assertNotIn(b.recipe("hickory-resolver", side), (b.OLD_RECIPE, b.NEW_RECIPE))

    def test_hickory_resolver_is_part_of_the_exact_transition(self):
        parsed, units = self.inputs()
        parsed["candidate"][4].pop(b.key("hickory-resolver", "new"))
        parsed["candidate"][4][b.key("hickory-resolver", "old")] = ()
        with self.assertRaisesRegex(AuditError, "backend source transition: hickory-resolver"):
            b.comparison_inputs(parsed, units)

    def kad_inputs(self, candidate_side):
        parsed, units = self.inputs()
        for role, side in (("approved_route", "old"), ("candidate", candidate_side)):
            fields = list(parsed[role])
            fields[4], fields[6] = {**fields[4], b.kad_key(side): ()}, {**fields[6], "kad": b.kad_binding(side)}
            parsed[role] = tuple(fields)
            units[role].append(dict(_form(b.KAD["name"], b.KAD["version"]), package=b.kad_key(side)))
        return parsed, units

    def test_kad_transition_and_retained_identity_pass(self):
        for side in ("old", "new"):
            parsed, units = self.kad_inputs(side)
            normalized, normalized_units = b.comparison_inputs(parsed, units)
            self.assertIn(b.kad_key("old"), normalized["candidate"][4], side)
            _, projected = b.u3_forms(normalized, normalized_units)
            self.assertEqual(_shared(projected["candidate"]), projected["approved_route"], side)
            _compare(parsed, units)

    def test_kad_drift_one_sided_and_wrong_old_identity_are_rejected(self):
        old, new = b.kad_key("old"), b.kad_key("new")
        def swap(role, gone, came):
            return lambda p: (p[role][4].pop(gone), p[role][4].update({came: ()}))
        cases = {
            "version": swap("candidate", new, (new[0], "0.0.0", new[2])),
            "candidate-only": lambda p: p["approved_route"][4].pop(old),
            "control-new": swap("approved_route", old, new),
            "both-in-candidate": lambda p: p["candidate"][4].update({old: ()}),
        }
        for name, mutate in cases.items():
            with self.subTest(case=name):
                parsed, units = self.kad_inputs("new")
                mutate(parsed)
                with self.assertRaisesRegex(AuditError, "libp2p-kad source transition"):
                    b.comparison_inputs(parsed, units)

    def test_kad_binding_fields_are_checked_on_both_sides(self):
        for role in ("approved_route", "candidate"):
            for field in b.kad_binding("old"):
                with self.subTest(role=role, field=field):
                    parsed, units = self.kad_inputs("new")
                    parsed[role][6]["kad"][field] = "forged"
                    with self.assertRaisesRegex(AuditError, "libp2p-kad source binding"):
                        b.comparison_inputs(parsed, units)

if __name__ == "__main__":
    unittest.main()
