# SPDX-License-Identifier: MIT OR Apache-2.0
"""One evidence change per yield; restore it before advancing to the next case."""
from baseline.test_control_lock import _dep, _form


def _unit(forms, name):
    kind = ["cdylib", "lib"] if name == "iroh-relay" else ["lib"]
    return next(u for u in forms if u["package"][0] == name and u["kind"] == kind)


def retained(parsed, units):
    for role, forms in units.items():
        old = role == "approved_route"
        fields = parsed[role]
        metadata = fields[4]
        for family, name, feature in (("Apple", "objc2-security", "SecBase"), ("Apple", "objc2", "default"),
                                      ("HTTP", "hyper", "http2"), ("HTTP", "hyper-util", "http2")):
            key = next(k for k in metadata if k[0] == name)
            original = metadata[key]
            reason = "unapproved U3 " + family + " metadata features"
            metadata[key] = tuple(sorted(set(original) ^ {feature}))
            yield reason, role, name, feature
            metadata[key] = original
            forged = (*key[:2], key[2].rsplit(":", 1)[0] + ":" + "0" * 64)
            metadata[forged] = metadata.pop(key)
            checksum_reason = "unbound U3 objc2-foundation endpoint" if old and name == "objc2" else reason
            yield checksum_reason, role, name, "checksum"
            metadata[key] = metadata.pop(forged)
            if family == "HTTP":
                unit = _unit(forms, name)
                before = unit["features"]
                incoming = [d["unit"] for u in forms for d in u.get("dependencies", []) if d["unit"]["package"] == key]
                for owner in [unit, *incoming]:
                    owner["features"] = sorted(set(before) ^ {feature})
                yield "unapproved U3 retained compiler features: " + name, role, name, "compiler http2"
                for owner in [unit, *incoming]:
                    owner["features"] = before

        for key in metadata:
            if not key[0].startswith("objc2") or key[0] == "objc2-foundation":
                continue
            unit = dict(_form(*key[:2], metadata[key]), package=key, target=key[0].replace("-", "_"), triple=forms[0]["triple"])
            forms.append(unit)
            yield "unexpected U3 Apple compiler owner", role, key[0], "unit"
            forms.pop()
            forms[-1]["dependencies"].append(_dep(unit["target"], unit))
            yield "unexpected U3 Apple compiler owner", role, key[0], "dependency"
            forms[-1]["dependencies"].pop()

        apple = [("objc2-system-configuration", "objc2-security")]
        if old:
            apple += [("objc2-core-wlan", "objc2-security"), ("netdev", "objc2")]
        http = [("hyper-util", "hyper"), ("hyper", "h2"), ("hyper", "futures-channel")]
        for parent, child in apple + http:
            node = next(node for pair, node in fields[2].items() if pair[0] == parent
                        and any(d["pkg"][0] == child for d in node["deps"]))
            deps = node["deps"]
            dep = next(d for d in deps if d["pkg"][0] == child)
            family = "Apple" if (parent, child) in apple else "HTTP"
            for change, mutated in (("missing", [d for d in deps if d is not dep]), ("duplicate", deps + [dep])):
                node["deps"] = mutated
                yield "unbound U3 " + family + " metadata edge", role, parent, child, change
            node["deps"] = deps

        for parent, child in http:
            owner = _unit(forms, parent)
            deps = owner["dependencies"]
            reason = "unbound U3 HTTP compiler edge"
            if old and parent == "hyper":
                owner["dependencies"] = deps + [_dep(child.replace("-", "_"), _unit(forms, child))]
                yield reason, role, parent, child, "premature"
            else:
                dep = next(d for d in deps if d["unit"]["package"][0] == child)
                kept = [d for d in deps if d is not dep]
                for change, mutated in (("missing", kept), ("duplicate", deps + [dep]),
                                        ("alias", kept + [dict(dep, alias="wrong")]),
                                        ("owner", kept + [dict(dep, unit=dict(dep["unit"], context="host"))])):
                    owner["dependencies"] = mutated
                    yield reason, role, parent, child, change
            owner["dependencies"] = deps


def transitions(parsed, units, linux):
    old, new = "approved_route", "candidate"
    # The other platform's normal metadata must not authorize a compiler edge,
    # and a repeated required compiler edge must not pass twice.
    parent = _unit(units[old], "netwatch")
    if linux:
        dep = next(d for d in parent["dependencies"] if d["unit"]["package"][:2] == ("time", "0.3.55"))
        parent["dependencies"].append(_dep(dep["alias"], dep["unit"]))
        yield "unbound U3 unit edge: netwatch", old, ("time", "0.3.55"), "duplicate"
        parent["dependencies"].pop()
    else:
        pair = ("netlink-packet-core", "0.8.2")
        alias = pair[0].replace("-", "_")
        key = next(k for k in parsed[old][4] if k[:2] == pair)
        child = dict(_form(*pair), package=key, triple=parent["triple"], target=alias)
        parent["dependencies"].append(_dep(alias, child))
        units[old].append(child)
        yield "unbound U3 unit edge: netwatch", old, pair, "wrong platform"
        units[old].pop()
        parent["dependencies"].pop()

    for role, reason in ((old, "unbound U3 unit edge: iroh-relay"), (new, "unbound U3 incoming edge: lru")):
        relay = _unit(units[role], "iroh-relay")
        for field in ("kind", "crate_types"):
            saved = relay[field]
            for wrong in (["lib"], ["lib", "cdylib"], ["cdylib", "lib", "rlib"]):
                relay[field] = wrong
                yield reason, role, field, wrong
            relay[field] = saved

    pairs = [("noq-proto", "aes-gcm"), ("iroh-relay", "lru")]
    if linux:
        pairs.extend(("netwatch", name) for name in ("netlink-packet-core", "netlink-packet-route", "netlink-proto", "netlink-sys"))
    for parent, child in pairs:
        for roles in ((old,), (new,), (old, new)):
            reason = "incomplete U3 compiler transitions: " + parent + " -> " + child
            if new in roles and child in ("lru", "netlink-proto"):
                reason = "missing or duplicate U3 incoming edge: " + child
            yield from _omit(units, roles, parent, child, reason)

    dropped = {"noq-proto": ("sorted-index-buffer",), "iroh-relay": ("iroh-metrics",),
               "aes-gcm": ("aead", "aes", "cipher", "ctr", "ghash", "subtle"),
               "aes": ("cfg-if", "cipher", "cpufeatures"), "ctr": ("cipher",),
               "ghash": ("opaque-debug", "polyval"), "polyval": ("cfg-if", "cpufeatures", "opaque-debug", "universal-hash")}
    dropped["netwatch"] = ("time",)
    if linux:
        dropped["netlink-packet-route"] = ("bitflags", "libc", "log", "netlink-packet-core")
    for role, changes in ((old, dropped), (new, {"iroh-base": ("tracing",), "iroh-relay": ("percent-encoding",)})):
        for parent, children in changes.items():
            for child in children:
                yield from _omit(units, (role,), parent, child, "incomplete U3 compiler transitions: " + parent + " -> " + child)
    drivers = [("reqwest", "h2")]
    if linux:
        yield from _omit(units, (new,), "netlink-proto", "netlink-sys",
                         "unapproved U3 outgoing compiler edges: netlink-proto")
        drivers += [("netlink-sys", "tokio"), ("netlink-sys", "futures-util")]
    else:
        drivers.append(("netwatch", "chrono"))
    for parent, child in drivers:
        yield from _omit(units, (new,), parent, child, "missing U3 retained feature compiler edge: " + child)


# Multiple versions coexist in the same target graph. Select both endpoints
# independently of insertion order, including the retained old netlink route.
_OWNER_VERSION = {"netlink-packet-route": "0.31.0", "netlink-sys": "0.9.0", "netlink-proto": "0.13.0"}
_RETARGET = {
    "aes-gcm": ("0.10.3", "0.11.1"), "lru": ("0.18.5", "0.19.2"),
    "netlink-packet-core": ("0.8.2", "0.9.0"), "netlink-packet-route": ("0.31.0", "0.33.0"),
    "netlink-proto": ("0.12.2", "0.13.0"), "netlink-sys": ("0.8.8", "0.9.0"),
}


def _omit(units, roles, parent, child, reason):
    saved = []
    for role in roles:
        version = _OWNER_VERSION.get(parent)
        owners = [u for u in units[role] if u["package"][0] == parent and u["context"] == "target"
                  and (version is None or u["package"][1] == version)]
        if len(owners) != 1:
            raise AssertionError(f"{role}: expected one {parent} {version or ''} owner, found {len(owners)}")
        owner = _unit(owners, parent)
        deps = owner["dependencies"]
        target = _RETARGET[child][role == "candidate"] if child in _RETARGET else None
        matches = [d for d in deps if d["unit"]["package"][0] == child
                   and (target is None or d["unit"]["package"][1] == target)]
        if len(matches) != 1:
            raise AssertionError(f"{role}: expected one {parent} -> {child} {target or ''} edge, found {len(matches)}")
        saved.append((owner, deps, matches[0]))
    for owner, deps, dep in saved:
        owner["dependencies"] = [d for d in deps if d is not dep]
    try:
        yield reason, roles, parent, child
    finally:
        for owner, deps, _ in saved:
            owner["dependencies"] = deps
