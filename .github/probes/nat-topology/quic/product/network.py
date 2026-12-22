"""Pure namespace-only NAT/blockade plans and bounded nft evidence validation."""

import copy
import re

# udp: "blocked" installs the Native UDP block from the start; "open" and "runtime" (blocked later by a dynamic table) do not.
# tcp_a: owned TCP services the Client-side router forwards ("relay", "transit" = Ygg hub); the Server-side router allows both.
_NATIVE = {"udp": "open", "tcp_a": ("relay",)}
_BLOCKED = {"udp": "blocked", "tcp_a": ("transit",)}
_FAILOVER = {"udp": "runtime", "tcp_a": ("relay", "transit")}
# Optional profile keys: "nat" ("range" default, "cone" = port-preserving, "random" = fully random ports), "peer" (count translated
# Native UDP between the two routers), "subnet" (NAT the whole LAN /24), "native_new" (count new Native UDP flows), "hole"
# (count UDP that reaches the router itself), "stateful" (also drop it, as a gateway firewall does), "lan" (hosts share the WAN
# segment), "v6" (also count IPv6 on the segment).
_DNAT = {"udp": "open", "peer": True}
# Punch cases: a stateful gateway. A UDP packet addressed to the router is unsolicited (replies are de-translated and forwarded),
# and one that is accepted leaves a conntrack entry that moves the port a later outbound mapping would keep (dispatch 43742025339).
_PUNCH = {**_DNAT, "tcp_a": ("transit",), "nat": "cone", "stateful": True}
# L4b punch cases: the same stateful cone gateways, but the Client reaches only the relay (no Ygg transit).
_PUNCH_RELAY = {**_PUNCH, "tcp_a": ("relay",)}
# Mapped-port cases (leaf DIRECT-T): the same stateful cone gateways, but the Client is allowed no owned TCP at all (no Ygg rendezvous,
# no relay), so the only direct path is a port the Server's router forwards after a PCP grant.
_MAPPED = {**_PUNCH, "tcp_a": ()}
# Shifted leaf: the mapped topology plus a Router-B-only forwarding guard that makes the exact `V:q -> 10.0.2.2:p`
# translation the only possible Client-to-Server native ingress: an exact `ct status dnat` accept counts the DNAT'd
# flow, and every other translated-or-not ingress from the peer is dropped and counted, while the stateful
# unsolicited-input drops stay in place.
_SHIFTED = {**_MAPPED, "shifted_guard": True}
PROFILES = {
    "native-signal": _NATIVE, "native-standby": _NATIVE,
    "blocked-standby": _BLOCKED, "blocked-signal": _BLOCKED,
    "lan-signal": {**_NATIVE, "lan": True}, "lan-standby": {**_NATIVE, "lan": True},
    "relay-denied-signal": {"udp": "open", "tcp_a": ("transit",)},
    "failover-standby": _FAILOVER, "failover-signal": _FAILOVER,
    "denied-blocked-standby": _BLOCKED,
    "dht-drop-signal": {"udp": "open", "tcp_a": ("relay", "transit"), "dht_drop": True},
    "outage-standby": {"udp": "blocked", "tcp_a": ()},
    "dnat-cone-signal": {**_DNAT, "tcp_a": ("relay",), "nat": "cone"},
    "dnat-cone-standby": {**_DNAT, "tcp_a": ("relay",), "nat": "cone"},
    "dnat-cone-relay-signal": {**_DNAT, "tcp_a": ("relay",), "nat": "cone", "dht_drop": True},
    "dnat-cone-relay-standby": {**_DNAT, "tcp_a": ("relay",), "nat": "cone", "dht_drop": True},
    "dnat-cone-norelay-signal": _PUNCH, "dnat-cone-norelay-standby": _PUNCH,
    "dnat-cone-encrypted-signal": _PUNCH, "dnat-cone-encrypted-standby": _PUNCH,
    "dnat-cone-relaypunch-signal": _PUNCH_RELAY, "dnat-cone-relaypunch-standby": _PUNCH_RELAY,
    "dnat-cone-dhtdrop-signal": {**_PUNCH, "dht_drop": True},
    "dnat-mapped-signal": _MAPPED, "dnat-mapped-standby": _MAPPED, "dnat-mapped-refused-signal": _MAPPED,
    "dnat-mapped-shifted-signal": _SHIFTED,
    # Chain group (leaf D): the Client-side router keeps the mapped profile; the two Server-side routers
    # (R2 outer, R1 inner) render through chain_rules below.
    "chain-full-signal": {**_MAPPED, "chain": True}, "chain-hop2-natpmp-only": {**_MAPPED, "chain": True},
    "chain-hop2-refused-signal": {**_MAPPED, "chain": True}, "chain-hop2-silent-signal": {**_MAPPED, "chain": True},
    "chain-loss-refused-signal": {**_MAPPED, "chain": True},
    "dnat-sym-signal": {**_DNAT, "tcp_a": ("relay", "transit"), "nat": "random"},
    "dnat-sym-standby": {**_DNAT, "tcp_a": ("relay", "transit"), "nat": "random"},
    "hole-signal": {**_NATIVE, "native_new": True, "hole": True}, "hole-standby": {**_NATIVE, "native_new": True, "hole": True},
    "switch-signal": {**_NATIVE, "native_new": True, "subnet": True},
    "switch-standby": {**_NATIVE, "native_new": True, "subnet": True},
    "relay-full-signal": _NATIVE, "relay-full-standby": _NATIVE,
    "ipv6-signal": {**_NATIVE, "lan": True, "v6": True}, "ipv6-standby": {**_NATIVE, "lan": True, "v6": True},
    "denied-native-signal": _NATIVE,
    "recover-standby": _FAILOVER,
    # Two `Peer` probes behind the punch gateways: no relay, Ygg TCP open on both routers.
    "peer-added-signal": _PUNCH, "peer-blocked-standby": _PUNCH,
}
CASES = set(PROFILES)


def routers(case):
    """Routers whose product-table rulesets one case generates; the chain cases add inner router R1."""
    require(case in PROFILES, "unreviewed case")
    return ("rtr_a", "rtr_b", "rtr_c") if PROFILES[case].get("chain") else ("rtr_a", "rtr_b")


COUNTERS = {"quota_drop", "ipv6_drop", "native_drop", "tcp_drop", "udp_nat", "tcp_nat", "native_snat",
            "ygg_tcp", "relay_tcp", "dht_drop", "lan_native", "lan_sent", "peer_sent", "peer_recv", "native_out",
            "native_new", "hole_in", "lan6_native", "lan6_sent", "shifted_in", "shifted_alt"}
NAT_FLAVORS = {"range": "masquerade to :41010-41020", "cone": "masquerade", "random": "masquerade fully-random"}
V6 = {"rtr_a": "2001:db8:13::1", "rtr_b": "2001:db8:13::2"}
QUOTAS = {"product": 2 * 1024 * 1024, "fault": 2 * 1024 * 1024}
CHAINS = {"budget": ("filter", "forward", -300), "paths": ("filter", "forward", -200),
          "natout": ("nat", "postrouting", 100), "seen": ("filter", "postrouting", 200),
          "lanin": ("filter", "input", -200), "lanout": ("filter", "output", -200)}
# Chain group (leaf D): Server S sits behind inner router R1, which sits behind outer router R2 on its own
# dedicated link (R2 LAN 10.0.3.1 to R1 WAN 10.0.3.2); R2 alone faces the WAN segment, the Client side is
# unchanged, and the base group's off-router calibration namespace is not instantiated in this group (its freed
# slot hosts R1): six namespaces plus the WAN bridge role stay within the seven bound.
CHAIN_SUFFIXES = {"wan": "wan", "rtr_a": "rtr-a", "host_a": "host-a", "rtr_b": "rtr-b", "rtr_c": "rtr-c", "srv": "srv-s"}
CHAIN_ADDRESSES = {"wan_host": "203.0.113.10", "rtr_a_wan": "203.0.113.1", "rtr_a_lan": "10.0.1.1",
                   "client": "10.0.1.2", "r2_wan": "203.0.113.2", "r2_lan": "10.0.3.1",
                   "r1_wan": "10.0.3.2", "r1_lan": "10.0.4.1", "srv": "10.0.4.2"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def table_name(prefix):
    require(type(prefix) is str and re.fullmatch(r"sn[0-9a-f]{6}", prefix) is not None,
            "invalid owned network prefix")
    return prefix + "_product"


def rules(prefix, router, case, ports, purpose="product"):
    table = table_name(prefix)
    require(case in PROFILES, "unreviewed router/case")
    profile = PROFILES[case]
    require(router in (("rtr_a", "rtr_b", "rtr_c") if profile.get("chain") else ("rtr_a", "rtr_b")),
            "unreviewed router/case")
    require(purpose in QUOTAS, "unreviewed traffic allocation")
    require(type(ports) is dict and set(ports) == {"dht", "relay", "transit"}, "fixture port inventory differs")
    require(all(type(value) is int and 1024 <= value <= 65535 for value in ports.values()),
            "invalid owned fixture port")
    # DHT uses UDP; relay and Ygg share TCP, so their listeners must be distinct.
    require(ports["relay"] != ports["transit"], "TCP fixture listeners overlap")
    if profile.get("chain") and router != "rtr_a":
        return chain_rules(prefix, router, ports, purpose)
    host = "10.0.1.2" if router == "rtr_a" else "10.0.2.2"
    wan_ip = "203.0.113.1" if router == "rtr_a" else "203.0.113.2"
    peer_wan = "203.0.113.2" if router == "rtr_a" else "203.0.113.1"
    # Source match of the NAT rules: one host, or its whole /24 when the case changes the host address at runtime.
    nat_source = host.rpartition(".")[0] + ".0/24" if profile.get("subnet") else host
    nat_udp = NAT_FLAVORS[profile.get("nat", "range")]
    blocked = profile["udp"] == "blocked"
    lines = [f"add table inet {table}"]
    for name in sorted(COUNTERS):
        lines.append(f"add counter inet {table} {name}")
    lines += [f"add quota inet {table} phase_budget {{ over {QUOTAS[purpose]} bytes }}",
              f"add chain inet {table} budget {{ type filter hook forward priority -300; policy accept; }}",
              f"add rule inet {table} budget quota name phase_budget counter name quota_drop drop comment \"p13-budget\"",
              f"add chain inet {table} paths {{ type filter hook forward priority -200; policy accept; }}",
              f"add chain inet {table} lanin {{ type filter hook input priority -200; policy accept; }}",
              f"add chain inet {table} lanout {{ type filter hook output priority -200; policy accept; }}",
              f"add rule inet {table} paths meta nfproto ipv6 counter name ipv6_drop drop comment \"p13-no-ipv6\""]
    if profile.get("dht_drop") and router == "rtr_a":
        lines.append(f"add rule inet {table} paths ip daddr 203.0.113.10 udp dport {ports['dht']} counter name dht_drop drop comment \"p13-dht-block\"")
    if blocked:
        # Only the actual DHT socket is exempt, not established UDP connections.
        lines += [f"add rule inet {table} paths ip daddr 203.0.113.10 udp dport {ports['dht']} accept comment \"p13-dht-query\"",
                  f"add rule inet {table} paths ip saddr 203.0.113.10 udp sport {ports['dht']} accept comment \"p13-dht-reply\"",
                  f"add rule inet {table} paths meta l4proto udp counter name native_drop drop comment \"p13-native-block\""]
    allowed_tcp = profile["tcp_a"] if router == "rtr_a" else ("relay", "transit")
    for service, counter in (("relay", "relay_tcp"), ("transit", "ygg_tcp")):
        if service in allowed_tcp:
            port = ports[service]
            lines += [f"add rule inet {table} paths ip daddr 203.0.113.10 tcp dport {port} counter name {counter} accept comment \"p13-owned-tcp-query\"",
                      f"add rule inet {table} paths ip saddr 203.0.113.10 tcp sport {port} counter name {counter} accept comment \"p13-owned-tcp-reply\""]
    lines += [f"add rule inet {table} paths meta l4proto tcp counter name tcp_drop drop comment \"p13-other-tcp-block\"",
              f"add chain inet {table} natout {{ type nat hook postrouting priority 100; policy accept; }}",
              *([f"add rule inet {table} natout ip saddr {nat_source} ip protocol udp udp dport != {ports['dht']} counter name native_new comment \"p13-native-new\""]
                if profile.get("native_new") else []),
              f"add rule inet {table} natout ip saddr {nat_source} ip protocol udp counter name udp_nat {nat_udp} comment \"p13-udp-nat\"",
              f"add rule inet {table} natout ip saddr {nat_source} meta l4proto tcp counter name tcp_nat masquerade comment \"p13-tcp-nat\"",
              # Independent packet-level observation after NAT: translated non-DHT UDP toward the WAN host.
              f"add chain inet {table} seen {{ type filter hook postrouting priority 200; policy accept; }}",
              f"add rule inet {table} seen ip saddr {wan_ip} ip daddr 203.0.113.10 udp sport 41010-41020 udp dport != {ports['dht']} "
              f"ct status snat counter name native_snat comment \"p13-snat-seen\""]
    if profile.get("peer"):
        # Native UDP between the two routers: translated on the way out (any non-DHT port) and de-translated on the way in.
        lines += [f"add rule inet {table} seen ip saddr {wan_ip} meta l4proto udp udp dport != {ports['dht']} ct status snat counter name native_out comment \"p13-native-out\"",
                  f"add rule inet {table} seen ip saddr {wan_ip} ip daddr {peer_wan} meta l4proto udp ct status snat counter name peer_sent comment \"p13-peer-sent\""]
        if profile.get("shifted_guard") and router == "rtr_b":
            lines.append(f"add rule inet {table} paths ip saddr {peer_wan} ip daddr {host} meta l4proto udp counter name shifted_alt drop comment \"p13-shifted-alt\"")
        lines.append(f"add rule inet {table} paths ip saddr {peer_wan} ip daddr {host} meta l4proto udp counter name peer_recv comment \"p13-peer-recv\"")
    if profile.get("hole"):
        # UDP addressed to the router itself: a reply that no longer matches a NAT entry (the hole is gone).
        lines.append(f"add rule inet {table} lanin ip daddr {wan_ip} meta l4proto udp counter name hole_in comment \"p13-hole-in\"")
    if profile.get("stateful"):
        # Dropped before conntrack confirmation, so an early peer packet creates no entry; counted with the hole observation.
        lines.append(f"add rule inet {table} lanin ip daddr {wan_ip} meta l4proto udp counter name hole_in drop comment \"p13-stateful-in\"")
    if profile.get("lan"):
        # LAN: Client (rtr_a ns) and Server (rtr_b ns) share one segment; count it on input, block the Client's Ygg dial on output.
        source, target = ("203.0.113.2", "203.0.113.1") if router == "rtr_a" else ("203.0.113.1", "203.0.113.2")
        lines.append(f"add rule inet {table} lanin ip saddr {source} ip daddr {target} meta l4proto udp counter name lan_native comment \"p13-lan-native\"")
        # Sender side of the same traffic: separates "never sent" from "sent but not delivered".
        lines.append(f"add rule inet {table} lanout ip saddr {target} ip daddr {source} meta l4proto udp counter name lan_sent comment \"p13-lan-sent\"")
        if router == "rtr_a":
            lines.append(f"add rule inet {table} lanout ip daddr 203.0.113.10 tcp dport {ports['transit']} counter name tcp_drop drop comment \"p13-lan-ygg-block\"")
        if profile.get("v6"):
            mine, theirs = V6[router], V6["rtr_b" if router == "rtr_a" else "rtr_a"]
            lines += [f"add rule inet {table} lanin ip6 saddr {theirs} ip6 daddr {mine} meta l4proto udp counter name lan6_native comment \"p13-lan6-native\"",
                      f"add rule inet {table} lanout ip6 saddr {mine} ip6 daddr {theirs} meta l4proto udp counter name lan6_sent comment \"p13-lan6-sent\""]
    return "\n".join(lines) + "\n"


def shifted_guard_rule(prefix, internal, external, wan_ip="203.0.113.2", peer_ip="203.0.113.1", server_ip="10.0.2.2"):
    """Render the exact shifted MAP guard, installed at the head of Router-B paths before publication/client traffic."""
    table = table_name(prefix)
    require(type(internal) is int and 30000 <= internal <= 65535 and external == 29999,
            "unreviewed shifted PCP tuple")
    require((wan_ip, peer_ip, server_ip) == ("203.0.113.2", "203.0.113.1", "10.0.2.2"),
            "shifted guard addresses differ from the owned Router-B topology")
    return (f"insert rule inet {table} paths ip saddr {peer_ip} ip daddr {server_ip} meta l4proto udp udp dport {internal} "
            f"ct original ip daddr {wan_ip} ct original proto-dst {external} ct status dnat counter name shifted_in "
            # Chain-head exact accept counts before the static alternate-drop and peer_recv rules.
            "accept comment \"p13-shifted-in\"\n")


def chain_plan(prefix):
    """The deterministic chain-group network plan: namespaces, links, addresses, host routes and forwarding routers."""
    require(re.fullmatch(r"sn[0-9a-f]{6}", prefix) is not None, "invalid owned network prefix")
    ns = {role: prefix + "-" + suffix for role, suffix in CHAIN_SUFFIXES.items()}
    a = CHAIN_ADDRESSES
    return {"namespaces": (ns["wan"], ns["rtr_a"], ns["host_a"], ns["rtr_b"], ns["rtr_c"], ns["srv"]),
            "links": ((ns["wan"], ns["rtr_a"]), (ns["rtr_a"], ns["host_a"]), (ns["wan"], ns["rtr_b"]),
                      (ns["rtr_b"], ns["rtr_c"]), (ns["rtr_c"], ns["srv"])),
            "addresses": ((ns["wan"], a["wan_host"] + "/24"), (ns["rtr_a"], a["rtr_a_wan"] + "/24"),
                          (ns["rtr_a"], a["rtr_a_lan"] + "/24"), (ns["host_a"], a["client"] + "/24"),
                          (ns["rtr_b"], a["r2_wan"] + "/24"), (ns["rtr_b"], a["r2_lan"] + "/24"),
                          (ns["rtr_c"], a["r1_wan"] + "/24"), (ns["rtr_c"], a["r1_lan"] + "/24"),
                          (ns["srv"], a["srv"] + "/24")),
            "routes": ((ns["host_a"], a["rtr_a_lan"]), (ns["srv"], a["r1_lan"]), (ns["rtr_c"], a["r2_lan"]),
                       (ns["rtr_a"], a["wan_host"]), (ns["rtr_b"], a["wan_host"])),
            "forward": (ns["rtr_a"], ns["rtr_b"], ns["rtr_c"])}


def chain_rules(prefix, router, ports, purpose="product"):
    """Static product-table rules of the chain group's two Server-side routers (leaf D).

    Each hop keeps the stateful mapped-case scaffolding and adds an alternate-ingress guard pair: UDP that a
    gateway DNAT translated toward the mapped target from the previous-hop router is counted as peer_recv and
    accepted, while any other translated ingress toward that target bypassed this hop's mapping and is dropped
    and counted as shifted_alt. R2 (`rtr_b`) holds the outer DNAT and masquerades the inner side; R1 (`rtr_c`)
    holds the inner DNAT and masquerades its LAN, so a Client datagram to the published outer endpoint crosses
    both routers and is counted at each.
    """
    table = table_name(prefix)
    require(router in ("rtr_b", "rtr_c"), "unreviewed chain router")
    require(purpose in QUOTAS, "unreviewed traffic allocation")
    require(type(ports) is dict and set(ports) == {"dht", "relay", "transit"}, "fixture port inventory differs")
    require(all(type(value) is int and 1024 <= value <= 65535 for value in ports.values()),
            "invalid owned fixture port")
    require(ports["relay"] != ports["transit"], "TCP fixture listeners overlap")
    wan, peer, behind, nexthop = {"rtr_b": ("203.0.113.2", "203.0.113.1", "10.0.3.2", "203.0.113.1"),
                                  "rtr_c": ("10.0.3.2", "203.0.113.1", "10.0.4.2", "10.0.3.1")}[router]
    lines = [f"add table inet {table}"]
    for name in sorted(COUNTERS):
        lines.append(f"add counter inet {table} {name}")
    lines += [f"add quota inet {table} phase_budget {{ over {QUOTAS[purpose]} bytes }}",
              f"add chain inet {table} budget {{ type filter hook forward priority -300; policy accept; }}",
              f"add rule inet {table} budget quota name phase_budget counter name quota_drop drop comment \"p13-budget\"",
              f"add chain inet {table} paths {{ type filter hook forward priority -200; policy accept; }}",
              f"add chain inet {table} lanin {{ type filter hook input priority -200; policy accept; }}",
              f"add chain inet {table} lanout {{ type filter hook output priority -200; policy accept; }}",
              f"add rule inet {table} paths meta nfproto ipv6 counter name ipv6_drop drop comment \"p13-no-ipv6\"",
              # Stateful gateway: unsolicited UDP addressed to the router itself is dropped before conntrack confirms.
              f"add rule inet {table} lanin ip daddr {wan} meta l4proto udp counter name hole_in drop comment \"p13-stateful-in\""]
    for service, counter in (("relay", "relay_tcp"), ("transit", "ygg_tcp")):
        port = ports[service]
        lines += [f"add rule inet {table} paths ip daddr 203.0.113.10 tcp dport {port} counter name {counter} accept comment \"p13-owned-tcp-query\"",
                  f"add rule inet {table} paths ip saddr 203.0.113.10 tcp sport {port} counter name {counter} accept comment \"p13-owned-tcp-reply\""]
    lines += [f"add rule inet {table} paths meta l4proto tcp counter name tcp_drop drop comment \"p13-other-tcp-block\"",
              f"add chain inet {table} natout {{ type nat hook postrouting priority 100; policy accept; }}",
              f"add rule inet {table} natout ip saddr {behind} ip protocol udp counter name udp_nat masquerade comment \"p13-udp-nat\"",
              f"add rule inet {table} natout ip saddr {behind} meta l4proto tcp counter name tcp_nat masquerade comment \"p13-tcp-nat\""]
    lines += [f"add chain inet {table} seen {{ type filter hook postrouting priority 200; policy accept; }}",
              f"add rule inet {table} seen ip saddr {wan} ip daddr 203.0.113.10 udp sport 41010-41020 udp dport != {ports['dht']} "
              f"ct status snat counter name native_snat comment \"p13-snat-seen\"",
              f"add rule inet {table} seen ip saddr {wan} meta l4proto udp udp dport != {ports['dht']} ct status snat counter name native_out comment \"p13-native-out\"",
              f"add rule inet {table} seen ip saddr {wan} ip daddr {nexthop} meta l4proto udp ct status snat counter name peer_sent comment \"p13-peer-sent\"",
              # Translated mapped ingress from the previous hop is counted and accepted; any other translated ingress
              # toward the mapped target reached this hop without its mapping and is dropped.
              f"add rule inet {table} paths ip saddr {peer} ip daddr {behind} meta l4proto udp ct status dnat counter name peer_recv accept comment \"p13-chain-in\"",
              f"add rule inet {table} paths ip daddr {behind} meta l4proto udp ct status dnat counter name shifted_alt drop comment \"p13-chain-alt\""]
    return "\n".join(lines) + "\n"


def commands(config, router, nft, ip):
    """Return argv only; the controller must own and bound each command's PID/I/O."""
    table = table_name(config.get("prefix"))
    require(router in ("rtr_a", "rtr_b", "rtr_c"), "only owned routers may change forwarding")
    expected = config["prefix"] + {"rtr_a": "-rtr-a", "rtr_b": "-rtr-b", "rtr_c": "-rtr-c"}[router]
    require(config.get("ns", {}).get(router) == expected, "foreign router namespace")
    require(all(type(path) is str and path.startswith("/") and "\0" not in path for path in (ip, nft)),
            "network tools require absolute verified Linux paths")
    prefix = [ip, "netns", "exec", expected]
    return {"ipv4_forward": prefix + ["/usr/sbin/sysctl", "-q", "-w", "net.ipv4.ip_forward=1"],
            "ipv6_forward": prefix + ["/usr/sbin/sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding=0"],
            "check_rules": prefix + [nft, "--check", "--file", "-"],
            "install_rules": prefix + [nft, "--file", "-"],
            "snapshot": prefix + [nft, "--json", "list", "table", "inet", table]}


def snapshot(document, prefix, purpose):
    """Validate named quota/counters and return immutable rules separately from usage."""
    table = table_name(prefix)
    require(purpose in QUOTAS and type(document) is dict, "unreviewed quota snapshot")
    entries = document.get("nftables")
    require(type(entries) is list and 1 <= len(entries) <= 96, "unbounded nft object inventory")
    counters, quotas, immutable, comments = {}, [], [], []
    for entry in entries:
        require(type(entry) is dict and len(entry) == 1, "malformed nft object")
        kind, raw = next(iter(entry.items()))
        if kind == "metainfo":
            continue
        require(kind in ("table", "chain", "rule", "counter", "quota") and type(raw) is dict,
                "unexpected nft object type")
        require(raw.get("family") == "inet", "nft family changed")
        require(raw.get("name") == table if kind == "table" else raw.get("table") == table,
                "nft object escaped its owned table")
        value = copy.deepcopy(raw)
        if kind == "counter":
            name = raw.get("name")
            require(name in COUNTERS and name not in counters, "missing/duplicate/foreign named counter")
            for field in ("packets", "bytes"):
                require(type(raw.get(field)) is int and raw[field] >= 0, "invalid nft counter value")
                value[field] = 0
            counters[name] = {key: raw[key] for key in ("packets", "bytes")}
        elif kind == "chain":
            require(raw.get("name") in CHAINS, "foreign nft chain")
            require((raw.get("type"), raw.get("hook"), raw.get("prio")) == CHAINS[raw["name"]]
                    and raw.get("policy") == "accept", "nft chain hook, priority or policy changed")
        elif kind == "rule":
            require(raw.get("chain") in CHAINS
                    and type(raw.get("expr")) is list and 1 <= len(raw["expr"]) <= 12,
                    "missing or unbounded installed rule expressions")
            comment = raw.get("comment", "")
            require(type(comment) is str and comment.startswith("p13-") and len(comment) <= 48,
                    "missing installed rule identity")
            comments.append(comment)
        elif kind == "quota":
            require(raw.get("name") == "phase_budget" and raw.get("bytes") == QUOTAS[purpose]
                    and type(raw.get("bytes")) is int and raw.get("inv") is True,
                    "kernel quota allocation or over-limit policy changed")
            require(type(raw.get("used")) is int and raw["used"] >= 0, "invalid kernel quota usage")
            quotas.append(raw["used"])
            value["used"] = 0
        immutable.append({kind: value})
    require(set(counters) == COUNTERS and len(quotas) == 1, "incomplete named quota/counter snapshot")
    require(sum("table" in item for item in immutable) == 1 and sum("chain" in item for item in immutable) == len(CHAINS)
            and {item["chain"]["name"] for item in immutable if "chain" in item} == set(CHAINS),
            "owned nft table/chain inventory changed")
    for comment in ("p13-budget", "p13-no-ipv6", "p13-other-tcp-block", "p13-udp-nat", "p13-tcp-nat", "p13-snat-seen"):
        require(comments.count(comment) == 1, "missing or duplicated installed rule identity")
    return {"immutable": immutable, "counters": counters, "quota_used": quotas[0], "comments": comments}


def verify(before, after, prefix, purpose, blocked=False, require_nat=False, require_drop=None, immutable_reference=None):
    require(not (blocked and require_nat), "blockade and NAT-positive expectations are exclusive")
    initial, final = snapshot(before, prefix, purpose), snapshot(after, prefix, purpose)
    reference = immutable_reference if immutable_reference is not None and type(immutable_reference) is dict and "immutable" in immutable_reference else initial
    if immutable_reference is not None and reference is initial:
        reference = snapshot(immutable_reference, prefix, purpose)
    require(reference["immutable"] == final["immutable"], "installed nft objects changed during the case")
    require(final["quota_used"] >= initial["quota_used"], "kernel quota usage rolled back")
    for name in COUNTERS:
        for field in ("packets", "bytes"):
            require(final["counters"][name][field] >= initial["counters"][name][field], "named nft counter rolled back")
    require(initial["quota_used"] == 0 and all(value == 0 for counter in initial["counters"].values() for value in counter.values()),
            "case did not start with fresh kernel budgets")
    require(final["quota_used"] < QUOTAS[purpose] and final["counters"]["quota_drop"]["packets"] == 0,
            "kernel traffic allocation exhausted; this is not a passing blockade")
    require(final["counters"]["ipv6_drop"]["packets"] == 0, "unexpected IPv6 forwarding attempt")
    if blocked:
        require(all(final["comments"].count(comment) == 1 for comment in
                    ("p13-native-block", "p13-dht-query", "p13-dht-reply")), "missing installed UDP blockade rules")
    if blocked:
        require(final["counters"]["native_snat"]["packets"] == 0, "non-DHT UDP escaped the blockade after NAT")
    if blocked if require_drop is None else require_drop:
        require(final["counters"]["native_drop"]["packets"] > 0, "blockade never observed a Native UDP attempt")
    if require_nat:
        require(final["counters"]["udp_nat"]["packets"] > 0, "Native positive lacks observed UDP NAT admission")
        require(final["counters"]["native_snat"]["packets"] > 0, "Native positive lacks translated non-DHT UDP toward the WAN host")
    return {"quota_used": final["quota_used"], "quota_limit": QUOTAS[purpose], "counters": final["counters"]}
