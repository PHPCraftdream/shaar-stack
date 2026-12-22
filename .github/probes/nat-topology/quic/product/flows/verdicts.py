"""Strict, per-class conclusions over raw case evidence; never trusts a bare exit status."""

from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "runtime"))
import contract  # noqa: E402
import natprobe  # noqa: E402
import peer  # noqa: E402

OBSERVE_NAMES = ("outside_fwd", "outside_out", "udp53", "tcp443")


def packets(counters, router, name):
    return counters[router][name]["packets"]


def no_outside_contact(result, chain=False):
    """F1: every router counter for destinations outside the owned address set is exactly zero. The one exception is
    the chain Server's TTL-limited walk: toward an outside address on UDP port 53 only, bounded, crossing R1 for sure
    (the evidence that the walk ran) and R2 at most, and never anything the routers themselves send."""
    expected = ("rtr_a", "rtr_b", "rtr_c") if chain else ("rtr_a", "rtr_b")
    watched = result.get("observe", {})
    contract.require(set(watched) == set(expected) and all(set(item) == set(OBSERVE_NAMES) for item in watched.values()),
                     "observation receipt missing or incomplete")
    for router, item in watched.items():
        if chain and router in ("rtr_b", "rtr_c"):
            contract.require(item["outside_out"] == 0 and item["tcp443"] == 0
                             and item["outside_fwd"] == item["udp53"] <= contract.TRACE_PROBE_CAP,
                             f"{router} forwarded traffic outside the owned set that is not the bounded chain trace")
        else:
            contract.require(all(value == 0 for value in item.values()),
                             f"observed traffic outside the owned address set at {router}")
    contract.require(not chain or watched["rtr_c"]["udp53"] >= 1, "the chain trace walk never crossed the inner router")
    detected = result.get("observe_calibration", [])
    contract.require(len(detected) == len(expected) and all(item["detected"]["outside_fwd"] >= 2 and item["detected"]["outside_out"] >= 2
                                                            for item in detected), "outside-destination detector was not proven live")


def nat_or_blocked(spec, counters, observed):
    if spec["net"] == "blocked":
        contract.require(packets(counters, "rtr_a", "native_drop") > 0, "no dropped Native UDP attempt")
        contract.require(all(packets(counters, router, "native_snat") == 0 for router in counters),
                         "non-DHT UDP escaped the blockade")
        return
    contract.require(packets(counters, "rtr_a", "udp_nat") > 0 and packets(counters, "rtr_a", "native_snat") > 0,
                     "no real Native NAT observed by nft counters")
    contract.require("native_nat_tuple" in observed or "native_nat_tuple_unavailable" in observed,
                     "conntrack tuple outcome must be recorded either way")


def lan(counters, result, spec):
    """E1: nothing was forwarded or translated, yet Native UDP crossed the segment in both directions."""
    for router in counters:
        contract.require(result["kernel"][router]["quota_used"] == 0, f"{router} forwarded traffic in the LAN case")
        for name in ("udp_nat", "tcp_nat", "native_snat", "native_drop"):
            contract.require(packets(counters, router, name) == 0, f"{router} {name} is nonzero in the LAN case")
        contract.require(packets(counters, router, "lan_native") > 0 and packets(counters, router, "lan_sent") > 0,
                         f"{router} sent or saw no Native UDP on the LAN segment")
    published = [item.rpartition(":")[0] for item in result["publication"]["native_addresses"]]
    contract.require(published == [contract.ip_for(spec["server_ns"])], f"published addresses differ from the segment address: {published}")


def dht_drop(counters):
    """C2: with every DHT query dropped the signal-mode Client still reached the Server; only Native can carry APP there."""
    contract.require(packets(counters, "rtr_a", "dht_drop") > 0, "the DHT block never observed a query")
    contract.require(packets(counters, "rtr_a", "udp_nat") > 0 and packets(counters, "rtr_a", "native_snat") > 0,
                     "no translated Native UDP although the APP succeeded without the DHT")


def segment_hosts(counters, result):
    """Segment hosts (LAN, IPv6): nothing was forwarded or translated by either router."""
    for router in counters:
        contract.require(result["kernel"][router]["quota_used"] == 0, f"{router} forwarded traffic in a segment case")
        for name in ("udp_nat", "tcp_nat", "native_snat", "native_drop"):
            contract.require(packets(counters, router, name) == 0, f"{router} {name} is nonzero in a segment case")


def ipv6(counters, result):
    """A2b: with IPv4 Native UDP dropped, IPv6 Native UDP crossed the segment both ways and carried the APP; the record lists the IPv6 address."""
    segment_hosts(counters, result)
    for router in counters:
        contract.require(packets(counters, router, "lan6_native") > 0 and packets(counters, router, "lan6_sent") > 0,
                         f"{router} sent or saw no IPv6 Native UDP on the segment")
        contract.require(packets(counters, router, "lan_native") == 0, f"{router} received IPv4 Native UDP although IPv4 was dropped")
    observed = result.get("observations", {}).get("ipv6", {})
    contract.require(observed.get("hint", "").startswith("[" + contract.V6["rtr_b"] + "]:") and "v4_block_drops" in observed,
                     "IPv6 hint or IPv4 block receipt missing")
    published = [item.rpartition(":")[0].strip("[]") for item in result["publication"]["native_addresses"]]
    contract.require(contract.V6["rtr_b"] in published, f"signed record lacks the Server's IPv6 address: {published}")


def perturb(result):
    """D2, D4: APP 2 recovered within the bound and the change was visible in the counters."""
    obs = result.get("observations", {}).get("perturb", {})
    contract.require(0 <= obs.get("recovery_seconds", -1) <= contract.RECOVERY_SECONDS and obs.get("app2", {}).get("reply_bytes", 0) > 0,
                     "recovery bound or APP 2 reply missing")
    contract.require(obs["growth"]["native_new"] > 0, "no new Native NAT mapping after the change")


def nat_mapping(result, flavor):
    """The live probe showed the intended mapping flavor on both routers (kept = source port preserved)."""
    total = len(natprobe.DEST_PORTS)
    kept, moved = (total, 0) if flavor == "cone" else (0, total)
    found = result.get("nat_calibration", [])
    contract.require(len(found) == 2 and all(item["flavor"] == flavor and item["kept"] == kept and item["moved"] == moved for item in found),
                     f"NAT probe does not show the {flavor} mapping on both routers")


def punch_control(result):
    """The fixture punch control ran and recorded its outcome (supporting evidence; a recorded miss does not decide the product verdict)."""
    found = result.get("punch_control") or {}
    contract.require(found.get("status") in ("pass", "fail") and len(found.get("receipts", [])) == 2, "fixture hole punch control was not recorded")


def dnat(spec, counters, result):
    """A5/A6: double NAT, Native UDP allowed. A direct Native path needs translated Native UDP between the routers both ways."""
    nat_mapping(result, spec["nat"])
    if spec["nat"] == "cone":
        punch_control(result)
    if spec["direct"]:
        # Flipped oracle: encodes the EXPECTED behaviour after the merged L4 punch; flipped only after a preserved
        # FAILED privileged run, never to force green.
        for router in counters:
            contract.require(packets(counters, router, "peer_sent") > 0 and packets(counters, router, "peer_recv") > 0,
                             f"{router} saw no translated Native UDP both ways between the routers (no hole punching)")
        if spec.get("norelay"):
            contract.require(packets(counters, "rtr_a", "ygg_tcp") > 0, "no Ygg TCP rendezvous traffic although the case has no relay")
        else:
            contract.require(packets(counters, "rtr_a", "ygg_tcp") == 0, "Ygg TCP carried traffic although it was denied")
        if spec.get("relay_punch"):
            contract.require(packets(counters, "rtr_a", "relay_tcp") > 0, "the relay carried no signaling although the rendezvous rides its circuit")
        lines = (result.get("markers") or {}).get("client_lines") or {}
        contract.require(contract.ROUTE_LINE in lines, "Client log lacks the native route line")
        contract.require("path=native" in lines[contract.ROUTE_LINE], "Client log lacks the native route line")
        contract.require(contract.PUNCH_DIRECT in lines, "Client log lacks a punch attempt that ended on the direct path")
        contract.require(contract.PUNCH_DIRECT in lines[contract.PUNCH_DIRECT], "Client punch did not end on the direct path")
        found = re.search(r"candidates=(\d+)", lines[contract.PUNCH_DIRECT])
        contract.require(found is not None and int(found.group(1)) >= 1, "Client punch had no candidates to dial")
        if spec.get("publish") == "encrypted":
            # The only record the Client could read was sealed, so a resolved record candidate proves the key opened it.
            record = re.search(r"candidates=record:(\d+),hint:\d+ resolve=(found|cached)", lines[contract.ROUTE_LINE])
            contract.require(record is not None and int(record.group(1)) >= 1,
                             "the Client route line shows no candidate from the sealed record: the key did not open it")
        return
    # The relay variants keep today's fail-closed oracle on purpose, also after leaf L4b: without a reflexive source on either
    # side there is no candidate to exchange, so a Server config naming a relay still produces today's behaviour.
    for router in counters:
        contract.require(packets(counters, router, "peer_recv") == 0, f"{router} received Native UDP from the other router: a direct path formed")
    ygg = packets(counters, "rtr_a", "ygg_tcp")
    if spec["ygg_client_blocked"]:
        contract.require(ygg == 0, "Ygg TCP carried traffic although it was denied")
    elif spec["mode"] == "standby":
        contract.require(ygg > 0, "standby APP succeeded without Ygg TCP traffic on the Client side")
    if spec.get("relay_first"):
        contract.require(packets(counters, "rtr_a", "dht_drop") > 0 and packets(counters, "rtr_a", "relay_tcp") > 0,
                         "the Client did not reach relay negotiation with its DHT queries dropped")
    if spec.get("dht_denied"):
        contract.require(packets(counters, "rtr_a", "dht_drop") > 0, "the DHT block never observed a query in the fail-closed guard")


def published_ports(result):
    """Ports of the addresses in the Server's signed record; the Server's own QUIC port is among them."""
    found = set()
    for item in result["publication"]["native_addresses"]:
        port = item.rpartition(":")[2]
        if port.isdigit():
            found.add(int(port))
    return found


def mapped(spec, counters, result):
    """DIRECT-T: the Server's router mapping, not the harness, decides whether the Client has a direct path (Ygg is closed to the Client)."""
    if spec.get("chain"):
        return chain(spec, counters, result)
    nat_mapping(result, "cone")
    gateway = (result.get("observations") or {}).get("gateway")
    contract.require(type(gateway) is dict and gateway.get("mode") == spec["gateway"] and type(gateway.get("events")) is list,
                     "PCP gateway receipt missing or of another mode")
    contract.require(gateway.get("dropped") == 0, "PCP gateway receipt lost events")
    ops = [item.get("op") for item in gateway["events"]]
    contract.require(packets(counters, "rtr_a", "ygg_tcp") == 0, "Ygg TCP carried traffic although it was denied")
    if spec["gateway"] == "refuse":
        contract.require("refused" in ops and not {"map", "renew", "delete"} & set(ops),
                         "the Server did not ask the gateway, or the gateway granted although it refuses")
        contract.require(gateway.get("hits", {}).get("packets") == 0 and gateway.get("active") == [], "a DNAT rule matched traffic although none was granted")
        contract.require(packets(counters, "rtr_b", "hole_in") > 0,
                         "the Server's router never saw the Client's unsolicited datagrams, so the control did not exercise the closed gateway")
        for router in counters:
            contract.require(packets(counters, router, "peer_recv") == 0, f"{router} received Native UDP from the other router: a direct path formed")
        return
    if spec["gateway"] == "shifted":
        shifted_gateway(spec, counters, result, gateway, ops)
        return
    granted = [item for item in gateway["events"] if item.get("op") in ("map", "renew")]
    ports = {item["port"] for item in granted}
    contract.require("map" in ops and len(ports) == 1 and "refused" not in ops, "the Server did not get exactly one mapped port from the gateway")
    port = next(iter(ports))
    contract.require(port in published_ports(result), "the mapped port is not a port of the Server's signed record")
    last_grant = max(index for index, item in enumerate(gateway["events"]) if item.get("op") in ("map", "renew"))
    contract.require(any(item.get("op") == "delete" and item.get("port") == port for item in gateway["events"][last_grant + 1:])
                     and gateway.get("active") == [], "the mapping was not deleted after the Server closed")
    hits = gateway.get("hits", {})
    contract.require(type(hits.get("packets")) is int and hits["packets"] > 0 and hits.get("bytes", 0) > 0,
                     "no traffic matched the DNAT rule of the mapping")
    contract.require(packets(counters, "rtr_a", "peer_sent") > 0 and packets(counters, "rtr_b", "peer_recv") > 0,
                     "no translated Native UDP crossed from the Client's router to the Server's router")
    lines = (result.get("markers") or {}).get("client_lines") or {}
    contract.require(contract.ROUTE_LINE in lines and "path=native" in lines[contract.ROUTE_LINE], "Client log lacks the native route line")


def shifted_gateway(spec, counters, result, gateway, ops):
    """Shifted leaf: the exact signed tuple V:q, the exact DNAT'd ingress guard and the reported-IP decoy decide the verdict.

    The PCP-reported external IP is fixture-only synthetic evidence (it never carries traffic); the DNAT match and
    the record entry both stay on V = the Router-B WAN address. A DNAT hit plus APP bytes alone would not prove the
    APP used the mapping, so the Router-B forwarding guard must count the exact translated flow and every alternate
    ingress must stay zero.
    """
    q, wan_ip = contract.SHIFTED_PORT, contract.ip_for("rtr_b_wan")
    granted = [item for item in gateway["events"] if item.get("op") in ("map", "renew")]
    # Tuple/grant binding first, before any count: every grant must carry exactly the one shifted p->q tuple.
    contract.require(all(item.get("external") == q and item["port"] != q for item in granted),
                     "a shifted grant violates the tuple/grant binding (exactly one mapping p->q, q != p, q below 30000)")
    ports = {item["port"] for item in granted}
    contract.require("map" in ops and len(ports) == 1 and "refused" not in ops,
                     "the Server did not get exactly one shifted mapping from the gateway")
    port = next(iter(ports))
    lifecycle = gateway["events"]
    lifecycle_shape = [(item.get("op"), item.get("port"), item.get("external")) for item in lifecycle]
    contract.require(bool(lifecycle_shape) and all(item.get("op") in ("map", "renew", "delete") for item in lifecycle)
                     and lifecycle_shape[0] == ("map", port, q)
                     and lifecycle_shape[-1] == ("delete", port, 0)
                     and all(item == ("renew", port, q) for item in lifecycle_shape[1:-1]),
                     "shifted PCP receipt requires MAP p/q, zero or more matching renewals, then delete p/0; no other lifecycle events")
    contract.require(port != q and q < 30000, "the shifted external port must differ from p and stay below 30000")
    contract.require(contract.names_endpoint(result["publication"], f"{wan_ip}:{q}"),
                     "the signed record lacks the exact shifted endpoint V:q as one entry")
    contract.require(not contract.names_endpoint(result["publication"], f"{wan_ip}:{port}"),
                     "the signed record must not name V:p even alongside V:q (replacement contract)")
    contract.require(spec.get("norelay") is True and spec.get("ygg_client_blocked") is True,
                     "shifted case contract must forbid relay configuration and Client-side Ygg TCP")
    observations = result.get("observations", {})
    contract.require(observations.get("client_relay_config") is False,
                     "shifted Client configuration must contain no relay fields")
    mapped = observations.get("shifted_map", {})
    contract.require(mapped.get("internal") == port and mapped.get("external") == q and mapped.get("wan") == wan_ip
                     and mapped.get("nonce") == gateway.get("nonce") and mapped.get("pid") == gateway.get("pid")
                     and type(mapped.get("pcp_nonce")) is str and contract.hex_value(mapped.get("pcp_nonce"), 24)
                     and all(item.get("pcp_nonce") == mapped.get("pcp_nonce")
                             for item in gateway["events"] if item.get("op") in ("map", "renew", "delete")),
                     "the installed shifted guard event does not match the receipt's case nonce/PID, PCP nonce and p/q/V tuple")
    contract.require(packets(counters, "rtr_a", "ygg_tcp") == 0 and packets(counters, "rtr_a", "relay_tcp") == 0,
                     "Client-side Ygg or relay TCP carried traffic in the shifted case")
    local_ip = contract.IPS["host_b"]
    contract.require(contract.names_endpoint(result["publication"], f"{local_ip}:{port}"),
                     "the signed record lacks the exact captured local Server tuple 10.0.2.2:p")
    contract.require(gateway.get("reported") == contract.SHIFTED_REPORTED_IP,
                     "the gateway receipt must store the fixture reported address separately")
    contract.require(not contract.names_endpoint(result["publication"], f"{contract.SHIFTED_REPORTED_IP}:{q}"),
                     "the PCP-reported synthetic decoy address must never appear as a record endpoint")
    contract.require(not contract.names_endpoint(result["publication"], f"198.51.100.9:{q}"),
                     "the other synthetic decoy address must never appear as a record endpoint")
    last_grant = max(index for index, item in enumerate(gateway["events"]) if item.get("op") in ("map", "renew"))
    contract.require(any(item.get("op") == "delete" and item.get("port") == port for item in gateway["events"][last_grant + 1:])
                     and gateway.get("active") == [], "the shifted mapping was not deleted after the Server closed")
    hits = gateway.get("hits", {})
    contract.require(type(hits.get("packets")) is int and hits["packets"] > 0 and hits.get("bytes", 0) > 0,
                     "no traffic matched the shifted DNAT rule")
    contract.require(packets(counters, "rtr_a", "peer_sent") > 0,
                     "no translated Native UDP left the Client's router")
    contract.require(packets(counters, "rtr_b", "shifted_in") > 0, "the exact shifted ingress guard never counted the DNAT'd flow")
    contract.require(packets(counters, "rtr_b", "shifted_alt") == 0, "an alternate Client-to-Server native ingress was not zero")
    app, target = observations.get("app", {}), observations.get("target", {})
    request_bytes = len(contract.REQUEST_PREFIX) + 32 + 4
    reply_bytes = len(contract.REPLY_PREFIX) + 32 + 4
    contract.require((app.get("request_bytes"), app.get("reply_bytes")) == (request_bytes, reply_bytes),
                     "shifted APP did not report exact request and reply bytes")
    contract.require((target.get("request_bytes"), target.get("reply_bytes")) == (request_bytes, reply_bytes),
                     "shifted fixed target did not report exact request and reply bytes")
    lines = (result.get("markers") or {}).get("client_lines") or {}
    contract.require(contract.ROUTE_LINE in lines and "path=native" in lines[contract.ROUTE_LINE], "Client log lacks the native route line")


def server_chain_lines(spec, result):
    """Leaf D: the Server's own typed outcome line names why the chain closed; every other outcome token is forbidden."""
    expected = contract.chain_expected_line(spec)
    contract.require(expected is not None, "chain specification lacks a declared Server outcome line")
    lines = (result.get("markers") or {}).get("server_lines") or {}
    contract.require(type(lines) is dict and expected in lines and type(lines[expected]) is str
                     and expected in lines[expected],
                     f"Server log lacks the expected chain outcome line: {expected}")
    for token in contract.chain_forbidden_tokens(expected):
        contract.require(token not in lines and not any(token in line for line in lines.values() if type(line) is str),
                         f"Server log carries a forbidden chain outcome token: {token}")


def chain_loss(spec, counters, result, inner, outer, inner_ops, outer_ops):
    """Chain loss: R1 grants then releases, R2 is switched to refuse, the Server reports the typed lost outcome and
    publishes a later signed record that no longer names the outer endpoint."""
    observations = result.get("observations", {})
    app = observations.get("app", {})
    request_bytes, reply_bytes = len(contract.REQUEST_PREFIX) + 32 + 4, len(contract.REPLY_PREFIX) + 32 + 4
    contract.require(app.get("denied") is False
                     and (app.get("request_bytes"), app.get("reply_bytes")) == (request_bytes, reply_bytes),
                     "APP 1 did not cross the outer endpoint with the exact payload")
    contract.require(set(inner_ops) <= {"map", "renew", "delete"} and "map" in inner_ops and "delete" in inner_ops
                     and inner_ops.index("map") < inner_ops.index("delete"),
                     "inner R1 receipt is not one mapping granted and then released")
    positions = [outer_ops.index(op) if op in outer_ops else -1 for op in ("map", "switch", "refused", "delete")]
    contract.require(all(index >= 0 for index in positions)
                     and all(left < right for left, right in zip(positions, positions[1:])),
                     "outer R2 receipt does not show map, switch, refused, delete in that strict order")
    inner_ports = {item["port"] for item in inner["events"] if item.get("op") in ("map", "renew")}
    outer_ports = {item["port"] for item in outer["events"] if item.get("op") in ("map", "renew")}
    contract.require(len(inner_ports) == 1 and len(outer_ports) == 1,
                     "the chain gateways did not grant exactly one mapped port per receipt")
    outer_port = next(iter(outer_ports))
    wan_ip, srv_ip = contract.ip_for("rtr_b_wan"), contract.ip_for("srv")
    inner_wan = contract.CHAIN_GATEWAYS["rtr_c"][1]
    live = result.get("publication", {})
    live_addresses = live.get("native_addresses")
    endpoint = f"{wan_ip}:{outer_port}"
    contract.require(type(live_addresses) is list and contract.names_endpoint(live, endpoint)
                     and live_addresses.count(endpoint) == 1,
                     "the live record lacks the exact outer chain endpoint as ONE entry")
    contract.require(contract.names_address(live, srv_ip),
                     "the live record lacks the local Server's own address")
    contract.require(not contract.names_address(live, inner_wan),
                     "the live record names the inner hop's private external address")
    loss = observations.get("chain_loss")
    contract.require(type(loss) is dict, "chain loss observations missing")
    expected = contract.chain_expected_line(spec)
    line = loss.get("loss_line")
    contract.require(expected is not None and type(line) is str and expected in line,
                     f"Server log lacks the expected chain loss outcome line: {expected}")
    contract.require(all(type(item) in (int, float) and 0 <= item <= contract.CHAIN_LOSS_SECONDS
                         for item in (loss.get("loss_seconds"), loss.get("withdrawal_seconds"))),
                     f"chain loss/withdrawal seconds must both lie within 0..{contract.CHAIN_LOSS_SECONDS}")
    withdrawal = loss.get("withdrawal")
    contract.require(type(withdrawal) is dict and type(withdrawal.get("sequence")) is int
                     and type(live.get("sequence")) is int and withdrawal["sequence"] > live["sequence"],
                     "withdrawal publication is missing or its sequence is not strictly later")
    addresses = withdrawal.get("native_addresses")
    contract.require(type(addresses) is list and 1 <= len(addresses) <= 4
                     and all(type(item) is str and 1 <= len(item) <= 100 for item in addresses),
                     "withdrawal publication lacks a bounded Native address list")
    contract.require(not contract.names_address(withdrawal, wan_ip)
                     and not contract.names_address(withdrawal, inner_wan),
                     "the withdrawal publication still names an outer chain address")
    local = [item for item in live_addresses
             if type(item) is str and item.rpartition(":")[0] == srv_ip]
    contract.require(bool(local) and all(contract.names_endpoint(withdrawal, item) for item in local),
                     "the withdrawal publication dropped a local Server tuple the live record carried")
    for name, receipt in (("inner", inner), ("outer", outer)):
        hits = receipt.get("hits", {})
        contract.require(type(hits.get("packets")) is int and hits["packets"] > 0
                         and type(hits.get("bytes")) is int and hits["bytes"] > 0,
                         f"no traffic matched the {name} chain DNAT rule")
        grants = [index for index, item in enumerate(receipt["events"]) if item.get("op") in ("map", "renew")]
        contract.require(bool(grants) and any(item.get("op") == "delete" for item in receipt["events"][max(grants) + 1:]),
                         f"the {name} chain mapping was not deleted after its last grant")
    contract.require(packets(counters, "rtr_a", "peer_sent") > 0
                     and all(packets(counters, router, "peer_recv") > 0 for router in ("rtr_b", "rtr_c")),
                     "translated Native UDP did not cross both chain hops before the loss")
    lines = (result.get("markers") or {}).get("client_lines") or {}
    contract.require(contract.ROUTE_LINE in lines and "path=native" in lines[contract.ROUTE_LINE],
                     "Client log lacks the native route line")


def chain(spec, counters, result):
    """Leaf D: the Server-side serial NAT of depth 2. A granted chain publishes the outer tuple (address AND port
    together as ONE record entry) and shows DNAT hits and translated UDP at BOTH Server-side routers; a refused or
    silent outer hop releases the inner grant, leaves no chain entry in the record and fails closed."""
    wan_ip, srv_ip = contract.ip_for("rtr_b_wan"), contract.ip_for("srv")
    inner_wan = contract.CHAIN_GATEWAYS["rtr_c"][1]
    observations = result.get("observations", {})
    outer, inner = observations.get("gateway"), observations.get("chain_inner")
    contract.require(type(outer) is dict and type(inner) is dict and outer.get("mode") == spec["gateway"]
                     and outer.get("dropped") == 0 and inner.get("dropped") == 0,
                     "chain gateway receipts missing, of another mode, or lost events")
    contract.require(packets(counters, "rtr_a", "ygg_tcp") == 0, "Ygg TCP carried traffic although it was denied")
    nat_mapping(result, "cone")
    server_chain_lines(spec, result)
    for receipt, expected in ((outer, contract.CHAIN_GATEWAY_PROTOCOLS[spec["chain"][1]]),
                              (inner, contract.CHAIN_GATEWAY_PROTOCOLS[spec["chain"][0]])):
        contract.require(receipt.get("protocol", "pcp") == expected, "a chain gateway answered the wrong protocol family")
        contract.require(receipt.get("active") == [], "teardown left an active mapping on a chain router")
    inner_ops = [item.get("op") for item in inner["events"]]
    outer_ops = [item.get("op") for item in outer["events"]]
    if spec.get("flow") == "chain-loss":
        return chain_loss(spec, counters, result, inner, outer, inner_ops, outer_ops)
    if spec["target_accepts"] == 0:
        # Refused or silent outer hop: no chain entry anywhere in the record, no translated UDP past either hop,
        # and the inner grant taken and released again.
        contract.require(not any(type(item) is str and item.rpartition(":")[0] in (wan_ip, inner_wan)
                                 for item in result["publication"]["native_addresses"]),
                         "the failed chain left a chain entry in the signed record")
        for router in ("rtr_b", "rtr_c"):
            contract.require(packets(counters, router, "peer_recv") == 0,
                             f"{router} received translated Native UDP although the outer chain hop is closed")
        contract.require("map" in inner_ops and "delete" in inner_ops, "the inner grant was not taken and released")
        if spec["gateway"] == "refuse":
            contract.require("refused" in outer_ops and not {"map", "renew", "delete"} & set(outer_ops)
                             and outer.get("hits", {}).get("packets") == 0,
                             "the outer gateway neither recorded its refusal nor matched no traffic")
        else:
            contract.require(outer["events"] == [] and "hits" not in outer,
                             "the silent outer hop recorded an answer datagram or a DNAT receipt")
        return
    ports = tuple({item["port"] for item in receipt["events"] if item.get("op") in ("map", "renew")}
                  for receipt in (inner, outer))
    contract.require(all("map" in ops and "refused" not in ops for ops in (inner_ops, outer_ops))
                     and all(len(set_) == 1 for set_ in ports),
                     "the chain gateways did not grant exactly one mapped port each")
    outer_port = ports[1].pop()
    ports[0].pop()
    endpoint = f"{wan_ip}:{outer_port}"
    contract.require(contract.names_endpoint(result["publication"], endpoint)
                     and result["publication"]["native_addresses"].count(endpoint) == 1,
                     "the signed record lacks the exact outer chain endpoint as ONE entry")
    contract.require(contract.names_address(result["publication"], srv_ip),
                     "the signed record lacks the Server's own local tuple")
    contract.require(not contract.names_address(result["publication"], inner_wan),
                     "the signed record names the inner hop's private external address")
    for receipt in (inner, outer):
        hits = receipt.get("hits", {})
        contract.require(type(hits.get("packets")) is int and hits["packets"] > 0 and hits.get("bytes", 0) > 0,
                         "no traffic matched a chain DNAT rule")
        last_grant = max(index for index, item in enumerate(receipt["events"]) if item.get("op") in ("map", "renew"))
        contract.require(any(item.get("op") == "delete" for item in receipt["events"][last_grant + 1:]),
                         "a chain mapping was not deleted after the Server closed")
    contract.require(packets(counters, "rtr_a", "peer_sent") > 0
                     and all(packets(counters, router, "peer_recv") > 0 for router in ("rtr_b", "rtr_c")),
                     "translated Native UDP did not cross both chain hops")
    lines = (result.get("markers") or {}).get("client_lines") or {}
    contract.require(contract.ROUTE_LINE in lines and "path=native" in lines[contract.ROUTE_LINE],
                     "Client log lacks the native route line")


def recover(result):
    """C7: the outage failed closed and ended the Client; a fresh Client succeeded after the blocks were lifted."""
    obs = result.get("observations", {}).get("outage", {})
    contract.require(obs.get("client1_exit") == 1 and obs.get("app_outage", {}).get("denied") is True
                     and obs["app_outage"]["reply_bytes"] == 0, "outage did not fail closed")
    contract.require(0 <= obs.get("recovery_seconds", -1) <= contract.RECOVERY_SECONDS and obs.get("app2", {}).get("reply_bytes", 0) > 0,
                     "recovery bound or APP 2 reply missing after the outage")


def relay_full(result):
    """C5: the Server ended by itself with the typed reservation error within the bound; no Client or APP existed."""
    obs = result.get("observations", {}).get("relay_full", {})
    contract.require(obs.get("server_exit") == 1 and contract.RESERVE_FAIL.decode("ascii") in obs.get("message", ""),
                     "Server did not end with the typed relay reservation failure")
    contract.require("app" not in result.get("observations", {}), "an APP ran although the Server never started")


def failover(spec, result, counters):
    contract.require(packets(counters, "rtr_a", "udp_nat") > 0 and packets(counters, "rtr_a", "native_snat") > 0,
                     "no real Native NAT observed by nft counters before the block")
    obs = result.get("observations", {}).get("failover", {})
    contract.require(obs.get("app1_native_snat_packets") is not None and obs.get("block_native_snat_packets") == 0,
                     "failover evidence missing or Native escaped the block")
    contract.require(obs["native_block_drops"]["rtr_a"]["packets"] > 0, "runtime block never dropped Native UDP")
    if spec["mode"] == "signal":
        contract.require(obs["app2"]["reply_bytes"] == 0 and obs["app2"]["denied"] is True, "signal APP did not fail closed")
        return
    contract.require(0 <= obs["failover_seconds"] <= contract.FAILOVER_SECONDS and obs["block_ygg_tcp_packets"] > 0,
                     "failover bound or Ygg traffic evidence missing")
    contract.require(0 <= obs["recovery_seconds"] <= contract.RECOVERY_SECONDS and obs["recovery_native_snat_packets"] > 0,
                     "recovery bound or Native traffic evidence missing")
    contract.require(all(obs[name]["reply_bytes"] > 0 for name in ("app2", "app3")), "failover/recovery APP lacks reply bytes")


def denied_key(result):
    observed = result.get("observations", {})
    contract.require(observed.get("client1_exit") == 0 and observed.get("app", {}).get("denied") is False
                     and observed.get("denied_app", {}).get("denied") is True
                     and observed["denied_app"]["reply_bytes"] == 0, "authorized control or key denial evidence missing")


def verify_class(spec, result, counters):
    """Class-specific conclusions after the common quota, identity, accept and exit checks."""
    net, observed = spec["net"], result.get("observations", {})
    no_outside_contact(result, chain=spec.get("chain") is not None)
    if net in ("nat", "blocked"):
        nat_or_blocked(spec, counters, observed)
    elif net == "lan":
        lan(counters, result, spec)
    elif net == "dht-drop":
        dht_drop(counters)
    elif net == "failover":
        failover(spec, result, counters)
    elif net == "ipv6":
        ipv6(counters, result)
    elif net == "dnat":
        dnat(spec, counters, result)
    elif net == "mapped":
        mapped(spec, counters, result)
    elif net == "relay":
        relay_full(result)
    elif net == "recover":
        recover(result)
    elif net == "peer":
        nat_mapping(result, spec["nat"])
        punch_control(result)
        peer.verdict(spec, counters, result)
    else:
        raise ValueError("unreviewed case class")
    if spec.get("flow") in ("hole", "switch"):
        perturb(result)
    if spec.get("flow") == "denied-key":
        denied_key(result)
