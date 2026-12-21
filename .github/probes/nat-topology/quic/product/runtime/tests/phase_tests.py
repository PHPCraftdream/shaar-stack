"""CI-only phase-driver contracts: strict evidence conclusions, budgets and owned script lifetime."""

import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

RUNTIME = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RUNTIME))
sys.path.insert(0, str(RUNTIME.parent))
import contract  # noqa: E402
import network  # noqa: E402
import phase  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
import workflow_tests as chainfix  # noqa: E402

NONCE, SOURCE, UID = "d" * 32, "a" * 40, 1001
# Every case x its routers x {product, fault} (the chain cases add inner router R1: 5 cases x 1 extra router x 2 purposes),
# 2 calibration tables, 2 NAT probes, the observation table and 3 dynamic blocks.
TOTAL_RULESETS = len(contract.CASES) * 2 * 2 + len(contract.CHAIN_CASES) * 2 + 2 + 2 + 1 + 3


def zero_counters():
    return {name: {"packets": 0, "bytes": 0} for name in network.COUNTERS}


def failover_record(spec):
    base = {"app1_native_snat_packets": 12, "block_native_snat_packets": 0, "block_ygg_tcp_packets": 9,
            "native_block_drops": {"rtr_a": {"packets": 5, "bytes": 500}, "rtr_b": {"packets": 0, "bytes": 0}}}
    if spec["mode"] == "signal":
        return {**base, "app2": {"denied": True, "reply_bytes": 0, "terminal": "reset"}}
    return {**base, "failover_seconds": 4.2, "recovery_seconds": 7.5, "recovery_native_snat_packets": 6,
            "app2": {"denied": False, "reply_bytes": 61}, "app3": {"denied": False, "reply_bytes": 61}}


def shifted_counter_vector(internal=40000, original_port=29999):
    exact = network.shifted_guard_rule("snaabbcc", 40000, 29999).strip().replace("insert rule", "add rule")
    static = network.rules("snaabbcc", "rtr_b", "dnat-mapped-shifted-signal", {
        "dht": 42001, "relay": 42002, "transit": 42003})
    rules = [line for line in (exact + "\n" + static).splitlines()
             if " paths " in line and any("counter name " + name in line for name in ("shifted_in", "shifted_alt", "peer_recv"))]
    packet = {"translated_port": internal, "original_ip": "203.0.113.2", "original_port": original_port, "dnat": True}
    return evaluate_guard_rules(rules, packet)[1]


def evaluate_guard_rules(rules, packet):
    """The shifted chain-guard rules applied to one packet: verdict plus per-counter match counts."""
    counters = {"shifted_in": 0, "shifted_alt": 0, "peer_recv": 0}
    for rule in rules:
        if "ip saddr 203.0.113.1" not in rule or "ip daddr 10.0.2.2" not in rule or "meta l4proto udp" not in rule:
            continue
        if "udp dport " in rule and int(rule.split("udp dport ", 1)[1].split()[0]) != packet["translated_port"]:
            continue
        if "ct original ip daddr " in rule and rule.split("ct original ip daddr ", 1)[1].split()[0] != packet["original_ip"]:
            continue
        if "ct original proto-dst " in rule and int(rule.split("ct original proto-dst ", 1)[1].split()[0]) != packet["original_port"]:
            continue
        if "ct status dnat" in rule and not packet["dnat"]:
            continue
        counters[rule.split("counter name ", 1)[1].split()[0]] += 1
        if " accept " in rule:
            return "accept", counters
        if " drop " in rule:
            return "drop", counters
    return "policy", counters


def evidence(case):
    spec = contract.CASES[case]
    net = spec["net"]
    routers = {router: {"quota_used": 1000, "quota_limit": network.QUOTAS["product"], "counters": zero_counters()}
               for router in network.routers(case)}
    observations = {"target": {"accepts": spec["target_accepts"]}, "app": {"denied": False}}
    publication = {"native_addresses": [contract.ip_for(spec["server_ns"]) + ":40000"]}
    result_extra = {}
    if net == "dnat":
        kept, moved = (3, 0) if spec["nat"] == "cone" else (0, 3)
        result_extra["nat_calibration"] = [{"router": router, "flavor": spec["nat"], "kept": kept, "moved": moved} for router in routers]
        if spec["nat"] == "cone":
            result_extra["punch_control"] = {"status": "pass", "receipts": [
                {"host": "host_a", "sent": 20, "received": 18, "first": ["203.0.113.2", 40100]},
                {"host": "host_b", "sent": 20, "received": 19, "first": ["203.0.113.1", 40100]}]}
        if spec.get("direct"):
            result_extra["markers"] = {"client": "composed startup: server_address=none",
                                       "client_lines": {contract.PUNCH_DIRECT: contract.PUNCH_TRACE + "2 outcome=direct elapsed_ms=120",
                                                        contract.ROUTE_LINE: contract.ROUTE_LINE + (
                                                            " candidates=record:1,hint:0 resolve=found elapsed_ms=12"
                                                            if spec.get("publish") == "encrypted" else " via 203.0.113.10")}}
        if spec.get("dht_denied"):
            routers["rtr_a"]["counters"]["dht_drop"]["packets"] = 3
        if spec["direct"]:
            for router in routers:
                routers[router]["counters"]["peer_sent"]["packets"] = 5
                routers[router]["counters"]["peer_recv"]["packets"] = 6
        elif not spec["ygg_client_blocked"] and spec["mode"] == "standby":
            routers["rtr_a"]["counters"]["ygg_tcp"]["packets"] = 9
        if spec.get("norelay"):
            routers["rtr_a"]["counters"]["ygg_tcp"]["packets"] = 9
        if spec.get("relay_first"):
            routers["rtr_a"]["counters"]["dht_drop"]["packets"] = 3
            routers["rtr_a"]["counters"]["relay_tcp"]["packets"] = 40
        if spec.get("relay_punch"):
            routers["rtr_a"]["counters"]["relay_tcp"]["packets"] = 40
    elif net == "mapped":
        result_extra["nat_calibration"] = [{"router": router, "flavor": "cone", "kept": 3, "moved": 0}
                                           for router in ("rtr_a", "rtr_b")]
        shifted = spec["gateway"] == "shifted"
        grant = spec["gateway"] in ("grant", "shifted")
        publication = {"native_addresses": [contract.ip_for(spec["server_ns"]) + ":40000",
                                            ("203.0.113.2:" + str(contract.SHIFTED_PORT)) if shifted else "203.0.113.2:40000"]}
        if shifted:
            events = [{"op": "map", "port": 40000, "external": contract.SHIFTED_PORT, "pcp_nonce": "c" * 24, "lifetime": 7200},
                      {"op": "renew", "port": 40000, "external": contract.SHIFTED_PORT, "pcp_nonce": "c" * 24, "lifetime": 7200},
                      {"op": "delete", "port": 40000, "external": 0, "pcp_nonce": "c" * 24, "lifetime": 0}]
        elif grant:
            events = [{"op": "map", "port": 40000, "lifetime": 7200}, {"op": "delete", "port": 40000, "lifetime": 0}]
        else:
            events = [{"op": "refused", "port": 40000, "lifetime": 7200}]
        gateway_receipt = {"role": "gateway", "nonce": NONCE, "pid": 77, "mode": spec["gateway"], "events": events,
                           "dropped": 0, "ignored": 0, "active": [],
                           "hits": {"packets": 9 if grant else 0, "bytes": 1200 if grant else 0}}
        if shifted:
            gateway_receipt["reported"] = contract.SHIFTED_REPORTED_IP
            observations["shifted_map"] = {"nonce": NONCE, "pcp_nonce": "c" * 24, "pid": 77, "internal": 40000,
                                           "external": contract.SHIFTED_PORT, "wan": "203.0.113.2"}
        observations["gateway"] = gateway_receipt
        if grant:
            routers["rtr_a"]["counters"]["peer_sent"]["packets"] = 5
            if not shifted:
                routers["rtr_b"]["counters"]["peer_recv"]["packets"] = 6
            if shifted:
                routers["rtr_b"]["counters"].update({name: {"packets": value, "bytes": 0}
                                                      for name, value in shifted_counter_vector().items()})
            result_extra["markers"] = {"client": "composed startup: server_address=none", "client_lines": {
                contract.ROUTE_LINE: contract.ROUTE_LINE + " candidates=record:1,hint:0 resolve=found elapsed_ms=12"}}
        else:
            routers["rtr_b"]["counters"]["hole_in"]["packets"] = 4
        if shifted:
            shifted_app = {"request_bytes": len(contract.REQUEST_PREFIX) + 32 + 4, "reply_bytes": len(contract.REPLY_PREFIX) + 32 + 4}
            observations["app"].update(shifted_app)
            observations["app"]["denied"] = False
            observations["target"] = {"accepts": 1, "request_bytes": shifted_app["request_bytes"], "reply_bytes": shifted_app["reply_bytes"]}
            observations["client_relay_config"] = False
        if spec.get("chain"):
            chainfix.chain_evidence(spec, routers, observations, publication, result_extra)
    elif net == "relay":
        observations = {"target": {"accepts": 0}, "relay_full":{"server_exit": 1, "seconds": 31.0,
                                                                  "message": "shaar-server: composed startup: relay reservation failed at startup"}}
    elif net == "recover":
        observations["outage"] = {"client1_exit": 1, "app_outage": {"denied": True, "reply_bytes": 0, "terminal": "reset"},
                                  "recovery_seconds": 6.5, "app2": {"denied": False, "reply_bytes": 61}}
    elif net == "ipv6":
        for router in routers:
            routers[router]["quota_used"] = 0
            routers[router]["counters"]["lan6_native"]["packets"] = 7
            routers[router]["counters"]["lan6_sent"]["packets"] = 7
        publication = {"native_addresses": ["203.0.113.2:40000", "[2001:db8:13::2]:40001"]}
        observations["ipv6"] = {"hint": "[2001:db8:13::2]:40001",
                                "v4_block_drops": {"rtr_a": {"packets": 4, "bytes": 400}, "rtr_b": {"packets": 0, "bytes": 0}}}
    if net == "blocked":
        routers["rtr_a"]["counters"]["native_drop"]["packets"] = 3
    elif net in ("nat", "failover"):
        routers["rtr_a"]["counters"]["udp_nat"]["packets"] = 4
        routers["rtr_a"]["counters"]["native_snat"]["packets"] = 2
        if net == "nat":
            observations["native_nat_tuple"] = {"orig": {}, "reply": {}}
        else:
            observations["failover"] = failover_record(spec)
    elif net == "lan":
        for router in routers:
            routers[router]["quota_used"] = 0
            routers[router]["counters"]["lan_native"]["packets"] = 7
            routers[router]["counters"]["lan_sent"]["packets"] = 7
    elif net == "dht-drop":
        routers["rtr_a"]["counters"]["dht_drop"]["packets"] = 3
        routers["rtr_a"]["counters"]["udp_nat"]["packets"] = 4
        routers["rtr_a"]["counters"]["native_snat"]["packets"] = 2
    if spec.get("flow") in ("hole", "switch"):
        observations["perturb"] = {"kind": "nat-state-flush", "recovery_seconds": 8.0, "app2": {"denied": False, "reply_bytes": 61},
                                   "growth": {"native_new": 2, "native_snat": 5}}
    if spec.get("flow") == "denied-key":
        observations.update(client1_exit=0, denied_app={"denied": True, "reply_bytes": 0})
    identities = {name: {"uid": UID, "capabilities": 0} for name in contract.identity_roles(spec)}
    detector = {"outside_fwd": 3, "outside_out": 3, "udp53": 2, "tcp443": 2}
    return {"status": "pass", "case": case, "purpose": "product", "source_revision": SOURCE,
            "config": {"nonce": NONCE, "helper_uid": UID}, "normal_native_gate_enabled": False,
            "case_result": {"quota_calibration": [{"passed": p, "dropped": d}
                                                  for p, d in ((8, 16), (7, 17), (9, 15))][:len(routers)],
                            "kernel": routers, "observations": observations, "publication": publication,
                            "client_exit": contract.final_client_exit(spec), "identities": identities, **result_extra,
                            "observe": {router: {name: (2 if spec.get("chain") and router == "rtr_c" and name in ("outside_fwd", "udp53") else 0) for name in detector} for router in routers},
                            "observe_calibration": [{"router": router, "detected": dict(detector)} for router in routers],
                            "forwarded_bytes": 2000, "active_seconds": 12.5}}


MAPPED_GRANT = ("peer-recv", "peer-sent", "no-route-line", "no-markers", "route-relay", "no-map", "two-ports", "port-not-published",
                "not-deleted", "no-hits", "late-refusal")
MAPPED_REFUSE = ("direct-path", "granted-anyway", "rule-matched", "closed-gateway-unseen", "never-asked")
MAPPED_MUTATIONS = ("no-gateway-receipt", "gateway-mode", "lost-events", "no-map", "two-ports", "port-not-published", "not-deleted",
                    "no-hits", "late-refusal", "granted-anyway", "rule-matched", "closed-gateway-unseen", "never-asked")
SHIFTED_COMMON_MUTATIONS = tuple(item for item in MAPPED_MUTATIONS if item not in ("rule-matched", "closed-gateway-unseen"))
# Shifted-only evidence mutations use disjoint names from both legacy mutation sets.
SHIFTED_MUTATIONS = ("shifted-vp", "shifted-reported", "shifted-decoy", "shifted-second-grant", "shifted-split", "shifted-in-zero", "shifted-alt-hit",
                     "shifted-wrong-app-bytes", "shifted-wrong-target-bytes", "shifted-local-missing", "shifted-map-mismatch", "shifted-pcp-nonce")


def mutate_mapped(spec, result, counters, name):
    """One closed breakage of the mapped-port receipts (the PCP gateway's receipt, the record, the counters)."""
    gateway = result["observations"].get("gateway")
    if name == "no-gateway-receipt":
        del result["observations"]["gateway"]
    elif name == "gateway-mode":
        gateway["mode"] = "refuse" if spec["gateway"] == "grant" else "grant"
    elif name == "lost-events":
        gateway["dropped"] = 1
    elif name in ("no-map", "not-deleted"):
        gateway["events"] = gateway["events"][1:] if name == "no-map" else gateway["events"][:1]
    elif name == "two-ports":
        gateway["events"].insert(1, {"op": "map", "port": 40001, "lifetime": 7200})
    elif name == "port-not-published":
        result["publication"]["native_addresses"] = ["10.0.2.2:41000"]
    elif name in ("no-hits", "rule-matched"):
        gateway["hits"]["packets"] = 0 if name == "no-hits" else 3
    elif name == "late-refusal":
        gateway["events"].insert(1, {"op": "refused", "port": 40000, "lifetime": 7200})
    elif name == "granted-anyway":
        if spec.get("gateway") == "shifted":
            gateway["events"].insert(2, {"op": "map", "port": 40000, "external": contract.SHIFTED_PORT, "lifetime": 7200})
        else:
            gateway["events"].append({"op": "map", "port": 40000, "lifetime": 7200})
    elif name == "closed-gateway-unseen":
        counters["rtr_b"]["counters"]["hole_in"]["packets"] = 0
    elif name == "never-asked":
        gateway["events"] = []
    elif name == "shifted-vp":
        result["publication"]["native_addresses"].append("203.0.113.2:40000")
    elif name == "shifted-reported":
        result["publication"]["native_addresses"].append(contract.SHIFTED_REPORTED_IP + ":" + str(contract.SHIFTED_PORT))
    elif name == "shifted-decoy":
        result["publication"]["native_addresses"].append("198.51.100.9:" + str(contract.SHIFTED_PORT))
    elif name == "shifted-second-grant":
        gateway["events"].insert(1, {"op": "map", "port": 40001, "external": 31000, "lifetime": 7200})
        result["publication"]["native_addresses"].append("203.0.113.2:31000")
    elif name == "shifted-split":
        # V:q and local 10.0.2.2:p are split across entries; neither required tuple exists exactly.
        result["publication"]["native_addresses"] = ["10.0.2.2:29999", "203.0.113.2:40000"]
    elif name == "shifted-local-missing":
        # The correct public V:q is present, but the separately captured local Server tuple is absent.
        result["publication"]["native_addresses"] = ["203.0.113.2:29999"]
    elif name == "shifted-in-zero":
        counters["rtr_b"]["counters"]["shifted_in"]["packets"] = 0
    elif name == "shifted-alt-hit":
        counters["rtr_b"]["counters"]["shifted_alt"]["packets"] = 1
    elif name == "shifted-map-mismatch":
        result["observations"]["shifted_map"]["internal"] += 1
    elif name == "shifted-pcp-nonce":
        result["observations"]["gateway"]["events"][1]["pcp_nonce"] = "d" * 24
    elif name == "shifted-wrong-app-bytes":
        result["observations"]["app"]["reply_bytes"] -= 1
    elif name == "shifted-wrong-target-bytes":
        result["observations"]["target"]["request_bytes"] -= 1


def mutate(case, name):
    spec = contract.CASES[case]
    changed = copy.deepcopy(evidence(case))
    result = changed["case_result"]
    counters = result["kernel"]
    if name == "status":
        changed["status"] = "fail"
    elif name == "case":
        changed["case"] = "native-signal" if case != "native-signal" else "blocked-signal"
    elif name == "nonce":
        changed["config"]["nonce"] = "e" * 32
    elif name == "source":
        changed["source_revision"] = "b" * 40
    elif name == "purpose":
        changed["purpose"] = "fault"
    elif name == "gate":
        changed["normal_native_gate_enabled"] = True
    elif name == "calibration":
        result["quota_calibration"][1]["dropped"] = 0
    elif name == "exhausted":
        counters["rtr_b"]["quota_used"] = network.QUOTAS["product"]
    elif name == "router":
        del counters["rtr_b"]
    elif name == "accepts":
        result["observations"]["target"]["accepts"] = spec["target_accepts"] + 1
    elif name == "exit":
        result["client_exit"] = 1 - (contract.final_client_exit(spec) or 0)
    elif name == "uid":
        result["identities"]["server"]["uid"] = 0
    elif name == "caps":
        result["identities"]["wan"]["capabilities"] = 1
    elif name == "identity":
        del result["identities"]["server"]
    elif name == "outside":
        result["observe"]["rtr_a"]["outside_out"] = 1
    elif name == "outside-fwd":
        result["observe"]["rtr_b"]["udp53"] = 1
    elif name == "detector":
        result["observe_calibration"][0]["detected"]["outside_fwd"] = 0
    elif name == "native_drop":
        counters["rtr_a"]["counters"]["native_drop"]["packets"] = 0
    elif name == "escape":
        counters["rtr_b"]["counters"]["native_snat"]["packets"] = 1
    elif name == "native_snat":
        counters["rtr_a"]["counters"]["native_snat"]["packets"] = 0
    elif name == "udp_nat":
        counters["rtr_a"]["counters"]["udp_nat"]["packets"] = 0
    elif name == "tuple":
        del result["observations"]["native_nat_tuple"]
    elif name == "forwarded":
        counters["rtr_b"]["quota_used"] = 1
    elif name == "nat-hit":
        counters["rtr_a"]["counters"]["udp_nat"]["packets"] = 1
    elif name == "no-lan-traffic":
        counters["rtr_b"]["counters"]["lan_native"]["packets"] = 0
    elif name == "wrong-address":
        result["publication"]["native_addresses"] = ["198.51.100.1:40000"]
    elif name == "no-dht-drop":
        counters["rtr_a"]["counters"]["dht_drop"]["packets"] = 0
    elif name == "slow-failover":
        result["observations"]["failover"]["failover_seconds"] = contract.FAILOVER_SECONDS + 0.1
    elif name == "slow-recovery":
        result["observations"]["failover"]["recovery_seconds"] = contract.RECOVERY_SECONDS + 0.1
    elif name == "block-escape":
        result["observations"]["failover"]["block_native_snat_packets"] = 1
    elif name == "no-ygg":
        result["observations"]["failover"]["block_ygg_tcp_packets"] = 0
    elif name == "no-block-drop":
        result["observations"]["failover"]["native_block_drops"]["rtr_a"]["packets"] = 0
    elif name == "signal-reply":
        result["observations"]["failover"]["app2"]["reply_bytes"] = 5
    elif name == "denied-reply":
        result["observations"]["denied_app"]["reply_bytes"] = 5
    elif name == "control-exit":
        result["observations"]["client1_exit"] = 1
    elif name == "peer-recv":
        counters["rtr_b"]["counters"]["peer_recv"]["packets"] = 0
    elif name == "peer-sent":
        counters["rtr_a"]["counters"]["peer_sent"]["packets"] = 0
    elif name == "probe-flavor":
        result["nat_calibration"][0]["kept"] = 1
    elif name == "probe-missing":
        del result["nat_calibration"][1]
    elif name == "punch-missing":
        del result["punch_control"]
    elif name == "punch-garbled":
        result["punch_control"]["receipts"] = result["punch_control"]["receipts"][:1]
    elif name == "punch-unknown-status":
        result["punch_control"]["status"] = "skipped"
    elif name == "direct-path":
        counters["rtr_a"]["counters"]["peer_recv"]["packets"] = 1
    elif name == "no-relay-negotiation":
        counters["rtr_a"]["counters"]["relay_tcp"]["packets"] = 0
    elif name == "no-dht-drop-seen":
        counters["rtr_a"]["counters"]["dht_drop"]["packets"] = 0
    elif name == "no-route-line":
        del result["markers"]["client_lines"][contract.ROUTE_LINE]
    elif name == "no-punch-line":
        del result["markers"]["client_lines"][contract.PUNCH_DIRECT]
    elif name == "no-markers":
        del result["markers"]
    elif name == "no-record-candidate":
        result["markers"]["client_lines"][contract.ROUTE_LINE] = contract.ROUTE_LINE + " candidates=record:0,hint:0 resolve=found elapsed_ms=12"
    elif name == "route-relay":
        result["markers"]["client_lines"][contract.ROUTE_LINE] = contract.ROUTE_LINE.replace("native", "relay")
    elif name == "punch-fallback":
        result["markers"]["client_lines"][contract.PUNCH_DIRECT] = contract.PUNCH_TRACE + "2 outcome=fallback elapsed_ms=120"
    elif name == "punch-zero":
        result["markers"]["client_lines"][contract.PUNCH_DIRECT] = contract.PUNCH_TRACE + "0 outcome=direct elapsed_ms=120"
    elif name in MAPPED_MUTATIONS:
        mutate_mapped(spec, result, counters, name)
    elif spec.get("gateway") == "shifted" and name in SHIFTED_MUTATIONS:
        mutate_mapped(spec, result, counters, name)
    elif name == "ygg-used":
        counters["rtr_a"]["counters"]["ygg_tcp"]["packets"] = 1
    elif name == "ygg-missing":
        counters["rtr_a"]["counters"]["ygg_tcp"]["packets"] = 0
    elif name == "no-v6-traffic":
        counters["rtr_b"]["counters"]["lan6_native"]["packets"] = 0
    elif name == "no-v6-address":
        result["publication"]["native_addresses"] = ["203.0.113.2:40000"]
    elif name == "slow-perturb":
        result["observations"]["perturb"]["recovery_seconds"] = contract.RECOVERY_SECONDS + 0.1
    elif name == "no-new-mapping":
        result["observations"]["perturb"]["growth"]["native_new"] = 0
    elif name == "perturb-no-reply":
        result["observations"]["perturb"]["app2"]["reply_bytes"] = 0
    elif name == "ipv4-seen":
        counters["rtr_b"]["counters"]["lan_native"]["packets"] = 1
    elif name == "no-hint":
        result["observations"]["ipv6"]["hint"] = "203.0.113.2:40000"
    elif name == "no-block-receipt":
        del result["observations"]["ipv6"]["v4_block_drops"]
    elif name == "server-survived":
        result["observations"]["relay_full"]["server_exit"] = 0
    elif name == "untyped-failure":
        result["observations"]["relay_full"]["message"] = "shaar-server: some other error"
    elif name == "app-ran":
        result["observations"]["app"] = {"denied": False}
    elif name == "client-survived":
        result["observations"]["outage"]["client1_exit"] = 0
    elif name == "outage-reply":
        result["observations"]["outage"]["app_outage"]["reply_bytes"] = 5
    elif name == "slow-outage-recovery":
        result["observations"]["outage"]["recovery_seconds"] = contract.RECOVERY_SECONDS + 0.1
    elif name == "no-outage-recovery":
        result["observations"]["outage"]["app2"]["reply_bytes"] = 0
    return changed


MUTATIONS = {
    "common": ("status", "case", "nonce", "source", "purpose", "gate", "calibration", "exhausted", "router", "accepts",
               "exit", "uid", "caps", "identity", "outside", "outside-fwd", "detector"),
    "blocked": ("native_drop", "escape"),
    "nat": ("native_snat", "udp_nat", "tuple"),
    "lan": ("forwarded", "nat-hit", "no-lan-traffic", "wrong-address"),
    "dht-drop": ("no-dht-drop", "native_snat", "udp_nat"),
    "failover": ("native_snat", "udp_nat", "block-escape", "no-block-drop"),
    "dnat": ("probe-flavor", "probe-missing"),
    "mapped": ("probe-flavor", "probe-missing", "ygg-used", "no-gateway-receipt", "gateway-mode", "lost-events"),
    "ipv6": ("forwarded", "no-v6-traffic", "no-v6-address", "ipv4-seen", "no-hint", "no-block-receipt"),
    "relay": ("server-survived", "untyped-failure", "app-ran"),
    "recover": ("client-survived", "outage-reply", "slow-outage-recovery", "no-outage-recovery"),
    "flow:hole": ("slow-perturb", "no-new-mapping", "perturb-no-reply"),
}
MUTATIONS["flow:switch"] = MUTATIONS["flow:hole"]


class EvidenceTests(unittest.TestCase):
    def test_generated_router_b_rules_first_match_counts_exact_and_drops_alternates(self):
        exact = network.shifted_guard_rule("snaabbcc", 40000, 29999).strip().replace("insert rule", "add rule")
        static = network.rules("snaabbcc", "rtr_b", "dnat-mapped-shifted-signal", {
            "dht": 42001, "relay": 42002, "transit": 42003})
        rules = [line for line in (exact + "\n" + static).splitlines()
                 if " paths " in line and ("shifted_in" in line or "shifted_alt" in line or "peer_recv" in line)]

        def evaluate(packet):
            return evaluate_guard_rules(rules, packet)

        exact_vector = shifted_counter_vector()
        self.assertEqual(exact_vector, {"shifted_in": 1, "shifted_alt": 0, "peer_recv": 0})
        packet = {"translated_port": 40000, "original_ip": "203.0.113.2", "original_port": 29999, "dnat": True}
        self.assertEqual(evaluate(packet), ("accept", exact_vector))
        for mutation in ({"translated_port": 40001}, {"original_port": 31000}):
            self.assertEqual(evaluate({**packet, **mutation}),
                             ("drop", {"shifted_in": 0, "shifted_alt": 1, "peer_recv": 0}))

    def test_each_case_has_an_accepting_synthetic_record_and_closed_mutations(self):
        # Metadata verifier tests only; no namespace, kernel or product behavior is claimed here.
        for case, spec in contract.CASES.items():
            good = evidence(case)
            self.assertEqual(phase.verify_product_case(good, case, SOURCE, NONCE), {"forwarded_bytes": 2000, "active_seconds": 12.5})
            if spec.get("gateway") == "shifted":
                no_renewal = copy.deepcopy(good)
                no_renewal["case_result"]["observations"]["gateway"]["events"] = [
                    item for item in no_renewal["case_result"]["observations"]["gateway"]["events"]
                    if item.get("op") != "renew"]
                phase.verify_product_case(no_renewal, case, SOURCE, NONCE)
            if spec["net"] == "nat":
                # An unavailable conntrack tuple is recorded, never silently dropped; counters stay mandatory.
                softer = copy.deepcopy(good)
                softer["case_result"]["observations"]["native_nat_tuple_unavailable"] = "procfs absent"
                del softer["case_result"]["observations"]["native_nat_tuple"]
                phase.verify_product_case(softer, case, SOURCE, NONCE)
            names = MUTATIONS["common"] + MUTATIONS[spec["net"]]
            if spec["net"] == "failover":
                names += ("block-escape",) if spec["mode"] == "signal" else ("slow-failover", "slow-recovery", "no-ygg")
                names += ("signal-reply",) if spec["mode"] == "signal" else ()
            if spec["net"] == "dnat":
                names += ("peer-recv", "peer-sent", "ygg-missing" if spec.get("norelay") else "ygg-used") if spec["direct"] else ("direct-path",)
                names += ("no-route-line", "no-punch-line", "punch-fallback", "punch-zero", "no-markers", "route-relay") if spec["direct"] else ()
                names += ("ygg-missing",) if not spec["ygg_client_blocked"] and spec["mode"] == "standby" else ()
                names += ("ygg-used",) if spec["ygg_client_blocked"] and not spec["direct"] else ()
                names += ("punch-missing", "punch-garbled", "punch-unknown-status") if spec["nat"] == "cone" else ()
                names += ("no-relay-negotiation", "no-dht-drop-seen") if spec.get("relay_first") else ()
                names += ("no-relay-negotiation",) if spec.get("relay_punch") else ()
                names += ("no-dht-drop-seen",) if spec.get("dht_denied") else ()
                names += ("no-record-candidate",) if spec.get("publish") == "encrypted" else ()
            if spec["net"] == "mapped" and not spec.get("chain"):
                names += (MAPPED_GRANT if spec["gateway"] == "grant" else
                          MAPPED_REFUSE if spec["gateway"] == "refuse" else SHIFTED_COMMON_MUTATIONS + SHIFTED_MUTATIONS)
            names += MUTATIONS.get("flow:" + spec.get("flow", "single"), ())
            if spec.get("flow") == "denied-key":
                names += ("denied-reply", "control-exit")
            for name in names:
                with self.subTest(case=case, mutation=name):
                    if spec.get("gateway") == "shifted" and name in SHIFTED_COMMON_MUTATIONS + SHIFTED_MUTATIONS:
                        messages = {
                            "shifted-vp": "must not name V:p",
                            "shifted-reported": "PCP-reported synthetic decoy address",
                            "shifted-decoy": "other synthetic decoy address",
                            "shifted-second-grant": "tuple/grant binding",
                            "shifted-split": "exact shifted endpoint V:q",
                            "shifted-local-missing": "exact captured local Server tuple",
                            "shifted-map-mismatch": "installed shifted guard event does not match the receipt's case nonce/PID, PCP nonce and p/q/V tuple",
                            "shifted-pcp-nonce": "installed shifted guard event does not match the receipt's case nonce/PID, PCP nonce and p/q/V tuple",
                            "shifted-in-zero": "exact shifted ingress guard never counted",
                            "shifted-alt-hit": "alternate Client-to-Server native ingress",
                            "shifted-wrong-app-bytes": "shifted APP did not report exact request and reply bytes",
                            "shifted-wrong-target-bytes": "shifted fixed target did not report exact request and reply bytes",
                            "no-gateway-receipt": "PCP gateway receipt missing",
                            "gateway-mode": "PCP gateway receipt missing",
                            "lost-events": "PCP gateway receipt lost events",
                            "no-map": "exactly one shifted mapping",
                            "not-deleted": "MAP p/q, zero or more matching renewals, then delete p/0",
                            "two-ports": "tuple/grant binding",
                            "port-not-published": "exact shifted endpoint V:q",
                            "no-hits": "no traffic matched the shifted DNAT rule",
                            "late-refusal": "the Server did not get exactly one shifted mapping from the gateway",
                            "granted-anyway": "no other lifecycle events",
                            "never-asked": "exactly one shifted mapping",
                        }
                        with self.assertRaisesRegex((ValueError, KeyError, TypeError), messages[name]):
                            phase.verify_product_case(mutate(case, name), case, SOURCE, NONCE)
                    else:
                        with self.assertRaises((ValueError, KeyError, TypeError)):
                            phase.verify_product_case(mutate(case, name), case, SOURCE, NONCE)


    def test_validator_exits_become_recorded_problems_not_process_exits(self):
        self.assertIsNone(phase.guarded(lambda argv: argv == ["x"], "x"))
        def rejecting(_argv):
            raise SystemExit(2)
        self.assertIn("exit 2", phase.guarded(rejecting, "x"))


class PlanTests(unittest.TestCase):
    def test_plan_is_closed_sequential_and_within_the_privileged_budgets(self):
        self.assertEqual([entry[0] for entry in phase.PLAN],
                         ["setup-failure", "native-signal", "native-standby", "blocked-standby", "blocked-signal",
                          "lan-signal", "lan-standby", "relay-denied-signal", "failover-standby", "failover-signal",
                          "denied-blocked-standby", "dht-drop-signal", "outage-standby", "live-failure", "interruption"])
        self.assertEqual({entry[1] for entry in phase.PLAN}, {"setup-fault", "product", "fixture-fault", "interrupt"})
        self.assertEqual([entry[2] for entry in phase.PLAN if entry[1] == "product"], list(contract.CASES)[:12])
        products = sum(1 for entry in phase.PLAN if entry[1] == "product")
        controls = len(phase.PLAN) - products
        self.assertEqual((products, controls), (12, 3))
        self.assertEqual(len(contract.CASES), 44)
        # The worst case of every case at its ceiling does not fit 20 minutes; admission control refuses a case
        # that cannot finish, and the expected total (about 8 minutes) leaves the margin recorded in the contract.
        self.assertGreater(products * contract.CASE_SECONDS, contract.PHASE_SECONDS)
        self.assertGreaterEqual(contract.CASE_SECONDS, 150)
        self.assertEqual(phase.ALLOCATED_BYTES, 56 * 1024 * 1024)
        self.assertLessEqual(phase.ALLOCATED_BYTES, 64 * 1024 * 1024)
        self.assertEqual(phase.ARTIFACT_BYTES, 64 * 1024 * 1024)
        flags = {entry[0]: entry[3] for entry in phase.PLAN}
        self.assertEqual(flags["setup-failure"], ("--fault-inject-setup",))
        self.assertEqual(flags["live-failure"], ("--fault-inject-fixture",))

    def test_groups_cover_every_case_once_and_each_fits_the_privileged_budgets(self):
        self.assertEqual(set(phase.GROUPS), {"base", "nat", "faults", "punch", "mapped", "shifted", "chain"})
        self.assertIs(phase.GROUPS["base"], phase.PLAN)
        covered = []
        for group, plan in phase.GROUPS.items():
            with self.subTest(group=group):
                covered += [entry[2] for entry in plan if entry[1] == "product"]
                self.assertEqual((plan[0], plan[-2:]), (phase.PLAN[0], phase.PLAN[-2:]))
                self.assertEqual(len({entry[0] for entry in plan}), len(plan))
                self.assertLessEqual(phase.allocated(plan), 64 * 1024 * 1024)
                self.assertEqual({entry[1] for entry in plan} - {"product"}, {"setup-fault", "fixture-fault", "interrupt"})
        self.assertEqual(sorted(covered), sorted(contract.CASES))
        self.assertEqual(len(covered), len(contract.CASES))
        self.assertEqual(phase.allocated(phase.GROUPS["nat"]), 48 * 1024 * 1024)
        self.assertEqual(phase.allocated(phase.GROUPS["faults"]), 32 * 1024 * 1024)
        self.assertEqual(phase.allocated(phase.GROUPS["punch"]), 36 * 1024 * 1024)
        self.assertEqual(phase.allocated(phase.GROUPS["mapped"]), 20 * 1024 * 1024)
        self.assertEqual(phase.allocated(phase.GROUPS["shifted"]), 12 * 1024 * 1024)
        self.assertEqual(phase.allocated(phase.GROUPS["chain"]), 38 * 1024 * 1024)
        self.assertEqual([entry[2] for entry in phase.GROUPS["chain"] if entry[1] == "product"], list(phase.CHAIN_CASES))
        self.assertEqual([entry[2] for entry in phase.GROUPS["shifted"] if entry[1] == "product"], list(phase.SHIFTED_CASES))
        self.assertEqual([entry[2] for entry in phase.GROUPS["mapped"] if entry[1] == "product"], list(phase.MAPPED_CASES))
        punch_names = [entry[0] for entry in phase.GROUPS["punch"] if entry[1] == "product"]
        self.assertEqual(punch_names, list(phase.PUNCH_CASES))
        self.assertEqual([entry[2] for entry in phase.GROUPS["nat"] if entry[1] == "product"], list(phase.NAT_CASES))
        self.assertTrue({"dnat-cone-signal", "dnat-cone-standby"} <= set(phase.NAT_CASES))
        self.assertFalse({"dnat-cone-signal", "dnat-cone-standby"} & set(punch_names))
        # The slowest-by-design cases (outage recovery, typed Server failures) run last in their group.
        self.assertEqual([entry[0] for entry in phase.GROUPS["faults"]][-5:-2], ["recover-standby", "relay-full-signal", "relay-full-standby"])

    def test_artifact_accounting_counts_regular_files_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a").mkdir()
            (root / "a/one").write_bytes(b"12345")
            (root / "two").write_bytes(b"678")
            self.assertEqual(phase.tree_bytes(root), 8)


class PrecheckTests(unittest.TestCase):
    TOOLS = {"ip": "/usr/sbin/ip", "nft": "/usr/sbin/nft"}

    def test_inventory_is_every_generated_ruleset(self):
        names = [name for name, _ in phase.precheck_rulesets("snaabbcc")]
        self.assertEqual(len(names), TOTAL_RULESETS)
        self.assertEqual(len(set(names)), TOTAL_RULESETS)
        self.assertEqual(sum(name.startswith("calibration/") for name in names), 2)
        self.assertIn("observation", names)
        self.assertEqual(sum(name.startswith("dynamic/") for name in names), 3)
        self.assertEqual(sorted(name for name in names if name.startswith("natprobe/")), ["natprobe/cone", "natprobe/random"])
        for case in contract.CASES:
            for router in ("rtr_a", "rtr_b"):
                for purpose in ("product", "fault"):
                    self.assertIn(f"{case}/{router}/{purpose}", names)

    def run_precheck(self, reject=None):
        calls = []

        def checked(argv, deadline, data=None, what="x"):
            calls.append(("checked", argv[1:], what))
            return b""

        def run_tool(argv, deadline, data=None):
            calls.append(("check", argv, data))
            label = phase.precheck_rulesets("snaabbcc")[sum(c[0] == "check" for c in calls) - 1][0]
            return (1, b"", b"syntax error") if label == reject else (0, b"", b"")

        with mock.patch.object(phase.kernel, "checked", checked), mock.patch.object(phase.kernel, "run_tool", run_tool),                 mock.patch.object(phase.secrets, "token_hex", lambda size: "aabbcc"):
            summary = {}
            return summary, phase.run_precheck(summary, self.TOOLS), calls

    def test_all_rulesets_run_in_one_owned_namespace_that_is_removed(self):
        summary, ok, calls = self.run_precheck()
        self.assertTrue(ok)
        result = summary["syntax_precheck"]
        self.assertEqual((result["status"], len(result["checks"]), result["namespace_removed"]), ("pass", TOTAL_RULESETS, True))
        self.assertEqual(calls[0][1:], (["netns", "add", "snaabbcc-chk"], "syntax pre-check namespace"))
        self.assertEqual(calls[-1][1:], (["netns", "del", "snaabbcc-chk"], "syntax pre-check namespace removal"))
        checks = [call for call in calls if call[0] == "check"]
        self.assertEqual(len(checks), TOTAL_RULESETS)
        for _, argv, data in checks:
            self.assertEqual(argv[:6], ["/usr/sbin/ip", "netns", "exec", "snaabbcc-chk", "/usr/sbin/nft", "--check"])
            self.assertIn(b"add table inet", data)

    def test_first_rejection_aborts_immediately_and_still_removes_the_namespace(self):
        target = phase.precheck_rulesets("snaabbcc")[5][0]
        summary, ok, calls = self.run_precheck(reject=target)
        self.assertFalse(ok)
        result = summary["syntax_precheck"]
        self.assertEqual((result["status"], result["aborted_at"], len(result["checks"])), ("fail", target, 6))
        self.assertEqual(result["checks"][-1]["error"], "syntax error")
        self.assertTrue(result["namespace_removed"])
        self.assertEqual(calls[-1][1][:2], ["netns", "del"])

    def test_setup_errors_fail_the_gate_without_running_cases(self):
        def broken(argv, deadline, data=None, what="x"):
            raise RuntimeError("cannot add namespace")

        with mock.patch.object(phase.kernel, "checked", broken):
            summary = {}
            self.assertFalse(phase.run_precheck(summary, self.TOOLS))
        self.assertEqual(summary["syntax_precheck"]["status"], "fail")
        self.assertIn("cannot add namespace", summary["syntax_precheck"]["error"])


class ChainRulesTests(unittest.TestCase):
    def test_chain_plan_is_the_amended_serial_address_plan(self):
        self.assertEqual(network.chain_plan("snaabbcc"), {
            "namespaces": ("snaabbcc-wan", "snaabbcc-rtr-a", "snaabbcc-host-a", "snaabbcc-rtr-b", "snaabbcc-rtr-c", "snaabbcc-srv-s"),
            "links": (("snaabbcc-wan", "snaabbcc-rtr-a"), ("snaabbcc-rtr-a", "snaabbcc-host-a"), ("snaabbcc-wan", "snaabbcc-rtr-b"),
                      ("snaabbcc-rtr-b", "snaabbcc-rtr-c"), ("snaabbcc-rtr-c", "snaabbcc-srv-s")),
            "addresses": (("snaabbcc-wan", "203.0.113.10/24"), ("snaabbcc-rtr-a", "203.0.113.1/24"), ("snaabbcc-rtr-a", "10.0.1.1/24"),
                          ("snaabbcc-host-a", "10.0.1.2/24"), ("snaabbcc-rtr-b", "203.0.113.2/24"), ("snaabbcc-rtr-b", "10.0.3.1/24"),
                          ("snaabbcc-rtr-c", "10.0.3.2/24"), ("snaabbcc-rtr-c", "10.0.4.1/24"), ("snaabbcc-srv-s", "10.0.4.2/24")),
            "routes": (("snaabbcc-host-a", "10.0.1.1"), ("snaabbcc-srv-s", "10.0.4.1"), ("snaabbcc-rtr-c", "10.0.3.1"), ("snaabbcc-rtr-a", "203.0.113.10"), ("snaabbcc-rtr-b", "203.0.113.10")),
            "forward": ("snaabbcc-rtr-a", "snaabbcc-rtr-b", "snaabbcc-rtr-c")})
        with self.assertRaises(ValueError):
            network.chain_plan("short")

    def test_chain_router_static_rules_carry_the_hand_derived_addresses_and_verdicts(self):
        ports = {"dht": 42001, "relay": 42002, "transit": 42003}
        # Hand-copied from the amendment: own external address, previous-hop source, mapped target and next hop.
        roles = {"rtr_b": ("203.0.113.2", "203.0.113.1", "10.0.3.2", "203.0.113.1"),
                 "rtr_c": ("10.0.3.2", "203.0.113.1", "10.0.4.2", "10.0.3.1")}
        for router, (wan, peer, behind, nexthop) in roles.items():
            rendered = network.chain_rules("snaabbcc", router, ports).splitlines()
            expected = (
                f'add rule inet snaabbcc_product lanin ip daddr {wan} meta l4proto udp counter name hole_in drop comment "p13-stateful-in"',
                f'add rule inet snaabbcc_product natout ip saddr {behind} ip protocol udp counter name udp_nat masquerade comment "p13-udp-nat"',
                f'add rule inet snaabbcc_product natout ip saddr {behind} meta l4proto tcp counter name tcp_nat masquerade comment "p13-tcp-nat"',
                f'add rule inet snaabbcc_product seen ip saddr {wan} ip daddr 203.0.113.10 udp sport 41010-41020 udp dport != 42001 ct status snat counter name native_snat comment "p13-snat-seen"',
                f'add rule inet snaabbcc_product seen ip saddr {wan} meta l4proto udp udp dport != 42001 ct status snat counter name native_out comment "p13-native-out"',
                f'add rule inet snaabbcc_product seen ip saddr {wan} ip daddr {nexthop} meta l4proto udp ct status snat counter name peer_sent comment "p13-peer-sent"',
                f'add rule inet snaabbcc_product paths ip saddr {peer} ip daddr {behind} meta l4proto udp ct status dnat counter name peer_recv accept comment "p13-chain-in"',
                f'add rule inet snaabbcc_product paths ip daddr {behind} meta l4proto udp ct status dnat counter name shifted_alt drop comment "p13-chain-alt"')
            for line in expected:
                self.assertIn(line, rendered)
            drop = [index for index, line in enumerate(rendered) if "p13-chain-alt" in line][0]
            count = [index for index, line in enumerate(rendered) if "p13-chain-in" in line][0]
            self.assertLess(count, drop)
        with self.assertRaises(ValueError):
            network.chain_rules("snaabbcc", "rtr_a", ports)


if __name__ == "__main__":
    unittest.main()
