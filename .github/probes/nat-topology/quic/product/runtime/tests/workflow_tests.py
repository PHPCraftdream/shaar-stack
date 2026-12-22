"""CI-only text contracts for the explicit privileged-matrix dispatch; the workflow is never executed here."""

import importlib.util
from pathlib import Path
import copy
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[7]
WORKFLOW = ROOT / ".github/workflows/sdk-lock.yml"
JOB = "controlled-network-matrix"
MATRIX_IF = "    if: ${{ inputs.controlled_network_matrix && !inputs.controlled_network_preflight && !inputs.direct_feedback }}\n"

PRODUCT = ROOT / ".github/probes/nat-topology/quic/product"
for _path in (PRODUCT, PRODUCT / "runtime", PRODUCT / "flows"):
    sys.path.insert(0, str(_path))
import case as runcase  # noqa: E402
import contract  # noqa: E402
import controller  # noqa: E402
import network  # noqa: E402
import observe  # noqa: E402
import processes  # noqa: E402
import verdicts as checks  # noqa: E402


def jobs(text):
    body = text.split("\njobs:\n", 1)[1]
    starts = list(re.finditer(r"^  ([a-z][a-z0-9-]*):\s*$", body, re.MULTILINE))
    return {item[1]: body[item.end():starts[index + 1].start() if index + 1 < len(starts) else len(body)]
            for index, item in enumerate(starts)}


def steps(job):
    starts = list(re.finditer(r"^      - (?:name: (.+)|uses: (.+))$", job, re.MULTILINE))
    return [(item[1] or item[2], job[item.end():starts[index + 1].start() if index + 1 < len(starts) else len(job)])
            for index, item in enumerate(starts)]


def policy():
    spec = importlib.util.spec_from_file_location("matrix_policy", ROOT / ".github/ci/policy.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def chain_config(directory, case="chain-full-signal"):
    prefix = "snaabbcc"
    return {"prefix": prefix, "nonce": "a" * 32, "out_dir": str(directory), "run_pid": 42,
            "helper_uid": 1001, "helper_gid": 1001, "ip": dict(contract.CHAIN_IPS), "translated_ports": [41010, 41020],
            "ns": {name: prefix + "-" + suffix for name, suffix in contract.CHAIN_SUFFIXES.items()},
            "case": case}


def chain_run():
    run = object.__new__(runcase.Run)
    run.cfg = {"prefix": "snaabbcc", "ns": {name: "snaabbcc-" + suffix for name, suffix in contract.CHAIN_SUFFIXES.items()}}
    run.tools = {"ip": "/usr/sbin/ip", "nft": "/usr/sbin/nft", "python": "/usr/bin/python3"}
    run.nonce, run.hard, run.ev = "a" * 32, time.monotonic() + 60, {"observations": {}}
    run.sup = mock.Mock()
    return run


def loss_evidence(spec, observations, publication, outer):
    """Add the chain-loss synthetic observations: outer switch lifecycle, typed line, withdrawal, exact APP bytes."""
    request_bytes, reply_bytes = len(contract.REQUEST_PREFIX) + 32 + 4, len(contract.REPLY_PREFIX) + 32 + 4
    publication["sequence"] = 1
    outer["events"] = [{"op": "map", "port": 40000, "lifetime": 7200}, {"op": "switch", "port": 0, "lifetime": 0},
                       {"op": "refused", "port": 40000, "lifetime": 60}, {"op": "delete", "port": 40000, "lifetime": 0}]
    observations["app"] = {"denied": False, "request_bytes": request_bytes, "reply_bytes": reply_bytes}
    observations["chain_loss"] = {
        "loss_line": contract.chain_expected_line(spec), "loss_seconds": 30.0, "withdrawal_seconds": 31.0,
        "withdrawal": {"sequence": 2, "native_addresses": [contract.ip_for(spec["server_ns"]) + ":40000"]}}


def chain_evidence(spec, routers, observations, publication, result_extra):
    """Canned chain-group receipts for phase_tests.evidence: per-router grants, the record and R1/R2 counters.

    The mapped branch above is chain-blind (its `grant` flag reads only the OUTER gateway mode), so a closed chain
    case must undo its translated-UDP counters and route-line markers: a refused or silent outer hop publishes no
    chain entry and no translated Native UDP reaches either Server-side router."""
    inner_events = [{"op": "map", "port": 40000, "lifetime": 7200}, {"op": "delete", "port": 40000, "lifetime": 0}]
    inner = {"role": "gateway", "mode": "grant", "events": inner_events, "dropped": 0, "ignored": 0, "active": [],
             "hits": {"packets": 9, "bytes": 1200}}
    outer = dict(inner, events=[dict(item) for item in inner_events])
    for receipt, profile in ((inner, spec["chain"][0]), (outer, spec["chain"][1])):
        if contract.CHAIN_GATEWAY_PROTOCOLS[profile] != "pcp":
            receipt["protocol"] = receipt["events"][0]["protocol"] = contract.CHAIN_GATEWAY_PROTOCOLS[profile]
    grant = spec["chain"][1] not in ("none", "refuse")
    if not grant:
        outer = ({"role": "gateway", "mode": "grant", "events": [], "dropped": 0, "ignored": 0, "active": [],
                  "protocol": "none"} if spec["chain"][1] == "none" else
                 {"role": "gateway", "mode": "refuse", "events": [{"op": "refused", "port": 40000, "lifetime": 7200}],
                  "dropped": 0, "ignored": 0, "active": [], "hits": {"packets": 0, "bytes": 0}})
        publication["native_addresses"] = [contract.ip_for(spec["server_ns"]) + ":40000"]
        routers["rtr_a"]["counters"]["peer_sent"]["packets"] = 0
        routers["rtr_b"]["counters"]["peer_recv"]["packets"] = 0
        result_extra.pop("markers", None)
    else:
        routers["rtr_c"]["counters"]["peer_recv"]["packets"] = 6
    observations["gateway"], observations["chain_inner"] = outer, inner
    expected_line = contract.chain_expected_line(spec)
    if spec.get("flow") == "chain-loss":
        loss_evidence(spec, observations, publication, outer)
    result_extra.setdefault("markers", {})["server_lines"] = {expected_line: expected_line}


def grant_receipt(protocol):
    events = [{"op": "map", "port": 40000, "lifetime": 7200}, {"op": "delete", "port": 40000, "lifetime": 0}]
    receipt = {"role": "gateway", "mode": "grant", "events": events, "dropped": 0, "ignored": 0, "active": [],
               "hits": {"packets": 9, "bytes": 1200}}
    if protocol != "pcp":
        receipt["protocol"] = events[0]["protocol"] = protocol
    return receipt


def chain_vector(case):
    """Hand-derived passing receipts of one chain case: (counters, result) for verdicts.verify_class."""
    spec = contract.CASES[case]
    granted = spec["chain"][1] not in ("none", "refuse")
    inner = grant_receipt(contract.CHAIN_GATEWAY_PROTOCOLS[spec["chain"][0]])
    if granted:
        outer = grant_receipt(contract.CHAIN_GATEWAY_PROTOCOLS[spec["chain"][1]])
    elif spec["chain"][1] == "none":
        outer = {"role": "gateway", "mode": "grant", "events": [], "dropped": 0, "ignored": 0, "active": [], "protocol": "none"}
    else:
        outer = {"role": "gateway", "mode": "refuse", "events": [{"op": "refused", "port": 40000, "lifetime": 7200}],
                 "dropped": 0, "ignored": 0, "active": [], "hits": {"packets": 0, "bytes": 0}}
    counters = {router: {name: {"packets": 0, "bytes": 0} for name in network.COUNTERS}
                for router in ("rtr_a", "rtr_b", "rtr_c")}
    # The walk ends at TTL 3 (the WAN host is silent): TTL 2 and 3 cross rtr_c, only TTL 3 passes rtr_b's forward hook.
    observed = {router: {name: 0 for name in checks.OBSERVE_NAMES} for router in ("rtr_a", "rtr_b", "rtr_c")}
    observed["rtr_c"].update(outside_fwd=2, udp53=2)
    observed["rtr_b"].update(outside_fwd=1, udp53=1)
    expected_line = contract.chain_expected_line(spec)
    markers = {"server_lines": {expected_line: expected_line}}
    publication = {"native_addresses": [contract.ip_for("srv") + ":40000"] + (["203.0.113.2:40000"] if granted else [])}
    observations = {"gateway": outer, "chain_inner": inner}
    if spec.get("flow") == "chain-loss":
        loss_evidence(spec, observations, publication, outer)
    result = {"observe": observed,
              "observe_calibration": [{"detected": {"outside_fwd": 2, "outside_out": 2}} for _ in range(3)],
              "nat_calibration": [{"router": router, "flavor": "cone", "kept": 3, "moved": 0} for router in ("rtr_a", "rtr_b")],
              "publication": publication,
              "observations": observations,
              "markers": markers}
    if granted:
        counters["rtr_a"]["peer_sent"]["packets"] = 5
        counters["rtr_b"]["peer_recv"]["packets"] = 6
        counters["rtr_c"]["peer_recv"]["packets"] = 6
        markers["client_lines"] = {contract.ROUTE_LINE: contract.ROUTE_LINE + " via 203.0.113.2"}
    return counters, result


CHAIN_LOSS_MUTATIONS = ("loss-missing", "loss-line", "loss-slow", "loss-sequence", "loss-outer", "loss-inner", "loss-local")
CHAIN_MUTATIONS = ("chain-entry", "chain-inner-entry", "chain-inner-recv", "chain-outer-recv", "chain-active",
                   "chain-no-active", "chain-hits", "chain-inner-protocol", "chain-outer-protocol", "chain-inner-events",
                   "chain-missing-outer", "chain-missing-inner", "chain-observe", "chain-calibration",
                   "chain-no-walk", "chain-trace-tcp", "chain-trace-other", "chain-trace-cap", "chain-client-outside",
                   "chain-router-sent", "chain-marker-wrong-token", "chain-marker-missing",
                   "chain-marker-mapped-in-closed", "chain-marker-foreign-in-granted") + CHAIN_LOSS_MUTATIONS


# Marker mutations that exist only on one side of the granted/closed split; every other name applies to every case.
CHAIN_SIDED_MUTATIONS = {"chain-marker-mapped-in-closed": False, "chain-marker-foreign-in-granted": True}


def chain_mutation_applies(case, name):
    """Whether a named mutation targets this chain case's side of the verdict split."""
    if name in CHAIN_LOSS_MUTATIONS:
        return contract.CASES[case].get("flow") == "chain-loss"
    side = CHAIN_SIDED_MUTATIONS.get(name)
    granted = contract.CASES[case]["chain"][1] not in ("none", "refuse")
    return True if side is None else granted == side


def mutate_chain(case, counters, result, name):
    """One single-field breakage of the chain oracle; every name must fail every chain case it applies to."""
    granted = contract.CASES[case]["chain"][1] not in ("none", "refuse")
    outer, inner = result["observations"]["gateway"], result["observations"]["chain_inner"]
    loss = result["observations"].get("chain_loss")
    if name == "chain-entry":
        result["publication"]["native_addresses"].append("203.0.113.2:40000")
    elif name == "chain-inner-entry":
        result["publication"]["native_addresses"].append("10.0.3.2:40000")
    elif name in ("chain-inner-recv", "chain-outer-recv"):
        counters["rtr_c" if name == "chain-inner-recv" else "rtr_b"]["peer_recv"]["packets"] = 0 if granted else 1
    elif name == "chain-active":
        inner["active"] = [40000]
    elif name == "chain-no-active":
        outer.pop("active")
    elif name == "chain-hits":
        outer["hits"] = {"packets": 0 if granted else 9, "bytes": 0 if granted else 120}
    elif name in ("chain-inner-protocol", "chain-outer-protocol"):
        (inner if name == "chain-inner-protocol" else outer)["protocol"] = "upnp"
    elif name == "chain-inner-events":
        inner["events"] = inner["events"][1:]
    elif name == "chain-missing-outer":
        del result["observations"]["gateway"]
    elif name == "chain-missing-inner":
        del result["observations"]["chain_inner"]
    elif name == "chain-observe":
        del result["observe"]["rtr_c"]
    elif name == "chain-no-walk":
        result["observe"]["rtr_c"].update(outside_fwd=0, udp53=0)
    elif name == "chain-trace-tcp":
        result["observe"]["rtr_b"]["tcp443"] = 1
    elif name == "chain-trace-other":
        result["observe"]["rtr_b"]["outside_fwd"] = 2
    elif name == "chain-trace-cap":
        result["observe"]["rtr_c"].update(outside_fwd=contract.TRACE_PROBE_CAP + 1, udp53=contract.TRACE_PROBE_CAP + 1)
    elif name == "chain-client-outside":
        result["observe"]["rtr_a"].update(outside_fwd=1, udp53=1)
    elif name == "chain-router-sent":
        result["observe"]["rtr_c"]["outside_out"] = 1
    elif name == "chain-marker-wrong-token":
        expected = contract.chain_expected_line(contract.CASES[case])
        wrong = contract.CHAIN_MAPPED if expected != contract.CHAIN_MAPPED else contract.CHAIN_REFUSED_PCP_2
        del result["markers"]["server_lines"][expected]
        result["markers"]["server_lines"][wrong] = wrong
    elif name == "chain-marker-missing":
        del result["markers"]["server_lines"][contract.chain_expected_line(contract.CASES[case])]
    elif name == "chain-marker-mapped-in-closed":
        result["markers"]["server_lines"][contract.CHAIN_MAPPED] = contract.CHAIN_MAPPED
    elif name == "chain-marker-foreign-in-granted":
        result["markers"]["server_lines"][contract.CHAIN_REFUSED_PCP_2] = contract.CHAIN_REFUSED_PCP_2
    elif name == "loss-missing":
        del result["observations"]["chain_loss"]
    elif name == "loss-line":
        loss["loss_line"] = contract.CHAIN_REFUSED_PCP_2
    elif name == "loss-slow":
        loss["loss_seconds"] = contract.CHAIN_LOSS_SECONDS + 0.1
    elif name == "loss-sequence":
        loss["withdrawal"]["sequence"] = result["publication"]["sequence"]
    elif name in ("loss-outer", "loss-inner"):
        loss["withdrawal"]["native_addresses"].append("203.0.113.2:40000" if name == "loss-outer" else "10.0.3.2:40000")
    elif name == "loss-local":
        loss["withdrawal"]["native_addresses"] = ["203.0.113.1:40000"]
    else:
        result["observe_calibration"] = result["observe_calibration"][:2]


class ChainInventoryTests(unittest.TestCase):
    def test_chain_inventory_is_the_six_serial_namespaces_and_addresses(self):
        self.assertEqual(contract.CHAIN_SUFFIXES,
                         {"wan": "wan", "rtr_a": "rtr-a", "host_a": "host-a", "rtr_b": "rtr-b", "rtr_c": "rtr-c", "srv": "srv-s"})
        self.assertEqual(contract.CHAIN_SUFFIXES, network.CHAIN_SUFFIXES)
        self.assertEqual(contract.CHAIN_IPS, {"wan": "203.0.113.10", "rtr_a_wan": "203.0.113.1", "rtr_b_wan": "203.0.113.2",
                                              "host_a": "10.0.1.2", "rtr_c": "10.0.3.2", "srv": "10.0.4.2"})
        self.assertEqual(set(contract.CHAIN_SUFFIXES) & set(contract.SUFFIXES), {"wan", "rtr_a", "host_a", "rtr_b"})
        self.assertEqual(network.chain_plan("snaabbcc")["namespaces"],
                         tuple("snaabbcc-" + contract.CHAIN_SUFFIXES[key]
                               for key in ("wan", "rtr_a", "host_a", "rtr_b", "rtr_c", "srv")))
        self.assertEqual(set(network.routers("chain-full-signal")), {"rtr_a", "rtr_b", "rtr_c"})

    def test_validate_config_accepts_only_the_matching_inventory_per_group(self):
        allowed = Path(contract.__file__).resolve().parents[2] / "out"
        allowed.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=allowed) as directory:
            good = chain_config(directory)
            self.assertEqual(contract.validate_config(good, "a" * 40, "chain-full-signal"), Path(directory))
            for name, mutation in (("wan", {"wan": "default"}), ("srv-missing", None), ("srv-ip", {"srv": "192.0.2.9"})):
                changed = copy.deepcopy(good)
                if name == "srv-missing":
                    del changed["ns"]["srv"]
                elif name == "srv-ip":
                    changed["ip"]["srv"] = mutation["srv"]
                else:
                    changed["ns"].update(mutation)
                with self.subTest(mutation=name), self.assertRaises(ValueError):
                    contract.validate_config(changed, "a" * 40, "chain-full-signal")
            # The base inventory is not a chain inventory, and the chain inventory is not a base one.
            base = {**good, "ns": {key: "snaabbcc-" + suffix for key, suffix in contract.SUFFIXES.items()},
                    "ip": dict(contract.IPS)}
            with self.assertRaises(ValueError):
                contract.validate_config(base, "a" * 40, "chain-full-signal")
            with self.assertRaises(ValueError):
                contract.validate_config({**base, "ns": {key: "snaabbcc-" + suffix
                                                         for key, suffix in contract.CHAIN_SUFFIXES.items()}},
                                         "a" * 40, "native-signal")

    def test_the_chain_server_namespace_is_an_owned_product_role(self):
        config = {"prefix": "snaabbcc", "ns": {"srv": "snaabbcc-srv-s"}, "helper_uid": 1001, "helper_gid": 1002}
        argv = processes.namespace_command(config, "srv", "/opt/products/shaar-server", ["--config", "/w/s.ktav"],
                                           "/usr/sbin/ip", "/usr/sbin/setpriv")
        self.assertEqual(argv[:4], ["/usr/sbin/ip", "netns", "exec", "snaabbcc-srv-s"])
        with self.assertRaises(ValueError):
            processes.namespace_command({**config, "ns": {}}, "srv", "/x", [], "/usr/sbin/ip", "/usr/sbin/setpriv")
        with self.assertRaises(ValueError):
            processes.namespace_command({**config, "ns": {"rtr_b": "snaabbcc-rtr-b"}}, "rtr_b", "/x", [],
                                        "/usr/sbin/ip", "/usr/sbin/setpriv")


class ChainGatewayTests(unittest.TestCase):
    def test_profiles_map_to_exactly_one_gateway_answer_per_router(self):
        self.assertEqual(contract.CHAIN_GATEWAY_MODES, {"pcp": "grant", "natpmp": "grant", "refuse": "refuse", "none": "grant"})
        self.assertEqual(contract.CHAIN_GATEWAY_PROTOCOLS, {"pcp": "pcp", "natpmp": "natpmp", "refuse": "pcp", "none": "none"})
        self.assertEqual(contract.CHAIN_GATEWAYS,
                         {"rtr_b": ("10.0.3.1", "203.0.113.2", "10.0.3.2"), "rtr_c": ("10.0.4.1", "10.0.3.2", "10.0.4.2")})
        for name in contract.CHAIN_CASES:
            profiles = contract.CASES[name]["chain"]
            self.assertEqual(len(profiles), 2, name)
            self.assertTrue(all(profile in contract.CHAIN_GATEWAY_MODES for profile in profiles), name)

    def test_each_chain_gateway_starts_in_its_own_router_namespace_without_setpriv(self):
        for router, profile, mode, protocol in (("rtr_c", "pcp", "grant", "pcp"), ("rtr_b", "natpmp", "grant", "natpmp"),
                                                ("rtr_b", "refuse", "refuse", "pcp"), ("rtr_b", "none", "grant", "none")):
            with self.subTest(router=router, profile=profile):
                run, child = chain_run(), mock.Mock()
                child.process.pid = 77
                run.sup.spawn.return_value = child
                run.await_event = lambda guarded, kind, deadline, watch=(): {"role": "gateway", "nonce": "a" * 32,
                                                                             "pid": 77, "mode": mode, "protocol": protocol}
                self.assertIs(run.start_chain_gateway(router, profile), child)
                name, argv, environment = run.sup.spawn.call_args.args
                self.assertEqual(name, "gateway-" + router.replace("_", "-"))
                self.assertIsNotNone(processes.CHILD_NAME.fullmatch(name), name)
                self.assertEqual(environment, {"SHAAR_NAT_ROLE": "gateway", "SHAAR_NAT_NONCE": "a" * 32})
                self.assertEqual(argv[:4], ["/usr/sbin/ip", "netns", "exec", "snaabbcc-" + contract.CHAIN_SUFFIXES[router]])
                self.assertNotIn("setpriv", argv)
                self.assertNotIn("--max-lifetime", argv)
                self.assertEqual(argv[-10:], ["--listen", contract.CHAIN_GATEWAYS[router][0], "--wan", contract.CHAIN_GATEWAYS[router][1],
                                              "--client", contract.CHAIN_GATEWAYS[router][2], "--mode", mode, "--protocol", protocol])
                self.assertIn("gateway_privilege", run.ev["observations"])
                run.await_event = lambda guarded, kind, deadline, watch=(): {"role": "gateway", "nonce": "a" * 32, "pid": 78,
                                                                             "mode": mode, "protocol": "upnp"}
                with self.assertRaises(ValueError):
                    run.start_chain_gateway(router, profile)
        run, child = chain_run(), mock.Mock()
        child.process.pid, run.spec, run.gateways, run.sup.spawn.return_value = 77, contract.CASES["chain-loss-refused-signal"], {"rtr_b": child}, child
        run.await_event = lambda guarded, kind, deadline, watch=(): {"role": "gateway", "nonce": "a" * 32,
                                                                     "pid": 77, "mode": "grant", "protocol": "pcp"}
        self.assertIs(run.start_chain_gateway("rtr_b", "pcp"), child)
        self.assertEqual(run.sup.spawn.call_args.args[1][-4:], ["--protocol", "pcp", "--max-lifetime", "60"])
        run.switch_chain_gateway("rtr_b")
        run.sup.signal.assert_called_once_with(child, signal.SIGUSR1)

    def test_stop_chain_gateway_records_the_receipt_and_requires_a_clean_exit(self):
        run = chain_run()
        child = mock.Mock()
        run.gateways = {"rtr_c": child}
        receipt = {"role": "gateway", "mode": "grant", "events": [], "active": []}
        run.await_event = lambda guarded, kind, deadline, watch=(): receipt
        run.sup.wait.return_value = 0
        run.stop_chain_gateway("rtr_c")
        run.sup.interrupt.assert_called_once_with(child)
        self.assertEqual(run.ev["observations"]["chain_inner"], receipt)
        run.sup.wait.return_value = 1
        with self.assertRaises(ValueError):
            run.stop_chain_gateway("rtr_c")


class ChainOracleTests(unittest.TestCase):
    def test_each_chain_case_passes_only_on_its_exact_receipts(self):
        for case in contract.CHAIN_CASES:
            counters, result = chain_vector(case)
            names = [name for name in CHAIN_MUTATIONS if chain_mutation_applies(case, name)]
            loss_case = case == "chain-loss-refused-signal"
            self.assertEqual(len(names), len(CHAIN_MUTATIONS) - 1 - (0 if loss_case else len(CHAIN_LOSS_MUTATIONS)), case)
            with self.subTest(case=case):
                checks.verify_class(contract.CASES[case], copy.deepcopy(result), copy.deepcopy(counters))
                for name in names:
                    broken_result, broken_counters = copy.deepcopy(result), copy.deepcopy(counters)
                    mutate_chain(case, broken_counters, broken_result, name)
                    with self.subTest(mutation=name), self.assertRaises((ValueError, KeyError, TypeError)):
                        checks.verify_class(contract.CASES[case], broken_result, broken_counters)

    def test_the_silent_outer_hop_is_distinguished_from_the_refusal_only_by_its_receipt(self):
        counters, silent = chain_vector("chain-hop2-silent-signal")
        _, refused = chain_vector("chain-hop2-refused-signal")
        self.assertEqual(silent["observations"]["gateway"]["events"], [])
        self.assertNotIn("hits", silent["observations"]["gateway"])
        self.assertEqual(silent["observations"]["gateway"]["protocol"], "none")
        self.assertEqual(refused["observations"]["gateway"]["events"][0]["op"], "refused")
        self.assertEqual(refused["observations"]["gateway"]["hits"], {"packets": 0, "bytes": 0})
        # The refusal receipt answers (events, zero hits); the silent receipt has neither.
        muted = copy.deepcopy(refused)
        muted["observations"]["gateway"] = dict(muted["observations"]["gateway"], events=[], protocol="none", mode="grant")
        del muted["observations"]["gateway"]["hits"]
        muted["markers"] = copy.deepcopy(silent["markers"])
        checks.verify_class(contract.CASES["chain-hop2-silent-signal"], muted, copy.deepcopy(counters))
        with self.assertRaises(ValueError):
            checks.verify_class(contract.CASES["chain-hop2-silent-signal"], copy.deepcopy(refused), copy.deepcopy(counters))


class ChainMarkerTests(unittest.TestCase):
    """Leaf CHAIN-MARKER: the Server's typed outcome line is the chain verdict's own evidence."""

    def test_chain_cases_declare_expected_server_lines_and_other_outcome_tokens(self):
        self.assertEqual(contract.CHAIN_SERVER_LINES, {
            "chain-full-signal": "shaar: chain outcome=mapped",
            "chain-hop2-natpmp-only": "shaar: chain outcome=mapped",
            "chain-hop2-refused-signal": "shaar: chain outcome=refused protocol=pcp code=2",
            "chain-hop2-silent-signal": "shaar: chain outcome=silent-hop",
            "chain-loss-refused-signal": contract.CHAIN_LOST_REFUSED})
        self.assertEqual(set(contract.CHAIN_SERVER_LINES), set(contract.CHAIN_CASES))
        self.assertNotIn("outcome=mapped", contract.chain_forbidden_tokens(contract.CHAIN_LOST_REFUSED))
        self.assertIn("outcome=lost", contract.CHAIN_OUTCOME_TOKENS)
        for case in contract.CHAIN_CASES:
            spec = contract.CASES[case]
            expected = contract.CHAIN_SERVER_LINES[case]
            needles = contract.chain_server_needles(spec)
            self.assertEqual((contract.chain_expected_line(spec), needles[0]), (expected, expected))
            self.assertTrue(all(token not in expected for token in needles[1:]))
            self.assertEqual(len(set(needles)), len(needles))
        self.assertIsNone(contract.chain_expected_line(contract.CASES["native-signal"]))
        self.assertEqual(contract.chain_server_needles(contract.CASES["native-signal"]), ())

    def collector(self, case):
        run = object.__new__(runcase.Run)
        run.case, run.spec, run.hard, run.ev = case, contract.CASES[case], time.monotonic() + 60, {"markers": {}}
        run.limit = lambda seconds: run.hard
        run.sup = mock.Mock()
        return run

    def test_collect_server_lines_waits_for_the_expected_line_then_reads_captured_forbidden_lines(self):
        run = self.collector("chain-hop2-silent-signal")
        forbidden_line = "shaar: chain outcome=refused protocol=pcp code=2"
        run.server = types.SimpleNamespace(markers={contract.CHAIN_SILENT.encode("ascii"): contract.CHAIN_SILENT,
                                                    b"outcome=refused": forbidden_line, b"outcome=mapped": None})
        run.sup.mark.return_value = contract.CHAIN_SILENT
        run.collect_server_lines()
        self.assertEqual(run.ev["markers"]["server_lines"], {contract.CHAIN_SILENT: contract.CHAIN_SILENT,
                                                             "outcome=refused": forbidden_line})
        run.sup.mark.assert_called_once_with(run.server, contract.CHAIN_SILENT.encode("ascii"), run.hard)
        idle = self.collector("native-signal")
        idle.server = mock.Mock()
        idle.collect_server_lines()
        self.assertEqual(idle.ev["markers"], {})
        idle.sup.mark.assert_not_called()
        missing = self.collector("chain-hop2-silent-signal")
        missing.server = types.SimpleNamespace(markers={})
        missing.sup.mark.side_effect = RuntimeError("owned child ended before marker: server rc=0")
        with self.assertRaisesRegex(RuntimeError, "ended before marker"):
            missing.collect_server_lines()


class MatrixWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")
        self.job = jobs(self.text)[JOB]

    def test_dispatch_inputs_are_typed_default_off_and_exclusive(self):
        header = self.text.split("\njobs:\n", 1)[0]
        self.assertEqual(re.findall(r"^  ([a-z_]+):", header.split("\non:\n", 1)[1].split("\npermissions:", 1)[0], re.MULTILINE),
                         ["workflow_dispatch"])
        block = re.search(r"^      controlled_network_matrix:\n((?:        [^\n]*\n)+)", header, re.MULTILINE)[1]
        self.assertIn("        type: boolean\n", block)
        self.assertIn("        default: false\n", block)
        self.assertIn("permissions:\n  contents: read\n", header)
        gate = next(line for line in self.job.splitlines() if line.startswith("    if:"))
        self.assertEqual(gate + "\n", MATRIX_IF)
        for other in ("resolve", "direct-feedback"):
            self.assertIn("!inputs.controlled_network_matrix", jobs(self.text)[other])

    def test_group_input_is_a_closed_choice_passed_only_to_the_phase_step(self):
        header = self.text.split("\njobs:\n", 1)[0]
        block = re.search(r"^      controlled_network_group:\n((?:        [^\n]*\n)+)", header, re.MULTILINE)[1]
        self.assertIn("        type: choice\n", block)
        self.assertEqual(re.findall(r"^          - (\w+)$", block, re.MULTILINE), ["base", "nat", "faults", "punch", "mapped", "shifted", "chain", "peer"])
        self.assertIn("base, nat, faults, punch, mapped, shifted, chain or peer", header)
        self.assertIn("        default: base\n", block)
        phase_step = dict(steps(self.job))["Run the bounded privileged phase (the only step using sudo)"]
        self.assertIn("MATRIX_GROUP: ${{ inputs.controlled_network_group }}", phase_step)
        self.assertIn('--group "$MATRIX_GROUP"', phase_step)
        self.assertEqual(self.job.count("controlled_network_group"), 1)
        phase = (ROOT / ".github/probes/nat-topology/quic/product/runtime/phase.py").read_text(encoding="utf-8")
        self.assertIn('parser.add_argument("--group", choices=sorted(GROUPS), default="base")', phase)

    def test_job_is_fail_closed_bounded_and_privileged_only_in_one_step(self):
        self.assertIn("    runs-on: ubuntu-latest\n", self.job)
        self.assertIn("    timeout-minutes: 90\n", self.job)
        self.assertNotIn("continue-on-error", self.job)
        for forbidden in ("apt-get", "apt ", "pip install", "curl ", "wget", "dpkg", "modprobe", "sysctl", "iptables"):
            self.assertNotIn(forbidden, self.job)
        ordered = steps(self.job)
        names = [name for name, _ in ordered]
        expected = ["Validate exclusive controlled-network request and source", "Checkout the exact reviewed source",
                    "Verify checked-out source revision"]
        self.assertEqual(names[:3], expected)
        privileged = [name for name, body in ordered if "sudo" in body]
        self.assertEqual(privileged, ["Run the bounded privileged phase (the only step using sudo)"])
        self.assertEqual(names.index(privileged[0]), len(names) - 2)
        phase_step = dict(ordered)[privileged[0]]
        self.assertEqual(phase_step.count("sudo"), 2)
        self.assertIn("runtime/phase.py", phase_step)
        self.assertIn('--source "$SOURCE_REVISION"', phase_step)
        self.assertIn("timeout-minutes: 22", phase_step)
        for name, body in ordered[:3]:
            self.assertNotIn("sudo", body)
        checkout = dict(ordered)[expected[1]]
        self.assertIn("ref: ${{ inputs.source_revision }}", checkout)
        self.assertIn("persist-credentials: false", checkout)
        self.assertIn('test "$(git rev-parse HEAD)" = "$SOURCE_REVISION"', dict(ordered)[expected[2]])
        upload = ordered[-1][1]
        self.assertIn("if: always()", upload)
        self.assertIn("if-no-files-found: error", upload)

    def test_source_and_mode_validation_runs_before_checkout_and_rejects_bad_requests(self):
        validation = dict(steps(self.job))["Validate exclusive controlled-network request and source"]
        body = validation.split("          python3 -I - <<'PYTHON'\n", 1)[1].split("          PYTHON\n", 1)[0]
        code = "\n".join(line[10:] for line in body.splitlines()) + "\n"
        run = lambda revision, direct="false", preflight="false": subprocess.run(
            [sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=10,
            env={"SOURCE_REVISION": revision, "DIRECT_FEEDBACK": direct, "PREFLIGHT": preflight})
        self.assertEqual(run("a" * 40).returncode, 0)
        for revision in ("", "develop", "A" * 40, "a" * 39, "a" * 41, "a" * 40 + "\n", "a" * 40 + "; id"):
            with self.subTest(revision=repr(revision)):
                self.assertEqual(run(revision).returncode, 1)
        self.assertEqual(run("a" * 40, direct="true").returncode, 1)
        self.assertEqual(run("a" * 40, preflight="true").returncode, 1)
        self.assertEqual(run("a" * 40, direct="").returncode, 1)

    def test_owned_paths_map_to_the_ordinary_policy_job_without_unknown_ownership(self):
        module = policy()
        for path in (".github/probes/nat-topology/run.sh", ".github/probes/nat-topology/quic/product/runtime/phase.py",
                     ".github/probes/nat-topology/quic/product/runtime/tests/phase_tests.py",
                     ".github/workflows/sdk-lock.yml", ".github/ci/run.py"):
            with self.subTest(path=path):
                selected = module.select([path])
                self.assertEqual(selected["suites"], ["ci_policy"])
                self.assertEqual(selected["targets"], [])
                self.assertFalse(selected["selection"]["full"])


def run_sh_text():
    return (ROOT / ".github/probes/nat-topology/run.sh").read_text(encoding="utf-8")


def emitted_config(environ):
    """Execute the real FIXTURE_CONFIG python block of run.sh (stdlib only, no namespace, no root)."""
    text = run_sh_text()
    head = text.index('FIXTURE_CONFIG="$(RUN_DIR=')
    start = text.index("python3 -I -c '", head) + len("python3 -I -c '")
    body = text[start:text.index("'", start)].strip("\n")
    if not body.startswith("import json, os\n"):
        raise AssertionError("the FIXTURE_CONFIG block header changed")
    printed = []
    environment = types.SimpleNamespace(environ=dict(environ), path=os.path)
    exec(compile(body.split("\n", 1)[1], "FIXTURE_CONFIG", "exec"),
         {"json": json, "os": environment, "print": printed.append})
    return json.loads(printed[0])


def fixture_environ(directory, **changes):
    values = {"RUN_DIR": directory, "NONCE": "a" * 32, "PREFIX": "snaabbcc",
              "TOK_A": "b" * 32, "TOK_B": "c" * 32, "TOK_WRONG": "d" * 32, "TOK_TUPLE": "e" * 32, "TOK_OFF": "f" * 32,
              "NS_WAN": "snaabbcc-wan", "NS_A": "snaabbcc-host-a", "NS_B": "snaabbcc-host-b",
              "NS_RA": "snaabbcc-rtr-a", "NS_RB": "snaabbcc-rtr-b",
              "NS_HOFF": "snaabbcc-host-off", "NS_ROFF": "snaabbcc-rtr-off",
              "WAN_IP": "203.0.113.10", "RA_WAN": "203.0.113.1", "RB_WAN": "203.0.113.2", "RO_WAN": "203.0.113.3",
              "A_IP": "10.0.1.2", "B_IP": "10.0.2.2", "OFF_IP": "10.0.3.2", "RUN_PID": "42123",
              "QUIC_BINARY": "", "QUIC_CASE": "positive", "CHAIN_MODE": "0",
              "NS_RC": "", "NS_SV": "", "RC_WAN": "", "SV_IP": ""}
    values.update(changes)
    return values


class RunShEmittedConfigTests(unittest.TestCase):
    """Leaf D6 regression: the config run.sh really emits must validate against the contract."""

    def validated(self, directory, case, **changes):
        cfg = emitted_config(fixture_environ(directory, **changes))
        cfg.update({"nonce": "a" * 32, "run_pid": 42123, "helper_uid": 1001, "helper_gid": 1001})
        self.assertEqual(contract.validate_config(cfg, "a" * 40, case), Path(directory).resolve())
        return cfg

    def allowed_directory(self):
        allowed = Path(contract.__file__).resolve().parents[2] / "out"
        allowed.mkdir(exist_ok=True)
        return allowed

    def test_run_sh_emits_a_base_config_that_the_contract_validates(self):
        with tempfile.TemporaryDirectory(dir=self.allowed_directory()) as directory:
            cfg = self.validated(directory, "native-signal")
            self.assertEqual(cfg["ip"], contract.IPS)
            self.assertEqual(cfg["ns"], {name: "snaabbcc-" + suffix for name, suffix in contract.SUFFIXES.items()})
            self.assertEqual(cfg["translated_ports"], [41010, 41020])

    def test_run_sh_emits_a_chain_config_that_the_contract_validates(self):
        with tempfile.TemporaryDirectory(dir=self.allowed_directory()) as directory:
            cfg = self.validated(directory, "chain-full-signal", CHAIN_MODE="1",
                                 NS_WAN="snaabbcc-wan", NS_RA="snaabbcc-rtr-a", NS_A="snaabbcc-host-a",
                                 NS_RB="snaabbcc-rtr-b", NS_RC="snaabbcc-rtr-c", NS_SV="snaabbcc-srv-s",
                                 RC_WAN="10.0.3.2", SV_IP="10.0.4.2")
            self.assertEqual(cfg["ip"], contract.CHAIN_IPS)
            self.assertEqual(cfg["ns"], {name: "snaabbcc-" + suffix for name, suffix in contract.CHAIN_SUFFIXES.items()})
            self.assertEqual(cfg["translated_ports"], [41010, 41020])

    def test_the_chain_case_table_of_run_sh_is_exactly_the_contract_chain_cases(self):
        pattern = re.search(r"^  (chain-full-signal\|[^\n]*)\) CHAIN_MODE=1 ;;$", run_sh_text(), re.MULTILINE)[1]
        self.assertEqual(tuple(pattern.split("|")), contract.CHAIN_CASES)

    def test_the_chain_builder_is_the_tracked_plan_and_installs_no_rule(self):
        text = (ROOT / ".github/probes/nat-topology/quic/chain_topo.sh").read_text(encoding="utf-8")
        self.assertEqual(sorted(set(re.findall(r'\$\{PREFIX\}-([a-z-]+)"', text))),
                         sorted(contract.CHAIN_SUFFIXES.values()))
        self.assertEqual(text.count('addns "$'), 6)
        self.assertEqual(len(re.findall(r"^  mkveth ", text, re.MULTILINE)), 5)
        for forbidden in ("iptables", "nft", "setup_nat", "ip netns add", 'link add "$IF'):
            self.assertNotIn(forbidden, text)
        self.assertEqual(set(re.findall(r'="([0-9.]+)"', text)), set(network.CHAIN_ADDRESSES.values()))
        forwarding = set(re.findall(r'ip netns exec "(\$\w+)" sysctl -q -w net\.ipv4\.ip_forward=1', text))
        self.assertEqual(forwarding, {"$NS_RA", "$NS_RB", "$NS_RC"})
        self.assertNotIn("ip_forward=0", text)
        routes = re.findall(r'ip -n "(\$\w+)" route add default via "(\$\w+)"', text)
        self.assertEqual(sorted(routes), sorted([("$NS_A", "$RA_LAN"), ("$NS_RA", "$WAN_IP"),
                                                 ("$NS_RB", "$WAN_IP"), ("$NS_RC", "$RB_LAN"), ("$NS_SV", "$RC_LAN")]))
        self.assertIn('for ns in "$NS_WAN" "$NS_RA" "$NS_A" "$NS_RB" "$NS_RC" "$NS_SV"; do ip -n "$ns" link set lo up; done', text)

    def test_the_chain_server_address_comes_from_the_chain_table_only(self):
        self.assertNotIn("srv", contract.IPS)
        self.assertEqual(contract.ip_for("srv"), contract.CHAIN_IPS["srv"])
        self.assertEqual(contract.ip_for("host_a"), contract.IPS["host_a"])


class ChainObservationTests(unittest.TestCase):
    """Dispatch 2 audit: a later calibration pair probes THROUGH an earlier router, so its table must be renewed."""

    def test_rezero_replaces_a_table_that_a_probe_elsewhere_counted(self):
        state, calls = {name: 3 for name in observe.COUNTERS}, []

        def checked(argv, deadline, data=None, what="x"):
            calls.append(what)
            if what == "observation table removal":
                state.update({name: 0 for name in observe.COUNTERS})
            if what == "observation snapshot":
                return json.dumps({"nftables": [{"counter": {"family": "inet", "table": "snaabbcc_obs", "name": name,
                                                             "packets": value, "bytes": 0}} for name, value in state.items()]}).encode()
            return b""

        cfg = {"prefix": "snaabbcc", "ns": {"rtr_b": "snaabbcc-rtr-b"}}
        tools = {"ip": "/usr/sbin/ip", "nft": "/usr/sbin/nft"}
        with mock.patch.object(observe.kernel, "checked", checked):
            self.assertEqual(observe.rezero(cfg, tools, "rtr_b", 0), {name: 0 for name in observe.COUNTERS})
        self.assertEqual(calls, ["observation table removal", "observation rules install", "observation snapshot"])

    def test_chain_cases_renew_every_table_after_the_last_calibration_traffic_and_base_cases_do_not(self):
        for case, renewed in (("chain-full-signal", ["rtr_a", "rtr_b", "rtr_c"]), ("native-signal", [])):
            with self.subTest(case=case):
                run, order = chain_run(), []
                run.case, run.spec, run.purpose, run.limit = case, contract.CASES[case], "product", lambda seconds: 99

                def note(label):
                    return lambda cfg, tools, router, *rest: order.append((label, router)) or {}

                with mock.patch.multiple(runcase.kernel, calibrate_quota=note("quota"), install_rules=note("rules"),
                                         snapshot=note("snapshot")), \
                        mock.patch.multiple(runcase.observe, calibrate=note("observe"), rezero=note("rezero")), \
                        mock.patch.multiple(runcase.natprobe, calibrate=note("nat"), punch=note("punch")):
                    run.calibrate_and_install({})
                labels = [label for label, _ in order]
                self.assertEqual([router for label, router in order if label == "rezero"], renewed)
                if renewed:
                    last_traffic = max(index for index, label in enumerate(labels) if label in ("quota", "observe", "nat", "punch"))
                    self.assertTrue(all(last_traffic < index < labels.index("rules")
                                        for index, label in enumerate(labels) if label == "rezero"))

    def test_the_end_of_case_kernel_check_lets_only_the_server_side_chain_routers_carry_the_walk(self):
        """Dispatch 2 review D8 (F1): verify_kernel ran the all-zero check before the bounded-walk oracle could see it."""
        walk = {"rtr_a": {}, "rtr_b": {"outside_fwd": 1, "udp53": 1}, "rtr_c": {"outside_fwd": 2, "udp53": 2}}
        for case, observed, passes in (("chain-full-signal", walk, True),
                                       ("chain-full-signal", {**walk, "rtr_a": {"outside_fwd": 1}}, False),
                                       ("native-signal", {"rtr_a": {}, "rtr_b": {"outside_fwd": 1, "udp53": 1}}, False)):
            with self.subTest(case=case, passes=passes):
                run = chain_run()
                run.case, run.spec, run.purpose, run.limit = case, contract.CASES[case], "product", lambda seconds: 99
                with mock.patch.object(runcase.kernel, "snapshot", lambda cfg, tools, router, deadline: {}), \
                        mock.patch.object(runcase.observe, "read",
                                          lambda cfg, tools, router, deadline: {name: observed[router].get(name, 0) for name in observe.COUNTERS}), \
                        mock.patch.object(runcase.network, "verify", lambda *args, **kwargs: {"quota_used": 0}):
                    if passes:
                        run.verify_kernel({router: {} for router in observed})
                        self.assertEqual(run.ev["forwarded_bytes"], 0)
                    else:
                        with self.assertRaises(ValueError):
                            run.verify_kernel({router: {} for router in observed})

    def test_failure_diagnostics_cover_every_router_of_the_case(self):
        cfg = {"ns": {name: "snaabbcc-" + suffix for name, suffix in contract.CHAIN_SUFFIXES.items()}}
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(controller.kernel, "snapshot", lambda cfg, tools, router, deadline: {"router": router}), \
                mock.patch.object(controller.kernel, "checked", lambda argv, deadline, data=None, what="x": b"x"), \
                mock.patch.object(controller.kernel, "conntrack_lines", lambda cfg, tools, router, deadline: ["line"]):
            root = Path(directory)
            self.assertEqual(controller.diagnostics(cfg, {"ip": "/usr/sbin/ip"}, root, network.routers("chain-full-signal")), [])
            self.assertEqual(sorted(path.name for path in root.glob("failure-nft-*.json")),
                             [f"failure-nft-{router}.json" for router in ("rtr_a", "rtr_b", "rtr_c")])


if __name__ == "__main__":
    unittest.main()
