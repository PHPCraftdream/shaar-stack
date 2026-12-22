"""CI-only contracts of the PCP gateway of the mapped-port cases (leaf DIRECT-T): the wire layout the product's codec reads, the
state machine, the nft text and the serve loop with a fake socket and a fake nft; and the static rules of the chain routers.
No namespace, kernel or product runs here."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest import mock

PATH = Path(__file__).resolve().parents[1] / "quic/product/gateway.py"
spec = importlib.util.spec_from_file_location("product_gateway", PATH)
gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)
spec = importlib.util.spec_from_file_location("gateway_network", PATH.parent / "network.py")
network = importlib.util.module_from_spec(spec)
spec.loader.exec_module(network)

CLIENT, WAN, NONCE = "10.0.2.2", "203.0.113.2", bytes([9] * 12)
PREFIX_ARGS = ["--nonce", "a" * 32, "--prefix", "snaabbcc", "--nft", "/usr/sbin/nft", "--listen", "10.0.2.1", "--wan", WAN,
               "--client", CLIENT, "--mode", "grant"]


def request(client=CLIENT, internal=48896, lifetime=7200, protocol=17, nonce=NONCE, suggested=None):
    """A MAP request laid out like the product's `map_request` (crates/shaar pcp.rs)."""
    suggested = internal if suggested is None else suggested
    data = bytearray(60)
    data[0], data[1] = 2, 1
    data[4:8] = lifetime.to_bytes(4, "big")
    data[8:24] = gateway.mapped(client)
    data[24:36] = nonce
    data[36] = protocol
    data[40:42] = internal.to_bytes(2, "big")
    data[42:44] = suggested.to_bytes(2, "big")
    return bytes(data)


def natpmp_request(internal=48896, suggested=None, lifetime=7200):
    """A NAT-PMP MAP request: version 0, opcode 1, reserved, internal, suggested and lifetime."""
    suggested = internal if suggested is None else suggested
    return bytes([0, 1, 0, 0]) + internal.to_bytes(2, "big") + suggested.to_bytes(2, "big") + lifetime.to_bytes(4, "big")


class CodecTests(unittest.TestCase):
    def test_the_request_layout_is_the_one_the_product_writes(self):
        # The byte vector of `the_request_matches_the_layout_of_the_rfc` in pcp.rs, for the client 192.168.0.20.
        data = request("192.168.0.20")
        self.assertEqual(list(data[:8]), [2, 1, 0, 0, 0, 0, 0x1C, 0x20])
        self.assertEqual(list(data[8:24]), [0] * 10 + [0xFF, 0xFF, 192, 168, 0, 20])
        self.assertEqual(list(data[36:44]), [17, 0, 0, 0, 0xBF, 0x00, 0xBF, 0x00])
        self.assertEqual(gateway.parse(data, "192.168.0.20"), (NONCE, 48896, 48896, 7200))

    def test_anything_but_a_udp_map_request_of_the_client_is_not_parsed(self):
        self.assertIsNone(gateway.parse(request()[:59], CLIENT))
        self.assertIsNone(gateway.parse(request() + b"\0", CLIENT))
        self.assertIsNone(gateway.parse(request(client="10.0.2.3"), CLIENT), "another host's request")
        self.assertIsNone(gateway.parse(request(protocol=6), CLIENT))
        self.assertIsNone(gateway.parse(request(internal=1023), CLIENT))
        for index, value in ((0, 1), (1, 2), (1, 0x81)):
            changed = bytearray(request())
            changed[index] = value
            self.assertIsNone(gateway.parse(bytes(changed), CLIENT), (index, value))

    def test_the_answer_is_what_the_product_decodes_as_a_grant_or_a_refusal(self):
        grant = gateway.answer(NONCE, 48896, 48896, gateway.OK, 7200, WAN, 5)
        self.assertEqual(len(grant), 60)
        self.assertEqual((grant[0], grant[1], grant[3]), (2, 0x81, 0))
        self.assertEqual(int.from_bytes(grant[4:8], "big"), 7200)
        self.assertEqual(int.from_bytes(grant[8:12], "big"), 5)
        self.assertEqual((grant[24:36], grant[36], grant[40:42], grant[42:44]), (NONCE, 17, b"\xbf\x00", b"\xbf\x00"))
        self.assertEqual(list(grant[44:60]), [0] * 10 + [0xFF, 0xFF, 203, 0, 113, 2])
        refusal = gateway.answer(NONCE, 48896, 0, gateway.NOT_AUTHORIZED, 0, WAN, 5)
        self.assertEqual((refusal[1], refusal[3], refusal[42:44]), (0x81, 2, b"\0\0"))


class StateTests(unittest.TestCase):
    def machine(self, mode="grant"):
        applied = []
        return gateway.Gateway(mode, WAN, CLIENT, lambda ports: applied.append(set(ports))), applied

    def test_a_grant_installs_the_rule_once_a_renewal_keeps_it_and_a_deletion_removes_it(self):
        machine, applied = self.machine()
        reply = machine.handle(request(), CLIENT)
        self.assertEqual((reply[3], reply[42:44]), (0, b"\xbf\x00"))
        machine.handle(request(), CLIENT)
        reply = machine.handle(request(lifetime=0), CLIENT)
        self.assertEqual((reply[3], int.from_bytes(reply[4:8], "big")), (0, 0))
        self.assertEqual(applied, [{48896}, set()])
        self.assertEqual([item["op"] for item in machine.events], ["map", "renew", "delete"])
        self.assertEqual(machine.ports, set())

    def test_the_lifetime_is_capped_and_requests_of_others_are_ignored(self):
        machine, applied = self.machine()
        reply = machine.handle(request(lifetime=10 ** 6), CLIENT)
        self.assertEqual(int.from_bytes(reply[4:8], "big"), gateway.MAX_LIFETIME)
        self.assertIsNone(machine.handle(request(), "10.0.2.9"))
        self.assertIsNone(machine.handle(b"not pcp", CLIENT))
        self.assertEqual((machine.ignored, applied), (2, [{48896}]))

    def test_a_refusing_gateway_answers_not_authorized_and_installs_nothing(self):
        machine, applied = self.machine("refuse")
        reply = machine.handle(request(), CLIENT)
        self.assertEqual(reply[3], gateway.NOT_AUTHORIZED)
        self.assertEqual((applied, machine.ports, machine.events), ([], set(), [{"op": "refused", "port": 48896, "lifetime": 7200}]))

    def test_the_shifted_gateway_binds_the_exact_map_renew_delete_tuple(self):
        applied = []
        machine = gateway.Gateway("shifted", WAN, CLIENT, lambda mapping: applied.append(dict(mapping)),
                                  reported="198.51.100.7")
        p, q = 48896, gateway.SHIFTED_PORT
        # Initial MAP requires suggested p/p and installs exactly {p:q}.
        reply = machine.handle(request(internal=p, suggested=p), CLIENT)
        self.assertEqual((reply[3], reply[40:44]), (gateway.OK, p.to_bytes(2, "big") + q.to_bytes(2, "big")))
        self.assertEqual(applied, [{q: p}])
        # Invalid initial suggested port is rejected without altering the existing mapping.
        self.assertEqual(machine.handle(request(internal=48897, suggested=1), CLIENT)[3], gateway.NOT_AUTHORIZED)
        self.assertEqual(machine.handle(request(internal=48897, suggested=48897), CLIENT)[3], gateway.NOT_AUTHORIZED,
                         "a second valid initial MAP is refused; shifted mode owns only one mapping")
        self.assertEqual((machine.ports, applied), ({p}, [{q: p}]))
        # Renewal requires original nonce and p/q; a wrong suggestion or nonce cannot mutate mapping/nonce.
        self.assertEqual(machine.handle(request(internal=p, suggested=p), CLIENT)[3], gateway.NOT_AUTHORIZED)
        self.assertEqual(machine.handle(request(internal=p, suggested=q, nonce=bytes([8] * 12)), CLIENT)[3], gateway.NOT_AUTHORIZED)
        self.assertEqual(machine.handle(request(internal=48897, suggested=q), CLIENT)[3], gateway.NOT_AUTHORIZED)
        renewed = machine.handle(request(internal=p, suggested=q), CLIENT)
        self.assertEqual((renewed[3], renewed[40:44]), (gateway.OK, p.to_bytes(2, "big") + q.to_bytes(2, "big")))
        self.assertEqual(applied, [{q: p}])
        # Delete requires original nonce, p/0; all invalid variants leave the active mapping untouched.
        for changed in (request(internal=p, lifetime=0, suggested=q),
                        request(internal=p, lifetime=0, nonce=bytes([8] * 12), suggested=0),
                        request(internal=48897, lifetime=0, suggested=0)):
            self.assertEqual(machine.handle(changed, CLIENT)[3], gateway.NOT_AUTHORIZED)
            self.assertEqual((machine.ports, applied), ({p}, [{q: p}]))
        removed = machine.handle(request(internal=p, lifetime=0, suggested=0), CLIENT)
        self.assertEqual((removed[3], removed[4:8], machine.ports), (gateway.OK, b"\0\0\0\0", set()))
        self.assertEqual(applied, [{q: p}, {}])
        self.assertEqual([item["op"] for item in machine.events], ["map", "refused", "refused", "refused", "refused", "refused", "renew",
                                                                    "refused", "refused", "refused", "delete"])
        shifted_events = [item for item in machine.events if item["op"] in ("map", "renew", "delete")]
        self.assertEqual([(item["port"], item.get("external"), item.get("pcp_nonce")) for item in shifted_events],
                         [(p, q, NONCE.hex()), (p, q, NONCE.hex()), (p, 0, NONCE.hex())])
        self.assertEqual([item["lifetime"] for item in shifted_events], [7200, 7200, 0])
        self.assertEqual(list(reply[44:60]), [0] * 10 + [0xFF, 0xFF, 198, 51, 100, 7])

    def test_the_shifted_gateway_fails_closed_when_the_internal_port_equals_q(self):
        applied = []
        machine = gateway.Gateway("shifted", WAN, CLIENT, lambda mapping: applied.append(dict(mapping)),
                                  reported="198.51.100.7")
        reply = machine.handle(request(internal=gateway.SHIFTED_PORT, suggested=gateway.SHIFTED_PORT), CLIENT)
        self.assertEqual(reply[3], gateway.NOT_AUTHORIZED)
        self.assertEqual((applied, machine.ports), ([], set()))

    def test_the_mapping_table_and_the_event_receipt_are_bounded(self):
        machine, applied = self.machine()
        for index in range(gateway.MAX_MAPPINGS):
            machine.handle(request(internal=40000 + index), CLIENT)
        reply = machine.handle(request(internal=41000), CLIENT)
        self.assertEqual(reply[3], gateway.NO_RESOURCES)
        self.assertEqual(len(machine.ports), gateway.MAX_MAPPINGS)
        self.assertEqual(machine.events[-1]["op"], "refused")
        for _ in range(gateway.MAX_EVENTS):
            machine.handle(request(internal=40000), CLIENT)
        self.assertEqual(len(machine.events), gateway.MAX_EVENTS)
        self.assertGreater(machine.dropped, 0)

    def test_max_lifetime_caps_every_grant_and_defaults_to_max_lifetime(self):
        self.assertEqual(gateway.parse_args(PREFIX_ARGS).max_lifetime, gateway.MAX_LIFETIME)
        self.assertEqual(gateway.MAX_LIFETIME, 7200)
        self.assertEqual(gateway.Gateway("grant", WAN, CLIENT, lambda _: None).max_lifetime, gateway.MAX_LIFETIME)
        self.assertEqual(gateway.parse_args(list(PREFIX_ARGS) + ["--max-lifetime", "60"]).max_lifetime, 60)
        for value in ("0", "-1", str(gateway.MAX_LIFETIME + 1)):
            with self.subTest(max_lifetime=value), self.assertRaises(ValueError):
                gateway.parse_args(list(PREFIX_ARGS) + ["--max-lifetime", value])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            gateway.parse_args(list(PREFIX_ARGS) + ["--max-lifetime", "many"])
        for protocol in ("pcp", "natpmp"):
            machine = gateway.Gateway("grant", WAN, CLIENT, lambda _: None, protocol=protocol, max_lifetime=60)
            data = natpmp_request(lifetime=10 ** 6) if protocol == "natpmp" else request(lifetime=10 ** 6)
            reply = machine.handle(data, CLIENT)
            self.assertEqual(int.from_bytes(reply[12:16] if protocol == "natpmp" else reply[4:8], "big"), 60)
            expected = {"op": "map", "port": 48896, "lifetime": 60}
            if protocol == "natpmp":
                expected["protocol"] = "natpmp"
            self.assertEqual(machine.events, [expected])

    def test_switch_is_idempotent_and_refuses_every_non_delete_until_the_matching_delete(self):
        machine, applied = self.machine()
        self.assertEqual(machine.handle(request(), CLIENT)[3], gateway.OK)
        machine.switch()
        machine.switch()
        self.assertEqual([item["op"] for item in machine.events], ["map", "switch"])
        self.assertEqual(machine.events[1], {"op": "switch", "port": 0, "lifetime": 0})
        refused = (machine.handle(request(), CLIENT), machine.handle(request(lifetime=0), CLIENT),
                   machine.handle(request(lifetime=0, suggested=0, nonce=bytes([8] * 12)), CLIENT))
        for reply in refused:
            self.assertEqual((reply[3], reply[4:8]), (gateway.NOT_AUTHORIZED, b"\0\0\0\0"))
            self.assertEqual(machine.ports, {48896})
        self.assertEqual(applied, [{48896}])
        deleted = machine.handle(request(lifetime=0, suggested=0), CLIENT)
        self.assertEqual((deleted[3], deleted[4:8]), (gateway.OK, b"\0\0\0\0"))
        self.assertEqual(applied, [{48896}, set()])
        self.assertEqual([item["op"] for item in machine.events], ["map", "switch", "refused", "refused", "refused", "delete"])
        self.assertEqual(machine.ports, set())

    def test_natpmp_switch_refuses_renewals_and_honours_the_matching_lifetime_zero_delete(self):
        applied = []
        machine = gateway.Gateway("grant", WAN, CLIENT, lambda ports: applied.append(set(ports)), protocol="natpmp")
        self.assertEqual(machine.handle(natpmp_request(), CLIENT)[2:4], b"\0\0")
        machine.switch()
        reply = machine.handle(natpmp_request(), CLIENT)
        self.assertEqual(reply[2:4], gateway.NP_NOT_AUTHORIZED.to_bytes(2, "big"))
        self.assertEqual(machine.events[-1]["op"], "refused")
        deleted = machine.handle(natpmp_request(lifetime=0, suggested=0), CLIENT)
        self.assertEqual((deleted[2:4], deleted[12:16]), (b"\0\0", b"\0\0\0\0"))
        self.assertEqual([item["op"] for item in machine.events], ["map", "switch", "refused", "delete"])
        self.assertEqual((machine.ports, applied), (set(), [{48896}, set()]))


class NftTests(unittest.TestCase):
    def test_the_rules_replace_the_whole_chain_in_one_script_and_name_only_the_granted_ports(self):
        text = gateway.dnat_rules("snaabbcc_mapgw", WAN, CLIENT, {40001, 40000})
        self.assertEqual(text.splitlines(), [
            "flush chain inet snaabbcc_mapgw mapgw_in",
            "add rule inet snaabbcc_mapgw mapgw_in ip daddr 203.0.113.2 udp dport 40000 counter name hits dnat ip to 10.0.2.2:40000",
            "add rule inet snaabbcc_mapgw mapgw_in ip daddr 203.0.113.2 udp dport 40001 counter name hits dnat ip to 10.0.2.2:40001"])
        self.assertEqual(gateway.dnat_rules("t", WAN, CLIENT, set()), "flush chain inet t mapgw_in\n")
        self.assertEqual(gateway.dnat_rules("t", WAN, CLIENT, {48896}),
                         "flush chain inet t mapgw_in\nadd rule inet t mapgw_in ip daddr 203.0.113.2 udp dport 48896 counter name hits dnat ip to 10.0.2.2:48896\n")
        # The shifted callback maps external q to internal p, rendered as WAN:q to Client:p.
        shifted = gateway.dnat_rules("t", WAN, CLIENT, {gateway.SHIFTED_PORT: 48896})
        self.assertIn(f"ip daddr {WAN} udp dport {gateway.SHIFTED_PORT} counter name hits dnat ip to {CLIENT}:48896", shifted)
        setup = gateway.setup_rules("snaabbcc_mapgw")
        self.assertIn("add counter inet snaabbcc_mapgw hits\n", setup)
        self.assertIn("add chain inet snaabbcc_mapgw mapgw_in { type nat hook prerouting priority -100; policy accept; }\n", setup)

    def test_no_object_name_is_an_nft_keyword(self):
        # Regression of dispatch 44537954535: a chain named like the dnat statement is a syntax error to nft, which the unit
        # tests could not see because they compare text. Every name the gateway chooses must stay out of the statement words.
        keywords = {"dnat", "snat", "masquerade", "redirect", "counter", "accept", "drop", "reject", "jump", "goto", "return",
                    "log", "limit", "queue", "meta", "ct", "ip", "ip6", "inet", "udp", "tcp", "type", "hook", "policy", "priority",
                    "filter", "nat", "route", "name", "to", "table", "chain", "rule", "flush", "add", "delete", "list"}
        self.assertNotIn(gateway.CHAIN, keywords)
        self.assertNotIn("hits", keywords)
        self.assertRegex(gateway.CHAIN, r"^[a-z][a-z0-9_]*$")

    def test_hits_are_read_from_the_named_counter_and_a_failed_tool_is_an_error(self):
        document = {"nftables": [{"metainfo": {}}, {"counter": {"family": "inet", "name": "hits", "table": "t", "packets": 3, "bytes": 300}}]}
        with mock.patch.object(gateway, "run_nft", return_value=json.dumps(document)) as tool:
            self.assertEqual(gateway.read_hits("/usr/sbin/nft", "t"), {"packets": 3, "bytes": 300})
        self.assertEqual(tool.call_args.args[1], ["--json", "list", "counter", "inet", "t", "hits"])
        with mock.patch.object(gateway, "run_nft", return_value=json.dumps({"nftables": []})), self.assertRaises(RuntimeError):
            gateway.read_hits("/usr/sbin/nft", "t")
        failed = mock.Mock(returncode=1, stderr="boom", stdout="")
        with mock.patch.object(gateway.subprocess, "run", return_value=failed), self.assertRaises(RuntimeError):
            gateway.run_nft("/usr/sbin/nft", ["list", "ruleset"])


class ServeTests(unittest.TestCase):
    def test_arguments_are_validated_before_anything_is_bound(self):
        self.assertEqual(gateway.parse_args(PREFIX_ARGS).mode, "grant")
        shifted = list(PREFIX_ARGS)[:-2] + ["--mode", "shifted", "--reported", "198.51.100.7"]
        self.assertEqual(gateway.parse_args(shifted).mode, "shifted")
        for changed in (shifted[:index] + shifted[index + 2:] for index in (-4,)):
            with self.assertRaises(SystemExit):
                gateway.parse_args(changed)
        same = list(shifted)
        same[same.index("--reported") + 1] = WAN
        with self.assertRaises(ValueError):
            gateway.parse_args(same)
        stray = list(PREFIX_ARGS) + ["--reported", "198.51.100.7"]
        with self.assertRaises(ValueError):
            gateway.parse_args(stray)
        for name, value in (("--nonce", "xyz"), ("--prefix", "other"), ("--nft", "nft"), ("--wan", "not-an-ip"), ("--client", "10.0.2.256")):
            changed = list(PREFIX_ARGS)
            changed[changed.index(name) + 1] = value
            with self.subTest(name=name), self.assertRaises(ValueError):
                gateway.parse_args(changed)
        changed = list(PREFIX_ARGS)
        changed[-1] = "open"
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            gateway.parse_args(changed)

    def test_the_serve_loop_answers_reports_ready_and_result_and_removes_its_table(self):
        sockets, calls = [], []

        class FakeSocket:
            def __init__(self, *args):
                self.sent, self.bound = [], None
                self.queue = [(request(), (CLIENT, 5000)), (request(lifetime=0), (CLIENT, 5000))]
                sockets.append(self)

            def bind(self, address):
                self.bound = address

            def recvfrom(self, size):
                if self.queue:
                    return self.queue.pop(0)
                raise gateway.Stop()

            def sendto(self, data, address):
                self.sent.append((data, address))

        def fake_nft(binary, args, text=None):
            calls.append((args, text))
            if args[:2] == ["--json", "list"]:
                return json.dumps({"nftables": [{"counter": {"name": "hits", "packets": 4, "bytes": 400}}]})
            return ""

        out = io.StringIO()
        with (mock.patch.object(gateway.socket, "socket", FakeSocket), mock.patch.object(gateway, "run_nft", fake_nft),
              mock.patch.object(gateway.signal, "signal"), contextlib.redirect_stdout(out)):
            self.assertEqual(gateway.serve(gateway.parse_args(PREFIX_ARGS)), 0)
        self.assertEqual(sockets[0].bound, ("10.0.2.1", gateway.PCP_PORT))
        self.assertEqual([address for _, address in sockets[0].sent], [(CLIENT, 5000)] * 2)
        lines = out.getvalue().splitlines()
        self.assertEqual([line.split(" ", 1)[0] for line in lines], ["SHAAR_NAT_READY", "SHAAR_NAT_RESULT"])
        ready, result = (json.loads(line.split(" ", 1)[1]) for line in lines)
        self.assertEqual((ready["role"], ready["nonce"], ready["mode"]), ("gateway", "a" * 32, "grant"))
        response = sockets[0].sent[0][0]
        self.assertEqual((response[1], response[3], response[40:44]), (0x81, gateway.OK, b"\xbf\x00\xbf\x00"))
        self.assertEqual([item["op"] for item in result["events"]], ["map", "delete"])
        self.assertNotIn("external", result["events"][0], "legacy grant receipt remains same-port shape")
        self.assertEqual((result["active"], result["hits"], result["dropped"]), ([], {"packets": 4, "bytes": 400}, 0))
        self.assertIn("add table inet snaabbcc_mapgw", calls[0][1])
        self.assertIn("udp dport 48896", calls[1][1])
        self.assertEqual(calls[2][1], "flush chain inet snaabbcc_mapgw mapgw_in\n")
        self.assertEqual(calls[3][0], ["--json", "list", "counter", "inet", "snaabbcc_mapgw", "hits"])
        self.assertEqual(calls[1][1], "flush chain inet snaabbcc_mapgw mapgw_in\nadd rule inet snaabbcc_mapgw mapgw_in ip daddr 203.0.113.2 udp dport 48896 counter name hits dnat ip to 10.0.2.2:48896\n")
        self.assertEqual(calls[-1][0], ["delete", "table", "inet", "snaabbcc_mapgw"])

    def test_serve_switches_the_gateway_on_sigusr1_and_still_honours_the_matching_delete(self):
        sockets, calls, handlers = [], [], {}

        class FakeSocket:
            def __init__(self, *args):
                self.sent, self.bound = [], None
                self.queue = [(request(lifetime=10 ** 6), (CLIENT, 5000)), (request(), (CLIENT, 5000)),
                              (request(lifetime=0, suggested=0), (CLIENT, 5000))]
                sockets.append(self)

            def bind(self, address):
                self.bound = address

            def recvfrom(self, size):
                if not self.queue:
                    raise gateway.Stop()
                if len(self.queue) == 2:
                    handlers[gateway.signal.SIGUSR1](gateway.signal.SIGUSR1, None)
                return self.queue.pop(0)

            def sendto(self, data, address):
                self.sent.append((data, address))

        def fake_nft(binary, args, text=None):
            calls.append((args, text))
            if args[:2] == ["--json", "list"]:
                return json.dumps({"nftables": [{"counter": {"name": "hits", "packets": 4, "bytes": 400}}]})
            return ""

        out = io.StringIO()
        args = gateway.parse_args(list(PREFIX_ARGS) + ["--max-lifetime", "60"])
        record = lambda signum, handler: handlers.update({signum: handler})
        with (mock.patch.object(gateway.socket, "socket", FakeSocket), mock.patch.object(gateway, "run_nft", fake_nft),
              mock.patch.object(gateway.signal, "signal", side_effect=record), contextlib.redirect_stdout(out)):
            self.assertEqual(gateway.serve(args), 0)
        self.assertIn(gateway.signal.SIGUSR1, handlers)
        self.assertEqual(sockets[0].bound, ("10.0.2.1", gateway.PCP_PORT))
        lines = out.getvalue().splitlines()
        self.assertEqual([line.split(" ", 1)[0] for line in lines], ["SHAAR_NAT_READY", "SHAAR_NAT_RESULT"])
        ready, result = (json.loads(line.split(" ", 1)[1]) for line in lines)
        self.assertEqual((ready["mode"], result["mode"]), ("grant", "grant"))
        replies = [data for data, _ in sockets[0].sent]
        self.assertEqual([(reply[3], int.from_bytes(reply[4:8], "big")) for reply in replies],
                         [(gateway.OK, 60), (gateway.NOT_AUTHORIZED, 0), (gateway.OK, 0)])
        self.assertEqual(result["active"], [])
        ops = [item["op"] for item in result["events"]]
        self.assertEqual(ops, ["map", "switch", "refused", "delete"])
        self.assertEqual(ops.count("switch"), 1)
        self.assertEqual(calls[-1][0], ["delete", "table", "inet", "snaabbcc_mapgw"])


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
