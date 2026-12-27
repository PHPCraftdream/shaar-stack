"""CI-only contracts of the bounded per-router capture: the embedded sniffer's exact
frame parsing and supervisor protocol, the Capture wiring through the case Run, and
the dynamic v4 block's per-router timing evidence. No namespace, socket or nft run."""

from collections import deque
from pathlib import Path
import io
import json
import sys
import time
import ipaddress
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent / "quic" / "product"
RUNTIME = PRODUCT / "runtime"
for _path in (HERE, PRODUCT, RUNTIME, RUNTIME / "tests", PRODUCT / "flows"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))
import contract  # noqa: E402
import kernel  # noqa: E402
import dynamic  # noqa: E402
import processes  # noqa: E402
import scenarios  # noqa: E402
import case as runcase  # noqa: E402

PREFIX = "snabc123"
TOOLS = {"ip": "/sbin/ip", "nft": "/sbin/nft", "python": "/usr/bin/python3"}
ROUTERS = ("rtr_a", "rtr_b")
NS = {"rtr_a": PREFIX + "-rtr-a", "rtr_b": PREFIX + "-rtr-b"}
A4, B4 = "203.0.113.1", "203.0.113.2"
V6_SRC, V6_DST = "20" * 16, "20" * 15 + "01"
V6_TEXT_SRC = str(ipaddress.IPv6Address(bytes.fromhex(V6_SRC)))
V6_TEXT_DST = str(ipaddress.IPv6Address(bytes.fromhex(V6_DST)))


def mac(ethertype):
    return bytes(12) + ethertype


def udp_header(sport, dport, claimed=None):
    claimed = 8 if claimed is None else claimed
    return sport.to_bytes(2, "big") + dport.to_bytes(2, "big") + claimed.to_bytes(2, "big") + bytes(2)


def ipv4(src, dst, payload, proto=17, fragment=0):
    total = 20 + len(payload)
    header = (bytes([0x45, 0]) + total.to_bytes(2, "big") + bytes(2)  # identifies, then flags/fragment
              + fragment.to_bytes(2, "big") + bytes([64, proto]) + bytes(2)
              + bytes(int(item) for item in src.split(".")) + bytes(int(item) for item in dst.split(".")))
    return header + payload


def frame4(src, dst, sport, dport, claimed=None, proto=17, fragment=0):
    body = udp_header(sport, dport, claimed) if proto == 17 else bytes(4)
    return mac(b"\x08\x00") + ipv4(src, dst, body, proto=proto, fragment=fragment)


# Frames the embedded sniffer reads in every FakeSupervisor spawn (per-router copies).
DEFAULT_FRAMES = ((frame4(A4, B4, 1, 2), (PREFIX + "ra0", 0, 0)),
                  (frame4(A4, B4, 3, 4), (PREFIX + "ra0", 0, 0)))


def frame6(src, dst, sport, dport, claimed=None, cut=0):
    payload = udp_header(sport, dport, claimed)
    header = (bytes([0x60, 0, 0, 0]) + (len(payload) - cut).to_bytes(2, "big") + bytes([17, 64])
              + bytes.fromhex(src) + bytes.fromhex(dst))
    frame = mac(b"\x86\xdd") + header + payload
    return frame[:len(frame) - cut] if cut else frame


class FrameTests(unittest.TestCase):
    """The exact embedded parser, executed as a non-main module (main never auto-runs)."""

    def test_vlan_ipv4_and_ipv6_frames_record_header_only(self):
        module = self.sniffer_module()
        vlan = frame4(A4, B4, 1, 2)
        vlan = vlan[:12] + b"\x81\x00" + b"\x00\x2a" + vlan[12:]  # 802.1Q wraps the inner frame
        hops = b"\x11" + bytes(7) + udp_header(5, 6)  # hop-by-hop extension whose next header is UDP
        hop6 = mac(b"\x86\xdd") + (bytes([0x60, 0, 0, 0]) + len(hops).to_bytes(2, "big") + bytes([0, 64])
                                   + bytes.fromhex(V6_SRC) + bytes.fromhex(V6_DST)) + hops
        for frame, pkttype, expected in (
                (frame4(A4, B4, 40001, 54867), 0, ("in", A4, B4, 40001, 54867, 8)),
                (vlan, 4, ("out", A4, B4, 1, 2, 8)),
                (frame6(V6_SRC, V6_DST, 3, 4), 0, ("in", V6_TEXT_SRC, V6_TEXT_DST, 3, 4, 8)),
                (hop6, 4, ("out", V6_TEXT_SRC, V6_TEXT_DST, 5, 6, 8))):
            record, error = module.parse_frame(frame, pkttype)
            self.assertIsNone(error)
            self.assertEqual((record["dir"], record["sa"], record["da"], record["sp"], record["dp"], record["len"]),
                             expected)

    def test_non_udp_frames_counted_never_recorded(self):
        tcp6 = frame6(V6_SRC, V6_DST, 1, 2)
        tcp6 = tcp6[:20] + bytes([6]) + tcp6[21:]
        module = self.sniffer_module()
        for frame in (mac(b"\x08\x06") + bytes(20), frame4(A4, B4, 1, 2, proto=6),
                      frame4(A4, B4, 1, 2, fragment=8), tcp6):
            record, error = module.parse_frame(frame, 0)
            self.assertIsNone(record)
            self.assertEqual(error, "non_udp")

    def test_truncated_frames_counted_never_recorded(self):
        module = self.sniffer_module()
        for frame in (b"\x45", mac(b"\x08\x00") + bytes(6), frame4(A4, B4, 1, 2, claimed=4),
                      frame4(A4, B4, 1, 2, claimed=60000), frame4(A4, B4, 1, 2)[:40],
                      frame6(V6_SRC, V6_DST, 1, 2, claimed=4), frame6(V6_SRC, V6_DST, 1, 2, cut=4),
                      frame6(V6_SRC, V6_DST, 1, 2)[:60], mac(b"\x81\x00") + bytes(2)):
            record, error = module.parse_frame(frame, 0)
            self.assertIsNone(record)
            self.assertEqual(error, "truncated")

    def sniffer_module(self):
        module = types.ModuleType("shaar_capture_sniffer")
        with mock.patch.dict(sys.modules, {"socket": fake_socket_module(None), "signal": fake_signal_module([])}):
            exec(compile(kernel.SNIFFER_SOURCE, "sniffer", "exec"), module.__dict__)
        self.assertNotEqual(module.__name__, "__main__")
        return module


def fake_signal_module(recorded):
    return types.SimpleNamespace(signal=lambda number, handler: recorded.append(number), SIGTERM=15, SIGINT=2)


def fake_socket_module(socket_object):
    return types.SimpleNamespace(socket=lambda *item: socket_object, AF_PACKET=17, SOCK_RAW=3,
                                 timeout=TimeoutError, ntohs=lambda value: value)


class FakeSnifferSocket:
    """Delivers its frames, then marks the sniffer stopped and times out like AF_PACKET."""

    def __init__(self, module, frames):
        self.module, self.frames, self.closed = module, list(frames), False

    def settimeout(self, value):
        pass

    def recvfrom(self, snap):
        if not self.frames:
            self.module.__dict__["stop"] = True
            raise TimeoutError()
        return self.frames.pop(0)

    def close(self):
        self.closed = True


def sniffer_stdout(frames, argv):
    """main() of the exact embedded source with socket/signal/argv/stdout patched; its two protocol lines."""
    recorded = []
    module = types.ModuleType("shaar_capture_sniffer")
    fake = FakeSnifferSocket(module, frames)
    with mock.patch.dict(sys.modules, {"socket": fake_socket_module(None), "signal": fake_signal_module(recorded)}):
        exec(compile(kernel.SNIFFER_SOURCE, "sniffer", "exec"), module.__dict__)
    with mock.patch.object(module, "socket", fake_socket_module(fake)), \
            mock.patch.object(module, "signal", fake_signal_module(recorded)), \
            mock.patch("sys.argv", ["sniffer", *argv]), \
            mock.patch("sys.stdout", new=io.StringIO()) as captured:
        module.main()
    return fake, recorded, captured.getvalue().splitlines()


class SnifferChildTests(unittest.TestCase):
    """main() against a fake AF_PACKET socket: protocol shape, ring and budget contracts."""

    def run_sniffer(self, frames, argv):
        return sniffer_stdout(frames, argv)

    def payload(self, lines, router):
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("SHAAR_NAT_READY "))
        self.assertEqual(json.loads(lines[0].split(" ", 1)[1])["router"], router)
        self.assertTrue(lines[1].startswith("SHAAR_NAT_RESULT "))
        payload = json.loads(lines[1].split(" ", 1)[1])
        self.assertEqual(payload["router"], router)  # from argv, never from any child name
        self.assertIs(type(payload["unix"]), float)  # top-level unix on the RESULT payload
        return payload

    def test_counts_udp_non_udp_truncated_with_unix_times_and_no_payload(self):
        frames = [(frame4(A4, B4, 1, 2), ("snabc123ra0", 0, 0)),
                  (mac(b"\x08\x06") + bytes(8), ("snabc123ra0", 0, 0)),
                  (b"\x45", ("snabc123ra0", 0, 0)),
                  (frame4(A4, B4, 3, 4), ("snabc123ra1", 0, 4)),
                  (frame6(V6_SRC, V6_DST, 5, 6) + bytes(1200), ("snabc123ra0", 0, 0))]
        fake, _, lines = self.run_sniffer(frames, ["rtr_a", str(kernel.SNIFF_SNAP), str(kernel.SNIFF_RING),
                                                str(kernel.SNIFF_RESULT_BUDGET)])
        self.assertTrue(fake.closed)
        payload = self.payload(lines, "rtr_a")
        self.assertEqual((payload["router"], payload["udp"], payload["non_udp"], payload["truncated"],
                          payload["kept"], payload["overflow"]), ("rtr_a", 3, 1, 1, 3, 0))
        self.assertEqual([(item["sp"], item["dp"], item["if"]) for item in payload["records"]],
                         [(1, 2, "snabc123ra0"), (3, 4, "snabc123ra1"), (5, 6, "snabc123ra0")])
        now = time.time()
        self.assertTrue(all(type(item["t"]) is float and type(item["unix"]) is float
                            and now - 30 < item["unix"] <= now + 1 for item in payload["records"]))
        self.assertNotIn("0" * 200, lines[1])  # the 1200 dropped payload bytes are never captured
        self.assertLessEqual(len(lines[1].encode("utf-8")), kernel.SNIFF_RESULT_BUDGET)

    def test_ring_keeps_first_and_last_records_with_middle_overflow(self):
        total = 200
        frames = [(frame4(A4, B4, index, index + 1), ("snabc123rb0", 0, 0)) for index in range(total)]
        _, _, lines = self.run_sniffer(frames, ["rtr_b", str(kernel.SNIFF_SNAP), str(kernel.SNIFF_RING),
                                             str(kernel.SNIFF_RESULT_BUDGET)])
        payload = self.payload(lines, "rtr_b")
        kept = payload["records"]
        self.assertEqual((payload["udp"], payload["kept"], payload["overflow"]),
                         (total, len(kept), total - len(kept)))
        self.assertEqual(len(kept), 2 * kernel.SNIFF_RING)
        self.assertEqual([item["sp"] for item in kept],
                         list(range(kernel.SNIFF_RING)) + list(range(total - kernel.SNIFF_RING, total)))

    def test_helper_and_discovery_traffic_is_counted_and_never_displaces_the_ends(self):
        helper = "203.0.113.10"
        noise = [frame4(A4, helper, 40000, 6881), frame4(helper, A4, 6881, 40000),
                 frame4(A4, B4, 40000, 5351), frame4(A4, B4, 40000, 1900)] * 20
        ends = [frame4(A4, B4, 1, 2), frame4(B4, A4, 2, 1)]
        frames = [(data, ("snabc123ra0", 0, 0)) for data in noise + ends + noise]
        _, _, lines = self.run_sniffer(frames, ["rtr_a", str(kernel.SNIFF_SNAP), str(kernel.SNIFF_RING),
                                             str(kernel.SNIFF_RESULT_BUDGET)])
        payload = self.payload(lines, "rtr_a")
        self.assertEqual((payload["udp"], payload["service"], payload["overflow"]), (2, 2 * len(noise), 0))
        self.assertEqual([(item["sp"], item["dp"]) for item in payload["records"]], [(1, 2), (2, 1)])

    def test_result_budget_is_hard_on_the_serialized_line(self):
        total = 100
        frames = [(frame4(A4, B4, index, index + 1), ("snabc123rb0", 0, 0)) for index in range(total)]
        _, _, lines = self.run_sniffer(frames, ["rtr_b", str(kernel.SNIFF_SNAP), str(kernel.SNIFF_RING), "700"])
        payload = self.payload(lines, "rtr_b")
        self.assertLessEqual(len(lines[1].encode("utf-8")), 700)
        self.assertEqual(payload["udp"], total)
        kept = payload["records"]
        self.assertTrue(0 < len(kept) <= 2 * kernel.SNIFF_RING)
        self.assertEqual((payload["kept"], payload["overflow"]), (len(kept), total - len(kept)))
        sps = [item["sp"] for item in kept]  # middle trimming only ever removes, so order survives
        self.assertEqual(sps, sorted(sps))
        self.assertTrue(all(sp < kernel.SNIFF_RING or sp >= total - kernel.SNIFF_RING for sp in sps))

    def test_signal_handlers_installed_only_inside_main(self):
        frames = [(frame4(A4, B4, 1, 2), ("snabc123ra0", 0, 0))]
        _, recorded, lines = self.run_sniffer(frames, ["rtr_a", str(kernel.SNIFF_SNAP), str(kernel.SNIFF_RING),
                                                       str(kernel.SNIFF_RESULT_BUDGET)])
        self.payload(lines, "rtr_a")
        self.assertEqual(sorted(recorded), [2, 15])  # SIGINT and SIGTERM, nothing else leaked


class FakeOwned:
    def __init__(self, name):
        self.name, self.events, self.signals = name, deque(), []
        self.exited, self.returncode, self.open_streams = False, None, 2
        self.markers = {}


class FakeChild:
    """The supervisor-owned capture child: its events come from its real stdout."""

    def __init__(self, name):
        self.name, self.events, self.signals, self.markers = name, deque(), [], {}
        self.exited, self.returncode, self.open_streams = False, None, 2


class FakeSupervisor:
    """Spawns the real embedded sniffer in-process and parses its actual stdout through
    processes.Supervisor._line; the worker's router argument (not the hyphenated child
    log name) decides the payload identity."""

    parser = object.__new__(processes.Supervisor)

    def __init__(self, frames=DEFAULT_FRAMES, exit_code=0, hang=False, dead=(), corrupt=False):
        self.frames, self.exit_code, self.hang = frames, exit_code, hang
        self.dead, self.corrupt = set(dead), corrupt
        self.spawned, self.children = [], []

    def spawn(self, name, argv, environment, capture=False):
        self.spawned.append((name, argv, environment, capture))
        child = FakeChild(name)
        _, _, lines = sniffer_stdout(list(self.frames), argv[8:])
        for line in lines:
            processes.Supervisor._line(self.parser, child, "stdout", line.encode("utf-8"))
        if self.corrupt and not self.children:  # only the first child's RESULT payload fails validation
            child.events[-1][1]["udp"] = "many"
        self.children.append(child)
        return child

    def event(self, child, kind, deadline):
        if child.name in self.dead:
            raise RuntimeError(f"owned helper ended before {kind}: {child.name}")
        if not child.events:
            raise TimeoutError("no event")
        label, value = child.events.popleft()
        if label != kind:
            raise ValueError("out-of-order event")
        return value

    def signal(self, child, number):
        child.signals.append("TERM")

    def wait(self, child, deadline):
        if not isinstance(child, FakeChild):  # non-capture children (keys, wan) always exit cleanly
            return 0
        if self.hang:
            raise TimeoutError("child hung")
        child.exited, child.open_streams = True, 0
        child.returncode = child.returncode if child.returncode is not None else self.exit_code
        return child.returncode


class CaptureTests(unittest.TestCase):
    def capture(self, supervisor=None):
        return kernel.Capture({"prefix": PREFIX, "ns": dict(NS)}, TOOLS, ROUTERS,
                              supervisor or FakeSupervisor(), time.monotonic() + 5)

    def test_budget_constants_and_one_sniffer_argv_per_router(self):
        self.assertEqual((kernel.SNIFF_RING, kernel.SNIFF_RESULT_BUDGET), (16, 8000))
        self.assertFalse(hasattr(kernel, "SNIFF_MAX_RECORDS"))
        self.assertFalse(hasattr(kernel, "SNIFF_MAX_BYTES"))
        supervisor = FakeSupervisor()
        self.capture(supervisor)
        for (name, argv, environment, flag), router, child in zip(supervisor.spawned, ROUTERS, supervisor.children):
            self.assertTrue(flag and environment == {})
            self.assertEqual(name, "capture-" + router.replace("_", "-"))
            self.assertEqual(argv[0:4], [TOOLS["ip"], "netns", "exec", NS[router]])
            self.assertEqual(argv[4:8], [TOOLS["python"], "-I", "-c", kernel.SNIFFER_SOURCE])
            self.assertEqual(argv[8:], [router, str(kernel.SNIFF_SNAP), str(kernel.SNIFF_RING),
                                        str(kernel.SNIFF_RESULT_BUDGET)])
            self.assertEqual([label for label, _ in child.events], ["SHAAR_NAT_READY", "SHAAR_NAT_RESULT"])
            for _, payload in child.events:  # identity comes from argv, never from the child log name
                self.assertEqual(payload["router"], router)

    def test_ready_waits_for_every_router_and_reports_loss(self):
        self.capture().ready(time.monotonic() + 5)
        with self.assertRaises(RuntimeError):
            self.capture(FakeSupervisor(dead={"capture-rtr-a"})).ready(time.monotonic() + 5)
        silent = FakeSupervisor()
        capture = kernel.Capture({"prefix": PREFIX, "ns": dict(NS)}, TOOLS, ROUTERS, silent, time.monotonic() + 5)
        for child in silent.children:
            child.events.clear()
        with self.assertRaises(TimeoutError):
            capture.ready(time.monotonic() + 0.2)

    def test_finish_returns_real_worker_evidence_on_a_clean_run(self):
        supervisor = FakeSupervisor()
        capture = self.capture(supervisor)
        capture.ready(time.monotonic() + 5)  # ready is consumed before finish
        capture.note_block("v4", "install", "rtr_a", 10.0)
        evidence = capture.finish(time.monotonic() + 5)
        self.assertEqual(evidence["status"], "pass")
        self.assertEqual([(item["kind"], item["phase"], item["router"], item["t"]) for item in evidence["blocks"]],
                         [("v4", "install", "rtr_a", 10.0)])
        for router in ROUTERS:
            payload = evidence["routers"][router]
            self.assertEqual((payload["kept"], payload["udp"], payload["non_udp"], payload["truncated"],
                              payload["overflow"]), (2, 2, 0, 0, 0))
            self.assertIs(type(payload["unix"]), float)
            self.assertEqual([(item["sp"], item["dp"], item["if"]) for item in payload["records"]],
                             [(1, 2, PREFIX + "ra0"), (3, 4, PREFIX + "ra0")])
        self.assertEqual([child.signals for child in supervisor.children], [["TERM"], ["TERM"]])

    def test_finish_reports_status_fail_with_errors_instead_of_raising(self):
        for supervisor in (FakeSupervisor(exit_code=1), FakeSupervisor(hang=True)):
            capture = self.capture(supervisor)
            capture.ready(time.monotonic() + 5)  # ready is consumed before finish
            evidence = capture.finish(time.monotonic() + 5)
            self.assertEqual(evidence["status"], "fail")
            self.assertTrue(evidence["errors"])
            self.assertEqual(set(evidence["routers"]), set(ROUTERS))  # real results survive the faults

    def test_evidence_of_a_ready_router_survives_an_unconsumed_readiness_event(self):
        # The wait for the first router failed, so the second router's READY is still queued.
        supervisor = FakeSupervisor()
        capture = self.capture(supervisor)
        evidence = capture.finish(time.monotonic() + 5)
        self.assertEqual(evidence["status"], "pass", evidence.get("errors"))
        self.assertEqual(set(evidence["routers"]), set(ROUTERS))

    def test_malformed_result_is_not_retained(self):
        supervisor = FakeSupervisor(corrupt=True)
        capture = self.capture(supervisor)
        capture.ready(time.monotonic() + 5)  # ready is consumed before finish
        evidence = capture.finish(time.monotonic() + 5)
        self.assertEqual(evidence["status"], "fail")
        self.assertTrue(evidence["errors"])
        self.assertNotIn("rtr_a", evidence["routers"])
        self.assertIn("rtr_b", evidence["routers"])

    def test_block_notes_are_bounded_and_four_argument(self):
        capture = self.capture()
        for _ in range(kernel.SNIFF_MAX_BLOCKS + 5):  # beyond the bound events are dropped, never fatal
            capture.note_block("v4", "install", "rtr_a", 1.0)
        self.assertEqual(len(capture.blocks), kernel.SNIFF_MAX_BLOCKS)
        self.assertEqual(capture.blocks[0]["kind"], "v4")
        self.assertEqual([item["t"] for item in capture.blocks], [1.0] * kernel.SNIFF_MAX_BLOCKS)


class DynamicBlockTests(unittest.TestCase):
    def test_only_v4_blocks_report_four_argument_block_events(self):
        cfg, events = {"prefix": PREFIX, "ns": dict(NS)}, []
        with mock.patch.object(kernel, "checked", lambda argv, deadline, data=None, what="": b""), \
                mock.patch.object(dynamic, "read", lambda cfg, tools, router, kind, deadline: {"packets": 1}), \
                mock.patch.object(kernel, "BLOCK_RECORDER", lambda *args: events.append(args)):
            installed = dynamic.install(cfg, TOOLS, "v4", {"dht": 42001, "transit": 42002}, time.monotonic() + 5)
            seen, removed = dynamic.remove(cfg, TOOLS, "v4", time.monotonic() + 5)
            for kind in ("native", "ygg"):
                dynamic.install(cfg, TOOLS, kind, {"dht": 42001, "transit": 42002}, time.monotonic() + 5)
                dynamic.remove(cfg, TOOLS, kind, time.monotonic() + 5)
        self.assertEqual([event[:3] for event in events],
                         [("v4", "install", "rtr_a"), ("v4", "install", "rtr_b"),
                          ("v4", "remove", "rtr_a"), ("v4", "remove", "rtr_b")])
        self.assertEqual([event[3] for event in events], sorted(event[3] for event in events))
        self.assertTrue(all(len(event) == 4 for event in events))
        self.assertEqual(set(seen), {"rtr_a", "rtr_b"})
        self.assertGreaterEqual(removed, installed)


class RunWiringTests(unittest.TestCase):
    """The case Run drives the real Capture through the real provision path (the capture
    starts right after quota calibration, whose 24 probe frames would otherwise swamp the
    first records) and joins it in run's finally, on pass and on body failure."""

    READY = {"server_key": "k", "client_key": "k", "dht_port": 42001, "relay_port": 42002,
             "transit_port": 42003, "control_port": 42004, "relay_peer": "wan:1"}

    def fake_run(self, supervisor):
        run = runcase.Run.__new__(runcase.Run)
        run.capture, run.ev, run.sup = None, {"identities": {}, "observations": {}}, supervisor
        run.cfg, run.tools, run.case = {"prefix": PREFIX, "ns": dict(NS)}, TOOLS, "case"
        run.spec = {"flow": "single"}
        run.wan, run.limit = FakeOwned("wan"), (lambda n: time.monotonic() + n)
        run.active_start, run.before = time.monotonic(), {}
        run.nonce, run.uid, run.gid = "n", 1, 1
        run.work = mock.MagicMock()
        for name in ("server.key", "client.key"):
            (run.work / "keys" / name).stat.return_value = types.SimpleNamespace(st_uid=1, st_mode=0o600)
        return run

    def order_run(self, supervisor, order, capture_class=None, flow=None):
        """Runs Run.run with the real provision: only the helper, the nft calibration and the
        step bodies are stubbed; the capture itself is the real kernel.Capture."""
        run = self.fake_run(supervisor)
        seen = {}

        def step(name):
            return lambda *args: order.append(name)

        def helper(_self, name, ns, role, verify=True, **extra):
            return FakeOwned(name), dict(self.READY)

        def calibrate_and_install(_self, ports):
            order.append("calibrate")
            seen["no_capture_at_calibrate"] = supervisor.spawned == []  # started only after calibration
            return {}

        def bring_up(_self, after_live):
            _self.provision()
            children = run.capture.children.values() if run.capture is not None else ()
            seen["ready_at_bring_up"] = run.capture is not None and all("ready" in child for child in children)
            order.append("bring_up")

        def verify_kernel(_self, before):
            order.append("verify_kernel")
            seen["live_at_verify"] = run.capture is not None and all(
                not child["owned"].exited for child in run.capture.children.values())

        def run_flow(_self):
            if flow is not None:
                return flow(_self)
            children = run.capture.children.values() if run.capture is not None else ()
            seen["ready_at_flow"] = run.capture is not None and all("ready" in child for child in children)
            order.append("flow")

        with mock.patch.object(runcase.network, "routers", lambda case: ROUTERS), \
                mock.patch.object(runcase.Run, "helper", helper), \
                mock.patch.object(runcase.Run, "calibrate_and_install", calibrate_and_install), \
                mock.patch.object(runcase.Run, "bring_up", bring_up), \
                mock.patch.dict(scenarios.FLOWS, {"single": run_flow}), \
                mock.patch.object(runcase.Run, "collect_client_lines", step("client_lines")), \
                mock.patch.object(runcase.Run, "collect_server_lines", step("server_lines")), \
                mock.patch.object(runcase.Run, "observe_nat", step("observe_nat")), \
                mock.patch.object(runcase.Run, "stop_all", step("stop_all")), \
                mock.patch.object(runcase.contract, "identity_roles", lambda spec: set()), \
                mock.patch.object(runcase.Run, "verify_kernel", verify_kernel), \
                mock.patch.object(kernel, "Capture", capture_class or kernel.Capture):
            if flow is not None:
                with self.assertRaisesRegex(RuntimeError, "flow exploded"):
                    run.run(lambda: None)
            else:
                run.run(lambda: None)
        return run, seen

    def stopped(self, supervisor):
        return all(child.exited and child.signals == ["TERM"] for child in supervisor.children)

    def test_run_starts_the_real_capture_after_calibration_and_stops_it_last(self):
        supervisor = FakeSupervisor()
        order = []
        run, seen = self.order_run(supervisor, order)
        self.assertEqual(order[:2], ["calibrate", "bring_up"])  # capture started after quota calibration
        self.assertTrue(seen["no_capture_at_calibrate"])
        self.assertTrue(seen["ready_at_bring_up"])
        self.assertTrue(seen["ready_at_flow"])
        self.assertEqual(order[-1], "verify_kernel")
        self.assertTrue(seen["live_at_verify"])  # still observing while the kernel is verified
        self.assertIsNone(run.capture)
        self.assertIs(kernel.BLOCK_RECORDER, None)
        self.assertTrue(self.stopped(supervisor))
        self.assertEqual(run.ev["capture"]["status"], "pass")
        self.assertEqual([spawn[0] for spawn in supervisor.spawned], ["capture-rtr-a", "capture-rtr-b"])
        for router in ROUTERS:
            payload = run.ev["capture"]["routers"][router]
            self.assertEqual((payload["kept"], payload["udp"], payload["overflow"]), (2, 2, 0))
            self.assertEqual([(item["sp"], item["dp"]) for item in payload["records"]], [(1, 2), (3, 4)])
            self.assertIs(type(payload["unix"]), float)

    def test_capture_faults_are_diagnostic_and_every_sniffer_is_joined(self):
        supervisor = FakeSupervisor(exit_code=1)
        order = []
        run, _ = self.order_run(supervisor, order)
        self.assertEqual(run.ev["capture"]["status"], "fail")
        self.assertTrue(run.ev["capture"]["errors"])
        self.assertTrue(self.stopped(supervisor))

        class Broken:
            def __init__(self, *args):
                raise RuntimeError("no sniffers")

        supervisor = FakeSupervisor()
        order = []
        run, _ = self.order_run(supervisor, order, Broken)
        self.assertEqual(order, ["calibrate", "bring_up", "flow", "client_lines", "server_lines", "observe_nat",
                                 "stop_all", "verify_kernel"])  # the case itself ran to the end
        self.assertIsNone(run.capture)
        self.assertIs(kernel.BLOCK_RECORDER, None)
        self.assertEqual(run.ev["capture"], {"status": "fail", "error": "RuntimeError: no sniffers"[:200]})

    def test_a_failing_case_body_still_stops_the_capture_with_its_evidence(self):
        def boom(_self):
            raise RuntimeError("flow exploded")

        supervisor = FakeSupervisor()
        order = []
        run, seen = self.order_run(supervisor, order, flow=boom)
        self.assertEqual(order, ["calibrate", "bring_up"])  # the case stopped at the failure point
        self.assertTrue(seen["ready_at_bring_up"])
        self.assertIsNone(run.capture)
        self.assertIs(kernel.BLOCK_RECORDER, None)
        self.assertTrue(self.stopped(supervisor))
        self.assertEqual(run.ev["capture"]["status"], "pass")  # real worker evidence kept on body failure
        for router in ROUTERS:
            payload = run.ev["capture"]["routers"][router]
            self.assertEqual((payload["kept"], payload["udp"], payload["overflow"]), (2, 2, 0))
            self.assertEqual([(item["sp"], item["dp"]) for item in payload["records"]], [(1, 2), (3, 4)])
            self.assertIs(type(payload["unix"]), float)


if __name__ == "__main__":
    unittest.main()
