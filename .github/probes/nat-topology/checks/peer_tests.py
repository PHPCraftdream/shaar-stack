"""CI-only contracts of the `peer` group: synthetic evidence, its broken copies, and the flow against a fake run.

No namespace, probe or product runs here."""

from pathlib import Path, PurePosixPath
import sys
import time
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
import peer  # noqa: E402
import processes  # noqa: E402
import worker  # noqa: E402

CASE = "peer-added-signal"
NONCE, SOURCE = "d" * 32, "a" * 40
B_KEY, A_KEY, SPARE_KEY = "ab" * 32, "cd" * 32, "ef" * 32
PORTS = {"dht": 42001, "relay": 42002, "transit": 42003}
REQUEST, REPLY = worker.payloads(NONCE)
DIAL = ("DIAL " + B_KEY + " " + REQUEST.hex() + "\n").encode("ascii")
REFUSED = {"op": "dial", "ok": False, "error": "stream:deadline"}
ALLOWED = {"op": "allow", "ok": True}
SERVED = {"op": "dial", "ok": True, "path": "native", "reply_hex": REPLY.hex()}
ANSWER_LINE = "shaar: server punch offer candidates=2 answer=sent"
PUNCH_LINE = "shaar: client punch candidates=2 outcome=fallback reason=probe elapsed_ms=900"


def peer_evidence(routers, result_extra):
    """Passing receipts of the punch, added to the builder of `phase_tests.evidence`; returns the observations."""
    for router in routers:
        for name, value in (("peer_sent", 5), ("peer_recv", 6), ("ygg_tcp", 9)):
            routers[router]["counters"][name]["packets"] = value
    result_extra["nat_calibration"] = [{"router": router, "flavor": "cone", "kept": 3, "moved": 0} for router in routers]
    result_extra["punch_control"] = {"status": "pass", "receipts": [{"host": "host_a"}, {"host": "host_b"}]}
    result_extra["markers"] = {"peer_lines": {"answer": ANSWER_LINE, "punch": PUNCH_LINE}}
    observed = {"first_dial": dict(REFUSED), "allow": dict(ALLOWED), "second_dial": dict(SERVED),
                "before_allow": {"target_admitted": False, "answered": False, "peer_recv": {"rtr_a": 0, "rtr_b": 0}},
                "admitted_line": worker.ADMITTED}
    target = {"accepts": 1, "nonce": NONCE, "request_bytes": len(REQUEST), "reply_bytes": len(REPLY)}
    return {"target": target, "peer": observed}


# One broken copy per clause of the oracle, with the reason the verdict has to give.
REASONS = {
    "peer-first-served": "was not refused",
    "peer-first-lookup": "was not refused",
    "peer-admitted-early": "reached before the contact was allowed",
    "peer-answered-early": "answered a punch offer of a contact",
    "peer-received-early": "crossed a router before the contact was allowed",
    "peer-no-before": "reached before the contact was allowed",
    "peer-not-allowed": "did not allow the contact",
    "peer-second-refused": "the dial after ALLOW failed",
    "peer-standby-path": "did not take the native path",
    "peer-wrong-reply": "not the exact fixed-target reply",
    "peer-short-request": "exactly one exact exchange",
    "peer-detector-dead": "detector was not proven live",
    "peer-no-answer-line": "no answered punch offer",
    "peer-answer-refused": "no answered punch offer",
    "peer-no-lines": "no answered punch offer",
    "peer-no-punch-line": "no punch attempt with candidates",
    "peer-punch-empty": "no punch attempt with candidates",
    "peer-a-received-nothing": "rtr_a peer_recv is zero",
    "peer-b-received-nothing": "rtr_b peer_recv is zero",
    "peer-nothing-sent": "rtr_a peer_sent is zero",
    "peer-no-rendezvous": "rtr_b ygg_tcp is zero",
}
COUNTER_BREAKS = {"peer-a-received-nothing": ("rtr_a", "peer_recv"), "peer-b-received-nothing": ("rtr_b", "peer_recv"),
                  "peer-nothing-sent": ("rtr_a", "peer_sent"), "peer-no-rendezvous": ("rtr_b", "ygg_tcp")}


def mutate_peer(result, name):
    """One closed breakage of the peer receipts."""
    observed, lines = result["observations"]["peer"], result["markers"]["peer_lines"]
    if name == "peer-first-served":
        observed["first_dial"] = dict(SERVED)
    elif name == "peer-first-lookup":
        observed["first_dial"]["error"] = "lookup:failed"
    elif name == "peer-admitted-early":
        observed["before_allow"]["target_admitted"] = True
    elif name == "peer-answered-early":
        observed["before_allow"]["answered"] = True
    elif name == "peer-received-early":
        observed["before_allow"]["peer_recv"]["rtr_b"] = 1
    elif name == "peer-no-before":
        del observed["before_allow"]
    elif name == "peer-not-allowed":
        observed["allow"] = {"op": "allow", "ok": False, "error": "access"}
    elif name == "peer-second-refused":
        observed["second_dial"] = dict(REFUSED)
    elif name == "peer-standby-path":
        observed["second_dial"]["path"] = "ygg-standby"
    elif name == "peer-wrong-reply":
        observed["second_dial"]["reply_hex"] = REPLY.hex()[:-2]
    elif name == "peer-short-request":
        result["observations"]["target"]["request_bytes"] -= 1
    elif name == "peer-detector-dead":
        observed["admitted_line"] = None
    elif name == "peer-no-answer-line":
        del lines["answer"]
    elif name == "peer-answer-refused":
        lines["answer"] = ANSWER_LINE.replace("answer=sent", "answer=refused")
    elif name == "peer-no-lines":
        del result["markers"]
    elif name == "peer-no-punch-line":
        del lines["punch"]
    elif name == "peer-punch-empty":
        lines["punch"] = PUNCH_LINE.replace("candidates=2", "candidates=0")
    else:
        router, counter = COUNTER_BREAKS[name]
        result["kernel"][router]["counters"][counter]["packets"] = 0


class PeerVerdictTests(unittest.TestCase):
    def test_every_clause_of_the_oracle_fails_for_its_own_reason(self):
        import phase
        import phase_tests  # imported late: it imports this module for the evidence above

        good = phase_tests.evidence(CASE)
        phase.verify_product_case(good, CASE, SOURCE, NONCE)
        for name, reason in REASONS.items():
            with self.subTest(mutation=name), self.assertRaisesRegex(ValueError, reason):
                phase.verify_product_case(phase_tests.mutate(CASE, name), CASE, SOURCE, NONCE)

    def test_the_case_and_its_group_are_closed(self):
        import phase

        spec = contract.CASES[CASE]
        self.assertEqual((spec["net"], spec["flow"], spec["mode"], spec["server_ns"]), ("peer", "peer", "signal", "host_b"))
        self.assertEqual((spec["target_accepts"], spec["client_exit"], contract.final_client_exit(spec)), (1, None, None))
        self.assertTrue(spec["norelay"] and spec["dht_observed"] and not spec["ygg_client_blocked"])
        self.assertEqual(contract.identity_roles(spec), ("wan", "target", "peer-a", "peer-b"))
        self.assertEqual(phase.GROUPS["peer"], (phase.PLAN[0], ("peer-added-signal", "product", CASE, ()), *phase.PLAN[-2:]))
        self.assertEqual(phase.allocated(phase.GROUPS["peer"]), 12 * 1024 * 1024)
        self.assertEqual({entry[2] for entry in phase.GROUPS["peer"] if entry[1] != "product"}, {"native-signal"})


class FlowRun:
    """Records what the flow asks of a case run; answers from a prepared list."""

    def __init__(self, *results):
        self.nonce, self.server_key, self.peer_key = NONCE, B_KEY, A_KEY
        self.first = types.SimpleNamespace(name="peer-a", markers={peer.PUNCHED: None})
        self.server = types.SimpleNamespace(name="peer-b", markers={peer.ANSWERED: None})
        self.target = types.SimpleNamespace(name="target", markers={peer.ADMITTED: None})
        self.ev = {"observations": {}, "markers": {}}
        self.results, self.sent, self.received = list(results), [], 0
        self.active_end, self.fixtures_stopped = 10 ** 9, False
        self.sup = mock.Mock()
        self.sup.command.side_effect = lambda child, data: self.sent.append((child.name, data))
        self.sup.mark.side_effect = lambda child, needle, deadline: "line " + needle.decode("ascii")
        self.sup.wait.return_value = 0

    def limit(self, seconds):
        return seconds

    def counters(self, router):
        return {"peer_recv": self.received}

    def await_event(self, child, kind, deadline, watch=()):
        assert kind == "SHAAR_NAT_RESULT" and watch == (self.server, self.first, self.target)
        return self.results.pop(0)

    def stop_fixtures(self):
        self.fixtures_stopped = True


class PeerFlowTests(unittest.TestCase):
    def test_the_contact_is_dialed_refused_allowed_and_dialed_again(self):
        run = FlowRun(REFUSED, ALLOWED, SERVED)
        run.first.markers[peer.PUNCHED] = "the line of the refused dial"
        peer.added(run)
        self.assertIsNone(run.first.markers[peer.PUNCHED], "a line of the refused dial proves nothing")
        self.assertEqual(run.sent, [("peer-a", DIAL), ("peer-b", ("ALLOW " + A_KEY + "\n").encode("ascii")), ("peer-a", DIAL)])
        observed = run.ev["observations"]["peer"]
        self.assertEqual(observed["before_allow"], {"target_admitted": False, "answered": False,
                                                    "peer_recv": {"rtr_a": 0, "rtr_b": 0}})
        self.assertEqual(observed["admitted_line"], "line " + worker.ADMITTED)
        self.assertEqual(set(run.ev["markers"]["peer_lines"]), {"answer", "punch"})

    def test_the_flow_stops_at_the_first_broken_clause(self):
        served_early = FlowRun(SERVED)
        admitted = FlowRun(REFUSED)
        admitted.target.markers[peer.ADMITTED] = worker.ADMITTED
        answered = FlowRun(REFUSED)
        answered.server.markers[peer.ANSWERED] = ANSWER_LINE
        crossed = FlowRun(REFUSED)
        crossed.received = 1
        for run in (served_early, admitted, answered, crossed):
            with self.assertRaises(ValueError):
                peer.added(run)
            self.assertEqual([name for name, _ in run.sent], ["peer-a"], "ALLOW must not follow a broken refusal")
        refused_allow = FlowRun(REFUSED, {"op": "allow", "ok": False, "error": "access"})
        with self.assertRaisesRegex(ValueError, "did not allow"):
            peer.added(refused_allow)
        self.assertEqual(len(refused_allow.sent), 2)
        with self.assertRaisesRegex(ValueError, "dial after ALLOW failed"):
            peer.added(FlowRun(REFUSED, ALLOWED, REFUSED))

    def test_both_probes_stop_on_command_before_the_fixtures(self):
        run = FlowRun()
        self.assertIsNone(peer.stop(run))
        self.assertEqual(run.sent, [("peer-a", b"STOP\n"), ("peer-b", b"STOP\n")])
        self.assertTrue(run.fixtures_stopped)
        failed = FlowRun()
        failed.sup.wait.return_value = 1
        with self.assertRaisesRegex(ValueError, "peer-a did not stop cleanly"):
            peer.stop(failed)
        self.assertFalse(failed.fixtures_stopped)


class BringUpRun:
    """The parts of a case run that the peer bring-up uses, in call order."""

    def __init__(self, spare=SPARE_KEY):
        self.case, self.nonce, self.ports, self.spare = CASE, NONCE, PORTS, spare
        self.work, self.tools = PurePosixPath("/w"), {"python": "/usr/bin/python3"}
        self.products = {"shaar-peer-probe": {"executable": "/p/shaar-peer-probe"}}
        self.ev, self.files, self.order, self.launched = {}, {}, [], {}

    def provision(self):
        self.server_key, self.wan = B_KEY, types.SimpleNamespace(name="wan")
        return {"client_key": A_KEY, "spare_key": self.spare}, time.monotonic()

    def limit(self, seconds):
        return seconds

    def launch(self, name, namespace, executable, arguments, env=None, markers=()):
        self.order.append(("launch", name, namespace))
        self.launched[name] = (executable, arguments, markers)
        return types.SimpleNamespace(name=name, process=types.SimpleNamespace(pid=10 + len(self.order)), markers={})

    def await_event(self, child, kind, deadline, watch=()):
        if kind == "SHAAR_NAT_PUBLICATION":
            envelope = B_KEY + "0" * 128 + (7).to_bytes(8, "big").hex()
            return {"nonce": NONCE, "sequence": 7, "signed_envelope_hex": envelope, "native_addresses": ["10.0.2.2:40000"]}
        if child.name == "target":
            return {"port": contract.TARGET_PORT}
        return {"role": "peer-probe", "pid": child.process.pid}

    def identity(self, child):
        self.order.append(("identity", child.name))

    def owned_file(self, name, text):
        self.files[name] = text
        return "/w/" + name

    def await_router_record(self, publication, sealed):
        self.order.append(("router-record",))
        return publication

    def live_hook(self, after_live, **live):
        self.order.append(("live", tuple(live)))
        after_live()


class PeerBringUpTests(unittest.TestCase):
    def test_peer_b_serves_and_publishes_before_peer_a_starts(self):
        run, hooked = BringUpRun(), []
        peer.bring_up(run, lambda: hooked.append(True))
        self.assertEqual(run.order, [
            ("launch", "target", "host_b"), ("identity", "target"), ("launch", "peer-b", "host_b"), ("identity", "peer-b"),
            ("router-record",), ("launch", "peer-a", "host_a"), ("identity", "peer-a"),
            ("live", ("wan", "target", "peer-a", "peer-b"))])
        self.assertEqual(hooked, [True])
        self.assertEqual(run.launched["target"][1][-1], "--announce")
        self.assertEqual(run.launched["target"][2], (peer.ADMITTED,))
        self.assertEqual(run.launched["peer-b"], ("/p/shaar-peer-probe", ["/w/peer-b.ktav"], (peer.ANSWERED,)))
        self.assertEqual(run.launched["peer-a"], ("/p/shaar-peer-probe", ["/w/peer-a.ktav"], (peer.PUNCHED,)))
        # `peer-b` allows only the spare key at start; `peer-a` allows `peer-b`.
        self.assertEqual((run.files["allow-peer-b.txt"], run.files["allow-peer-a.txt"]), (SPARE_KEY + "\n", B_KEY + "\n"))
        for name, address, key in (("peer-b.ktav", "10.0.2.2", "server.key"), ("peer-a.ktav", "10.0.1.2", "client.key")):
            text = run.files[name]
            self.assertIn(f"bind: {address}:0\n", text, name)
            self.assertIn(f"key_file:: /w/keys/{key}\n", text, name)
            self.assertIn("publish_address: plain\n", text, name)
            self.assertIn("fallback: signal\n", text, name)
            self.assertNotIn("relay", text, name)
        self.assertEqual((run.peer_key, run.publication), (A_KEY, run.ev["publication"]))

    def test_a_missing_or_reused_spare_key_is_refused_before_anything_starts(self):
        for spare in (None, "", A_KEY, B_KEY, "EF" * 32):
            run = BringUpRun(spare)
            with self.subTest(spare=spare), self.assertRaisesRegex(ValueError, "spare identity"):
                peer.bring_up(run, lambda: None)
            self.assertEqual(run.order, [])


class CommandPipeTests(unittest.TestCase):
    def test_a_command_is_one_bounded_line_and_the_pipe_stays_open(self):
        owner = object.__new__(processes.Supervisor)
        stream = mock.Mock()
        child = types.SimpleNamespace(exited=False, process=types.SimpleNamespace(stdin=stream))
        owner.children = [child]
        owner.command(child, b"STOP\n")
        stream.write.assert_called_once_with(b"STOP\n")
        stream.flush.assert_called_once_with()
        stream.close.assert_not_called()
        for data in (b"", b"STOP", b"A\nB\n", b"x" * processes.MAX_COMMAND + b"\n"):
            with self.subTest(data=data[:8]), self.assertRaises(ValueError):
                owner.command(child, data)
        foreign = types.SimpleNamespace(exited=False, process=None)
        with self.assertRaises(ValueError):
            owner.command(foreign, b"STOP\n")
        stream.write.side_effect = BrokenPipeError()
        with self.assertRaisesRegex(RuntimeError, "closed its command pipe"):
            owner.command(child, b"STOP\n")
        child.exited = True
        with self.assertRaises(ValueError):
            owner.command(child, b"STOP\n")


if __name__ == "__main__":
    unittest.main()
