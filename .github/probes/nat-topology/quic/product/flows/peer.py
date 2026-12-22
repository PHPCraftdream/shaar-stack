"""Group `peer`: two `shaar-peer-probe` processes, each a Server and the key-only lane to the other, behind the two NATs.

The functions take the case's `runtime.case.Run`; this module does not import it."""

from pathlib import Path
import re
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "runtime"))
import configs  # noqa: E402
import contract  # noqa: E402
import worker  # noqa: E402

PROBE = "shaar-peer-probe"
# `peer-a` dials by key from behind the Client-side router; `peer-b` serves behind the other one.
A, B = "peer-a", "peer-b"
WORKER = HERE.parent / "runtime" / "worker.py"
ADMITTED = worker.ADMITTED.encode("ascii")
# `peer-b` printed that it answered a punch offer; `peer-a` printed the end of a punch attempt.
ANSWERED = b"answer=sent"
PUNCHED = contract.PUNCH_TRACE.encode("ascii")
OFFER_LINE = "shaar: server punch offer candidates="
# A refusal of the open itself. A failed record lookup is no refusal of the contact.
REFUSALS = ("stream:deadline", "stream:path-unavailable", "stream:access-denied")
# The probe bounds one dial (40 s); the controller waits a little longer.
COMMAND_SECONDS = 45
ROUTERS = ("rtr_a", "rtr_b")


def start(run, name, namespace, config, needle):
    child = run.launch(name, namespace, run.products[PROBE]["executable"], [config], markers=(needle,))
    ready = run.await_event(child, "SHAAR_NAT_READY", run.limit(40))
    contract.require(ready == {"role": "peer-probe", "pid": child.process.pid}, "peer probe role/owned PID mismatch")
    run.identity(child)
    return child


def bring_up(run, after_live):
    """Fixtures, the fixed target beside `peer-b`, `peer-b`, its record naming its router, then `peer-a`."""
    keys, wan_started = run.provision()
    b_key, a_key, spare = run.server_key, keys["client_key"], keys.get("spare_key")
    contract.require(contract.hex_value(spare, 64) and spare not in (a_key, b_key), "spare identity invalid")
    run.peer_key = a_key
    run.target = run.launch("target", "host_b", run.tools["python"],
                            ["-I", str(WORKER), "target", run.nonce, "--announce"], markers=(ADMITTED,))
    contract.require(run.await_event(run.target, "SHAAR_NAT_READY", run.limit(20))["port"] == contract.TARGET_PORT,
                     "fixed target port differs")
    run.identity(run.target)
    # `peer-b` starts with a spare key only; `peer-a` allows `peer-b`, so its own punch desk holds that link.
    configured = {}
    for name, namespace, key_file, allowed in ((B, "host_b", "server.key", spare), (A, "host_a", "client.key", b_key)):
        allow = run.owned_file("allow-" + name + ".txt", configs.allowlist_text(allowed))
        configured[name] = run.owned_file(name + ".ktav", configs.server_text(
            run.case, str(run.work / "keys" / key_file), allow, run.ports, None, ns=namespace))
    run.active_start = time.monotonic()
    run.active_end = min(run.active_start + contract.ACTIVE_SECONDS, wan_started + 95)
    run.server = start(run, B, "host_b", configured[B], ANSWERED)
    publication = run.await_event(run.wan, "SHAAR_NAT_PUBLICATION", run.limit(45), watch=(run.server,))
    contract.validate_publication(publication, run.nonce, b_key)
    # The lane of `peer-a` looks the record up once and keeps it, so it must already name the router of `peer-b`.
    run.publication = run.ev["publication"] = run.await_router_record(publication, False)
    run.first = start(run, A, "host_a", configured[A], PUNCHED)
    run.live_hook(after_live, **{"wan": run.wan, "target": run.target, A: run.first, B: run.server})


def command(run, child, text):
    """One command line to a probe and its one result, inside the active window."""
    run.sup.command(child, (text + "\n").encode("ascii"))
    deadline = min(run.limit(COMMAND_SECONDS), run.active_end)
    return run.await_event(child, "SHAAR_NAT_RESULT", deadline, watch=(run.server, run.first, run.target))


def refused(observed):
    """The first dial was refused, and nothing crossed toward either end before `ALLOW`."""
    first = observed.get("first_dial") or {}
    contract.require(first.get("op") == "dial" and first.get("ok") is False and first.get("error") in REFUSALS,
                     "the dial before ALLOW was not refused by the open itself")
    before = observed.get("before_allow") or {}
    contract.require(before.get("target_admitted") is False, "the fixed target was reached before the contact was allowed")
    contract.require(before.get("answered") is False, "peer-b answered a punch offer of a contact it does not allow")
    contract.require(before.get("peer_recv") == {router: 0 for router in ROUTERS},
                     "a packet of the other peer crossed a router before the contact was allowed")


def allowed(observed):
    contract.require(observed.get("allow") == {"op": "allow", "ok": True}, "peer-b did not allow the contact at run time")


def crossed(observed, reply):
    """The dial after `ALLOW` was served on the native path with the exact reply."""
    second = observed.get("second_dial") or {}
    contract.require(second.get("op") == "dial" and second.get("ok") is True, "the dial after ALLOW failed")
    contract.require(second.get("path") == "native", "the dial after ALLOW did not take the native path")
    contract.require(second.get("reply_hex") == reply.hex(), "the reply is not the exact fixed-target reply")


def added(run):
    """A dial of a contact not yet allowed, `ALLOW` at run time, then the dial that has to punch."""
    a, b = run.first, run.server
    observed = run.ev["observations"].setdefault("peer", {})
    request, reply = worker.payloads(run.nonce)
    dial = "DIAL " + run.server_key + " " + request.hex()
    observed["first_dial"] = command(run, a, dial)
    observed["before_allow"] = {
        "target_admitted": run.target.markers[ADMITTED] is not None,
        "answered": b.markers[ANSWERED] is not None,
        "peer_recv": {router: run.counters(router)["peer_recv"] for router in ROUTERS}}
    refused(observed)
    # The refused dial punched too: its line is not evidence of the dial after ALLOW.
    a.markers[PUNCHED] = None
    observed["allow"] = command(run, b, "ALLOW " + run.peer_key)
    allowed(observed)
    observed["second_dial"] = command(run, a, dial)
    crossed(observed, reply)
    lines = run.ev["markers"].setdefault("peer_lines", {})
    deadline = run.limit(10)
    # The detector of `target_admitted` above is proven live by the admission of the second dial.
    observed["admitted_line"] = run.sup.mark(run.target, ADMITTED, deadline)
    lines["answer"] = run.sup.mark(b, ANSWERED, deadline)
    lines["punch"] = run.sup.mark(a, PUNCHED, deadline)


def stop(run):
    """Both probes stop on command with status 0, then the fixtures as in every case; there is no Client status."""
    for child in (run.first, run.server):
        run.sup.command(child, b"STOP\n")
        contract.require(run.sup.wait(child, run.limit(30)) == 0, child.name + " did not stop cleanly")
    run.stop_fixtures()


def verdict(counters, result):
    """A punch through both NATs, from the raw evidence; the common checks and the NAT probe are the caller's."""
    observations = result.get("observations") or {}
    observed, target = observations.get("peer") or {}, observations.get("target") or {}
    request, reply = worker.payloads(target.get("nonce"))
    refused(observed)
    allowed(observed)
    crossed(observed, reply)
    contract.require(worker.ADMITTED in str(observed.get("admitted_line")), "the target admission detector was not proven live")
    contract.require((target.get("request_bytes"), target.get("reply_bytes")) == (len(request), len(reply)),
                     "the fixed target did not see exactly one exact exchange")
    lines = (result.get("markers") or {}).get("peer_lines") or {}
    answer = str(lines.get("answer"))
    contract.require(OFFER_LINE in answer and answer.endswith("answer=sent"), "peer-b printed no answered punch offer")
    punch = re.search(r"shaar: client punch candidates=(\d+) ", str(lines.get("punch")))
    contract.require(punch is not None and int(punch.group(1)) >= 1, "peer-a printed no punch attempt with candidates")
    for router in ROUTERS:
        for name in ("peer_sent", "peer_recv", "ygg_tcp"):
            contract.require(counters[router][name]["packets"] > 0,
                             f"{router} {name} is zero: no punched path between the routers over the rendezvous")
