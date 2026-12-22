"""Group `peer`: two `shaar-peer-probe` processes, each a Server and the key-only lane to the other, behind the two NATs.

The functions take the case's `runtime.case.Run`; this module does not import it."""

from pathlib import Path
import re
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "runtime"))
import configs  # noqa: E402
import contract  # noqa: E402
import dynamic  # noqa: E402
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
# The blocked case (flow `peer-blocked`): UDP is dropped at the first dial and lifted before the second.
BLOCKED_FLOW = "peer-blocked"
STANDBY_ROUTE = b"shaar-client: route path=ygg-standby"
NATIVE_ROUTE = contract.ROUTE_LINE.encode("ascii")
# `peer-b` printed that its probe burst ended.
BURST = b"shaar: server punch candidates="
# Product counters that stay zero while UDP is blocked.
CROSSED = ("peer_sent", "peer_recv", "native_out")
# Both punch lines under the block; the native route after the lift; more than the 5 s stable hold of the path policy.
ATTEMPT_SECONDS, NATIVE_SECONDS, HOLD_SECONDS = 20, 45, 7


def start(run, name, namespace, config, needles):
    child = run.launch(name, namespace, run.products[PROBE]["executable"], [config], markers=needles)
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
    spec = contract.CASES[run.case]
    standby = spec["flow"] == BLOCKED_FLOW
    accepts = ["--accepts", str(spec["target_accepts"])] if spec["target_accepts"] > 1 else []
    run.target = run.launch("target", "host_b", run.tools["python"],
                            ["-I", str(WORKER), "target", run.nonce, *accepts, "--announce"], markers=(ADMITTED,))
    contract.require(run.await_event(run.target, "SHAAR_NAT_READY", run.limit(20))["port"] == contract.TARGET_PORT,
                     "fixed target port differs")
    run.identity(run.target)
    # `peer-a` allows `peer-b`, so its own punch desk holds that link. `peer-b` allows `peer-a` from the start only in
    # the blocked case; otherwise it starts with a spare key only.
    admitted = a_key if standby else spare
    configured = {}
    for name, namespace, key_file, allowed in ((B, "host_b", "server.key", admitted), (A, "host_a", "client.key", b_key)):
        allow = run.owned_file("allow-" + name + ".txt", configs.allowlist_text(allowed))
        configured[name] = run.owned_file(name + ".ktav", configs.server_text(
            run.case, str(run.work / "keys" / key_file), allow, run.ports, None, ns=namespace))
    run.active_start = time.monotonic()
    run.active_end = min(run.active_start + contract.ACTIVE_SECONDS, wan_started + 95)
    run.server = start(run, B, "host_b", configured[B], (ANSWERED, BURST) if standby else (ANSWERED,))
    publication = run.await_event(run.wan, "SHAAR_NAT_PUBLICATION", run.limit(45), watch=(run.server,))
    contract.validate_publication(publication, run.nonce, b_key)
    # The lane of `peer-a` looks the record up once and keeps it, so it must already name the router of `peer-b`.
    run.publication = run.ev["publication"] = run.await_router_record(publication, False)
    run.first = start(run, A, "host_a", configured[A],
                      (PUNCHED, STANDBY_ROUTE, NATIVE_ROUTE) if standby else (PUNCHED,))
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


def served(result, path, reply, when):
    """One dial result: served on `path` with the exact reply."""
    result = result or {}
    contract.require(result.get("op") == "dial" and result.get("ok") is True, f"the dial {when} failed")
    contract.require(result.get("path") == path, f"the dial {when} did not take the {path} path")
    contract.require(result.get("reply_hex") == reply.hex(), "the reply is not the exact fixed-target reply")


def crossed(observed, reply):
    """The dial after `ALLOW` was served on the native path with the exact reply."""
    served(observed.get("second_dial"), "native", reply, "after ALLOW")


def under_block(observed):
    """Both routers dropped UDP, none crossed, and the dial moved Ygg TCP through both."""
    block = observed.get("blocked") or {}
    for router in ROUTERS:
        dropped = (block.get("drops") or {}).get(router) or {}
        contract.require(dropped.get("packets", 0) > 0, f"the block dropped no UDP at {router}: nothing was tried under it")
    contract.require(block.get("native_route") is False, "peer-a printed a native route while UDP was blocked")
    contract.require(block.get("crossed") == {router: dict.fromkeys(CROSSED, 0) for router in ROUTERS},
                     "UDP crossed a router while it was blocked")
    growth = block.get("ygg_tcp_growth") or {}
    contract.require(all(growth.get(router, 0) > 0 for router in ROUTERS),
                     "the dial under the block moved no Yggdrasil TCP through both routers")


def returned(observed, reply):
    """A native route within the bound of the lift, then a dial served on it."""
    seconds = observed.get("native_seconds")
    contract.require(type(seconds) in (int, float) and 0 <= seconds <= NATIVE_SECONDS,
                     f"no native route within {NATIVE_SECONDS} s of the lift")
    served(observed.get("second_dial"), "native", reply, "after the lift")


def blocked(run):
    """A dial under a UDP block, served over the standby; the block is lifted and a new dial is native."""
    a, b = run.first, run.server
    observed = run.ev["observations"].setdefault("peer", {})
    lines = run.ev["markers"].setdefault("peer_lines", {})
    request, reply = worker.payloads(run.nonce)
    dial = "DIAL " + run.server_key + " " + request.hex()
    dynamic.install(run.cfg, run.tools, "native", run.ports, run.limit(10))
    before = {router: run.counters(router)["ygg_tcp"] for router in ROUTERS}
    observed["first_dial"] = command(run, a, dial)
    served(observed["first_dial"], "ygg-standby", reply, "under the block")
    # Both ends must have tried UDP under the block before it is lifted.
    deadline = min(run.limit(ATTEMPT_SECONDS), run.active_end)
    for name, child, needle in (("standby_route", a, STANDBY_ROUTE), ("punch", a, PUNCHED),
                                ("answer", b, ANSWERED), ("burst", b, BURST)):
        lines[name] = run.sup.mark(child, needle, deadline)
    now = {router: run.counters(router) for router in ROUTERS}
    block = observed["blocked"] = {
        "native_route": a.markers[NATIVE_ROUTE] is not None,
        "crossed": {router: {name: now[router][name] for name in CROSSED} for router in ROUTERS},
        "ygg_tcp_growth": {router: now[router]["ygg_tcp"] - before[router] for router in ROUTERS}}
    block["drops"], lifted_at = dynamic.remove(run.cfg, run.tools, "native", run.limit(10))
    under_block(observed)
    lines["native_route"] = run.sup.mark(a, NATIVE_ROUTE, min(lifted_at + NATIVE_SECONDS, run.active_end))
    observed["native_seconds"] = round(time.monotonic() - lifted_at, 3)
    run.settle(HOLD_SECONDS)
    observed["second_dial"] = command(run, a, dial)
    returned(observed, reply)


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


def blocked_lines(lines):
    """The product's own lines of the blocked case."""
    for name, needle in (("standby_route", STANDBY_ROUTE), ("native_route", NATIVE_ROUTE)):
        contract.require(needle.decode("ascii") in str(lines.get(name)), f"peer-a printed no {name.replace('_', ' ')} line")
    burst = str(lines.get("burst"))
    contract.require(BURST.decode("ascii") in burst and " outcome=fallback " in burst,
                     "peer-b printed no probe burst that ran out under the block")
    contract.require(" outcome=fallback " in str(lines.get("punch")), "the punch of peer-a under the block did not fail")


def verdict(spec, counters, result):
    """The peer cases from the raw evidence; the common checks and the NAT probe are the caller's."""
    observations = result.get("observations") or {}
    observed, target = observations.get("peer") or {}, observations.get("target") or {}
    request, reply = worker.payloads(target.get("nonce"))
    lines = (result.get("markers") or {}).get("peer_lines") or {}
    standby = spec["flow"] == BLOCKED_FLOW
    if standby:
        served(observed.get("first_dial"), "ygg-standby", reply, "under the block")
        under_block(observed)
        returned(observed, reply)
        blocked_lines(lines)
    else:
        refused(observed)
        allowed(observed)
        crossed(observed, reply)
        contract.require(worker.ADMITTED in str(observed.get("admitted_line")),
                         "the target admission detector was not proven live")
    count = spec["target_accepts"]
    contract.require((target.get("request_bytes"), target.get("reply_bytes")) == (count * len(request), count * len(reply)),
                     f"the fixed target did not see exactly {'two exact exchanges' if count == 2 else 'one exact exchange'}")
    answer = str(lines.get("answer"))
    contract.require(OFFER_LINE in answer and answer.endswith("answer=sent"), "peer-b printed no answered punch offer")
    punch = re.search(r"shaar: client punch candidates=(\d+) ", str(lines.get("punch")))
    contract.require(punch is not None and int(punch.group(1)) >= 1, "peer-a printed no punch attempt with candidates")
    # A counter that read 0 under the block has to count once it is lifted.
    live = ("peer_sent", "peer_recv", "ygg_tcp") + (("native_out",) if standby else ())
    for router in ROUTERS:
        for name in live:
            contract.require(counters[router][name]["packets"] > 0,
                             f"{router} {name} is zero: no punched path between the routers over the rendezvous")
