"""One controlled product case: helpers, normal products, exact APP bytes and kernel observations."""

import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "flows"))
import configs  # noqa: E402
import contract  # noqa: E402
import dynamic  # noqa: E402
import scenarios  # noqa: E402
import kernel  # noqa: E402
import natprobe  # noqa: E402
import network  # noqa: E402
import observe  # noqa: E402
import peer  # noqa: E402
import processes  # noqa: E402
import worker  # noqa: E402

WORKER = HERE / "worker.py"
GATEWAY = HERE.parent / "gateway.py"
FIXTURE_ARGS = ["--ignored", "--exact", "process_smoke::composed::nat::fixture_child", "--nocapture", "--test-threads=2"]
STARTUP = b"composed startup:"
RESERVE_FAIL = contract.RESERVE_FAIL
# Fixed delay for filler Servers to take their relay reservations; the reservation has no observable signal.
RELAY_SETTLE_SECONDS = 8
ACTIVE_SECONDS = contract.ACTIVE_SECONDS


def atomic(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("x", encoding="utf-8") as stream:
        json.dump(value, stream)
    os.replace(temporary, path)


def app_expectation(spec, result, ok=None):
    """Exact APP outcome (ok: success expected; default from the case); a denied/failed stream never counts as a pass."""
    request, reply = worker.payloads(result["nonce"])
    if spec["target_accepts"] > 0 if ok is None else ok:
        contract.require(result.get("denied") is False and result.get("reply_bytes") == len(reply)
                         and result.get("request_bytes") == len(request), "APP did not receive the exact fixed-target reply")
    else:
        contract.require(result.get("denied") is True and result.get("reply_bytes") == 0
                         and result.get("terminal") in ("eof", "reset"), "APP stream did not fail closed without reply bytes")


def target_expectation(spec, nonce, result):
    request, reply = worker.payloads(nonce)
    count = spec["target_accepts"]
    want = {"accepts": count, "request_bytes": count * len(request), "reply_bytes": count * len(reply)}
    contract.require({key: result.get(key) for key in want} == want, "fixed-target accept/byte receipt differs from the case")



class Run:
    def __init__(self, cfg, root, case, products, tools, supervisor, purpose, started):
        self.cfg, self.root, self.case, self.spec = cfg, root, case, contract.CASES[case]
        self.products, self.tools, self.sup, self.purpose = products, tools, supervisor, purpose
        self.nonce, self.uid, self.gid = cfg["nonce"], cfg["helper_uid"], cfg["helper_gid"]
        self.work, self.started = root / "work", started
        self.hard = supervisor.deadline
        self.client_ns = contract.client_ns(self.spec)
        self.live = {}
        self.client, self.fillers, self.gateway, self.gateways = None, [], None, {}
        self.capture = None
        self.ev = {"case": case, "purpose": purpose, "identities": {}, "observations": {}, "markers": {}}

    def limit(self, seconds):
        return min(time.monotonic() + seconds, self.hard)

    def launch(self, name, ns, exe, args, env=None, markers=()):
        argv = processes.namespace_command(self.cfg, ns, exe, args, self.tools["ip"], self.tools["setpriv"],
                                           lan=self.spec["net"] in contract.SEGMENT_NETS)
        return self.sup.spawn(name, argv, env or {}, markers)

    def identity(self, child):
        """Exact /proc privilege receipt for long-lived children read after their readiness signal."""
        self.ev["identities"][child.name] = self.sup.verify_identity(child, self.uid, self.gid)

    def await_event(self, child, kind, deadline, watch=()):
        while True:
            for guard in watch:
                if guard.exited:
                    raise RuntimeError(f"owned product exited unexpectedly: {guard.name} rc={guard.returncode}")
            if child.events or (child.exited and child.open_streams == 0):
                return self.sup.event(child, kind, deadline)
            self.sup.step(deadline)

    def await_router_record(self, publication, sealed):
        """Mapped cases: the Client resolves once and Ygg is closed to it, so it starts on the record that already names the
        router address. The Server publishes that record after its first one, once two reflexive windows agree (dispatch
        44566409803). The shifted case instead waits, bounded, for the EXACT signed tuple V:q as one entry: a separate
        IP and port match is never accepted, and the exact tuple must exist before the Client starts."""
        router, deadline = contract.ip_for("rtr_b_wan"), self.limit(30)
        endpoint = (router + ":" + str(contract.SHIFTED_PORT)) if self.spec.get("gateway") == "shifted" else None

        def ready(record):
            return contract.names_endpoint(record, endpoint) if endpoint else contract.names_address(record, router)

        for _ in range(contract.MAX_PUBLICATIONS):
            if ready(publication):
                return publication
            publication = self.await_event(self.wan, "SHAAR_NAT_PUBLICATION", deadline, watch=(self.server,))
            contract.validate_publication(publication, self.nonce, self.server_key, sealed=sealed)
        contract.require(ready(publication), "the Server never published a record that names the required router endpoint")
        return publication

    def await_chain_record(self, publication, sealed):
        """Chain grant cases: the Client starts once a record names the OUTER router address at all; the exact
        tuple (address and port together) is the verdict's oracle once the receipts name the granted outer port."""
        outer, deadline = contract.ip_for("rtr_b_wan"), self.limit(30)

        def ready(record):
            return contract.names_address(record, outer)

        for _ in range(contract.MAX_PUBLICATIONS):
            if ready(publication):
                return publication
            publication = self.await_event(self.wan, "SHAAR_NAT_PUBLICATION", deadline, watch=(self.server,))
            contract.validate_publication(publication, self.nonce, self.server_key, sealed=sealed)
        contract.require(ready(publication), "the Server never published a record that names the outer chain endpoint")
        return publication

    def await_chain_withdrawal(self, publication, sealed, deadline):
        """Chain loss: waits, bounded, for a record that no longer names the outer chain address.

        Consumes at most MAX_PUBLICATIONS further publication events; every consumed sequence must be
        strictly greater than the previous one."""
        outer = contract.ip_for("rtr_b_wan")
        last = publication
        for _ in range(contract.MAX_PUBLICATIONS):
            if not contract.names_address(last, outer):
                return last
            current = self.await_event(self.wan, "SHAAR_NAT_PUBLICATION", deadline, watch=(self.server,))
            contract.validate_publication(current, self.nonce, self.server_key, sealed=sealed)
            contract.require(type(last.get("sequence")) is int and type(current.get("sequence")) is int
                             and current["sequence"] > last["sequence"],
                             "post-loss publication sequence is not strictly increasing")
            last = current
        contract.require(not contract.names_address(last, outer),
                         "the Server never published a withdrawal record after the chain loss")
        return last

    def helper(self, name, ns, role, verify=True, **extra):
        env = {"SHAAR_NAT_ROLE": role, "SHAAR_NAT_NONCE": self.nonce, **extra}
        child = self.launch(name, ns, self.products["identity-helper"]["executable"], FIXTURE_ARGS, env)
        ready = self.await_event(child, "SHAAR_NAT_READY", self.limit(40))
        contract.validate_ready(ready, role, self.nonce, child.process.pid)
        if verify:
            self.identity(child)
        return child, ready

    def python_worker(self, name, ns, role, *extra):
        argv = ["-I", str(WORKER), role, self.nonce, *extra]
        return self.launch(name, ns, self.tools["python"], argv)

    def owned_file(self, name, text):
        path = self.work / name
        with path.open("x", encoding="utf-8") as stream:
            stream.write(text)
        os.chown(path, self.uid, self.gid)
        os.chmod(path, 0o600)
        self.ev["observations"].setdefault("config_sha256", {})[name] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return str(path)

    def other_key(self):
        """A valid identity seed that no allowlist contains: the unauthorized Client's private key file."""
        return self.seed_key("other", 0xD3)

    def seed_key(self, name, byte):
        """Private key file of a distinct fixture identity, owned by the unprivileged helper identity."""
        path = self.work / "keys" / (name + ".key")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(bytes([byte]) * 32)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(path, self.uid, self.gid)
        os.chmod(path, 0o600)
        return str(path)

    def product(self, name, ns, config, binary=None, extra=()):
        exe = self.products["shaar-" + (binary or name)]["executable"]
        # The cases without a path read the Client's exit status; without the flag it would keep trying.
        words = ["connect", "--exit-without-path"] if (binary or name) == "client" else []
        child = self.launch(name, ns, exe, [*words, "--config", config], markers=(STARTUP, *extra))
        self.ev["markers"][name] = self.sup.mark(child, STARTUP, self.limit(30))
        self.identity(child)
        return child

    def client_needles(self):
        """Output lines the Client must print: the punch trace and the route line of a punch, the route line alone of a mapped path."""
        if self.spec.get("direct"):
            return (contract.PUNCH_DIRECT, contract.ROUTE_LINE)
        return (contract.ROUTE_LINE,) if self.spec.get("route_line") else ()

    def collect_client_lines(self):
        """Direct-path cases: the Client's route (and punch) lines appear when the APP dials, so they are read after the flow."""
        for needle in self.client_needles():
            line = self.sup.mark(self.client, needle.encode("ascii"), self.limit(15))
            self.ev["markers"].setdefault("client_lines", {})[needle] = line

    def server_needles(self):
        """Chain cases: the Server's expected outcome line and every other outcome token it must not print."""
        return contract.chain_server_needles(self.spec)

    def collect_server_lines(self):
        """Chain cases: the Server prints its outcome line when the episode ends, so it is read after the flow, before stop_all."""
        expected = contract.chain_expected_line(self.spec)
        if expected is None:
            return
        lines = self.ev["markers"].setdefault("server_lines", {})
        for needle in contract.chain_forbidden_tokens(expected):
            captured = self.server.markers.get(needle.encode("ascii"))
            if captured is not None:
                lines[needle] = captured  # kept in the evidence even when the expected line never comes
        lines[expected] = self.sup.mark(self.server, expected.encode("ascii"), self.limit(15))

    def calibrate_and_install(self, ports):
        deadline = self.limit(45)
        chain = self.spec.get("chain") is not None
        pairs = ((("rtr_a", "host_a"), ("rtr_b", "rtr_c"), ("rtr_c", "srv")) if chain
                 else (("rtr_a", "host_a"), ("rtr_b", "host_b")))
        self.ev["quota_calibration"] = [kernel.calibrate_quota(self.cfg, self.tools, router, host, deadline)
                                        for router, host in pairs]
        self.ev["observe_calibration"] = [observe.calibrate(self.cfg, self.tools, router, host, deadline)
                                          for router, host in pairs]
        flavor = network.PROFILES[self.case].get("nat")
        if flavor in natprobe.STATEMENTS:
            self.ev["nat_calibration"] = [natprobe.calibrate(self.cfg, self.tools, router, host, flavor, deadline)
                                          for router, host in pairs[:2]]
        if flavor == "cone" and not chain:
            self.ev["punch_control"] = natprobe.punch(self.cfg, self.tools, deadline)
        if chain:
            # A later pair probes THROUGH routers calibrated earlier (the rtr_c and srv probes cross rtr_b), so every
            # observation table starts the case from a fresh zero after the last calibration traffic.
            for router in network.routers(self.case):
                observe.rezero(self.cfg, self.tools, router, deadline)
        self.ev["rules"] = [kernel.install_rules(self.cfg, self.tools, router, self.case, ports, self.purpose, deadline)
                            for router in network.routers(self.case)]
        return {router: kernel.snapshot(self.cfg, self.tools, router, deadline) for router in network.routers(self.case)}

    def counters(self, router):
        """Validated packet counters of the case's product table right now."""
        document = kernel.snapshot(self.cfg, self.tools, router, self.limit(10))
        found = network.snapshot(document, self.cfg["prefix"], self.purpose)["counters"]
        return {name: value["packets"] for name, value in found.items()}

    def expect_app(self, result, ok):
        app_expectation(self.spec, result, ok)

    def app_once(self, name, deadline, guards, denied, attempts=None, pause=None):
        """One bounded APP campaign; returns (ready, result, monotonic completion time)."""
        extra = ["--deadline", str(int(deadline))]
        if denied:
            extra.append("--deny")
        if attempts is not None:
            extra += ["--attempts", str(attempts)]
        if pause is not None:
            extra += ["--pause", str(pause)]
        app = self.python_worker(name, self.client_ns, "app", *extra)
        ready = self.await_event(app, "SHAAR_NAT_READY", self.limit(deadline), watch=guards)
        result = self.await_event(app, "SHAAR_NAT_RESULT", self.limit(deadline + 5), watch=guards)
        done = time.monotonic()
        self.expect_app(result, not denied)
        contract.require(self.sup.wait(app, self.limit(10)) == 0, "APP worker failed")
        return ready, result, done

    def verify_kernel(self, before):
        net = self.spec["net"]
        deadline = self.limit(20)
        report, watched = {}, {}
        for router in network.routers(self.case):
            after = kernel.snapshot(self.cfg, self.tools, router, deadline)
            watched[router] = observe.read(self.cfg, self.tools, router, deadline)
            self.ev["observe"] = watched  # recorded before any verdict so a violation keeps its evidence
            client_side = router == "rtr_a"
            report[router] = network.verify(before[router], after, self.cfg["prefix"], self.purpose, blocked=net == "blocked",
                                            require_nat=client_side and net in ("nat", "failover", "recover"),
                                            require_drop=client_side and net == "blocked",
                                            immutable_reference=self.shifted_rule_reference if router == "rtr_b" and hasattr(self, "shifted_rule_reference") else None)
            if not (self.spec.get("chain") is not None and router in ("rtr_b", "rtr_c")):
                observe.verify_zero(watched[router], router)  # the bounded chain walk is judged by verdicts.no_outside_contact
        self.ev["kernel"] = report
        self.ev["forwarded_bytes"] = sum(item["quota_used"] for item in report.values())

    def observe_nat(self):
        """Conntrack tuple while mappings are fresh; counters in verify_kernel are the required NAT oracle."""
        if self.spec["net"] != "nat":
            return
        native_ports = kernel.native_candidates(self.publication["native_addresses"], self.ports["dht"])
        seen = self.ev["observations"]
        try:
            lines = kernel.conntrack_lines(self.cfg, self.tools, "rtr_a", self.limit(20))
        except ValueError as error:
            seen["native_nat_tuple_unavailable"] = str(error)[:200]
            return
        (self.root / "conntrack-rtr-a.txt").write_text("\n".join(lines[:512]) + "\n", encoding="utf-8")
        found = kernel.nat_observation(lines, self.cfg["ip"]["host_a"], self.cfg["ip"]["rtr_a_wan"], native_ports)
        if found is None:
            seen["native_nat_tuple_unavailable"] = f"no matching replied entry among {len(lines)} conntrack entries"
        else:
            seen["native_nat_tuple"] = found

    def stop_all(self):
        sup, spec = self.sup, self.spec
        if spec["net"] == "peer":
            return peer.stop(self)
        expected, client_code = contract.final_client_exit(spec), None
        if self.client is not None:
            if expected == 0 and not self.client.exited:
                sup.interrupt(self.client)
            client_code = sup.wait(self.client, self.limit(45))
            contract.require(client_code == expected, f"Client exit status {client_code} differs from the case")
        server_expected = spec.get("server_exit", 0)
        if server_expected == 0:
            sup.interrupt(self.server)
        contract.require(sup.wait(self.server, self.limit(30)) == server_expected, "Server exit status differs from the case")
        if self.gateway is not None:
            self.stop_gateway()
        for router in self.gateways:
            self.stop_chain_gateway(router)
        for filler in self.fillers:
            sup.interrupt(filler)
            contract.require(sup.wait(filler, self.limit(30)) == 0, "filler Server did not shut down normally")
        self.stop_fixtures()
        return client_code

    def stop_fixtures(self):
        """The fixed target (its exact receipt) and the WAN helper, after the products of the case ended."""
        sup, spec = self.sup, self.spec
        sup.send_stdin(self.target, ("STOP " + self.nonce + "\n").encode("ascii"))
        receipt = self.await_event(self.target, "SHAAR_NAT_RESULT", self.limit(20))
        target_expectation(spec, self.nonce, receipt)
        self.ev["observations"]["target"] = receipt
        contract.require(sup.wait(self.target, self.limit(20)) == 0, "fixed-target worker failed")
        stopper = self.python_worker("stop-wan", "wan", "stop", "--port", str(self.wan_ready["control_port"]))
        self.await_event(stopper, "SHAAR_NAT_RESULT", self.limit(20))
        contract.require(sup.wait(stopper, self.limit(20)) == 0, "WAN control worker failed")

    def fill_relay(self, index, allow):
        """An extra composed Server with its own identity: it holds one of the owned relay's two reservations."""
        name = f"filler{index}"
        key = self.seed_key(name, 0xE0 + index)
        config = self.owned_file(name + ".ktav", configs.server_text(self.case, key, allow, self.ports, self.relay, ns="wan"))
        return self.product(name, "wan", config, binary="server")

    def start_gateway(self, mode):
        """Mapped cases: the PCP gateway of the Server's router, a privileged child of this controller (like its nft commands)."""
        ip = contract.IPS
        argv = kernel.ns_argv(self.tools, self.cfg, "rtr_b", self.tools["python"], "-I", str(GATEWAY),
                              "--nonce", self.nonce, "--prefix", self.cfg["prefix"], "--nft", self.tools["nft"],
                              "--listen", contract.ROUTER_LAN["rtr_b"], "--wan", ip["rtr_b_wan"], "--client", ip["host_b"], "--mode", mode)
        if mode == "shifted":
            # The shifted PCP response reports a fixture-only address distinct from the DNAT match address V.
            argv += ["--reported", contract.SHIFTED_REPORTED_IP]
        child = self.sup.spawn("gateway", argv, {"SHAAR_NAT_ROLE": "gateway", "SHAAR_NAT_NONCE": self.nonce})
        contract.validate_ready(self.await_event(child, "SHAAR_NAT_READY", self.limit(20)), "gateway", self.nonce, child.process.pid)
        self.ev["observations"]["gateway_privilege"] = "root in the owned Server-router namespace, started and reaped by the controller"
        return child

    def start_chain_gateway(self, router, profile):
        """Chain cases: one privileged gateway per Server-side router, started before the Server and reaped after
        it, never counted among the unprivileged identities; `none` is the honest silent hop (a responder process that opens no socket)."""
        listen, wan, behind = contract.CHAIN_GATEWAYS[router]
        argv = kernel.ns_argv(self.tools, self.cfg, router, self.tools["python"], "-I", str(GATEWAY),
                              "--nonce", self.nonce, "--prefix", self.cfg["prefix"], "--nft", self.tools["nft"],
                              "--listen", listen, "--wan", wan, "--client", behind,
                              "--mode", contract.CHAIN_GATEWAY_MODES[profile],
                              "--protocol", contract.CHAIN_GATEWAY_PROTOCOLS[profile])
        lifetime = getattr(self, "spec", {}).get("chain_lifetime")
        if lifetime is not None:
            argv += ["--max-lifetime", str(lifetime)]
        # The router key has an underscore; a child log identity is lowercase letters, digits and hyphens only.
        child = self.sup.spawn("gateway-" + router.replace("_", "-"), argv,
                               {"SHAAR_NAT_ROLE": "gateway", "SHAAR_NAT_NONCE": self.nonce})
        ready = self.await_event(child, "SHAAR_NAT_READY", self.limit(20))
        contract.validate_ready(ready, "gateway", self.nonce, child.process.pid)
        contract.require(ready.get("protocol", "pcp") == contract.CHAIN_GATEWAY_PROTOCOLS[profile],
                         "the chain gateway started the wrong protocol family")
        self.ev["observations"]["gateway_privilege"] = "root in the owned chain router namespaces, started and reaped by the controller"
        return child

    def switch_chain_gateway(self, router):
        """Sends SIGUSR1 to one chain gateway, switching it to refuse later non-delete requests."""
        self.sup.signal(self.gateways[router], signal.SIGUSR1)
        return time.monotonic()

    def install_shifted_guard(self):
        """Consume the gateway's nonce/PID-bound MAP event, install its exact guard, then refresh Router-B baseline."""
        mapped = self.await_event(self.gateway, "SHAAR_NAT_MAP", self.limit(20), watch=(self.server,))
        contract.require(mapped.get("nonce") == self.nonce and mapped.get("pid") == self.gateway.process.pid
                         and type(mapped.get("pcp_nonce")) is str
                         and contract.hex_value(mapped.get("pcp_nonce"), 24)
                         and mapped.get("external") == contract.SHIFTED_PORT
                         and mapped.get("wan") == contract.ip_for("rtr_b_wan")
                         and type(mapped.get("internal")) is int,
                         "shifted MAP event did not bind the owned gateway nonce/PID and exact q tuple")
        self.ev["observations"]["shifted_map"] = mapped
        text = network.shifted_guard_rule(self.cfg["prefix"], mapped["internal"], mapped["external"]).encode("ascii")
        argv = kernel.ns_argv(self.tools, self.cfg, "rtr_b", self.tools["nft"])
        deadline = self.limit(10)
        kernel.checked(argv + ["--check", "--file", "-"], deadline, text, "shifted ingress guard syntax check")
        kernel.checked(argv + ["--file", "-"], deadline, text, "shifted ingress guard install")
        # Keep the fresh zero-accounting baseline; this post-install snapshot is only the immutable-rule reference.
        self.shifted_rule_reference = kernel.snapshot(self.cfg, self.tools, "rtr_b", self.limit(10))
        return mapped

    def stop_gateway(self):
        """Ends the gateway after the Server's joined close, so a mapping deleted at close is part of its receipt."""
        self.sup.interrupt(self.gateway)
        self.ev["observations"]["gateway"] = self.await_event(self.gateway, "SHAAR_NAT_RESULT", self.limit(20))
        contract.require(self.sup.wait(self.gateway, self.limit(20)) == 0, "PCP gateway did not stop gracefully")

    def stop_chain_gateway(self, router):
        """Ends one chain gateway after the Server's joined close, so its mapping lifecycle is in the receipt."""
        child = self.gateways[router]
        self.sup.interrupt(child)
        receipt = self.await_event(child, "SHAAR_NAT_RESULT", self.limit(20))
        self.ev["observations"]["gateway" if router == "rtr_b" else "chain_inner"] = receipt
        contract.require(self.sup.wait(child, self.limit(20)) == 0, "chain gateway did not stop gracefully")

    def settle(self, seconds):
        """Bounded fixed delay for an effect with no observable signal; owned children stay supervised meanwhile."""
        end = self.limit(seconds)
        while time.monotonic() < end:
            for child in self.fillers:
                if child.exited:
                    raise RuntimeError(f"owned filler exited during the settle delay: {child.name} rc={child.returncode}")
            try:
                self.sup.step(end)
            except TimeoutError:
                break

    def client_hint(self):
        """IPv6 cases: the published IPv6 candidate as the Client's direct-address hint, with IPv4 Native UDP between the hosts dropped."""
        if self.spec.get("hint") != "v6":
            return None
        found = [item for item in self.publication["native_addresses"] if item.startswith("[")]
        contract.require(len(found) == 1 and found[0].startswith("[" + contract.V6["rtr_b"] + "]:"),
                         f"signed Server record lacks its IPv6 candidate: {self.publication['native_addresses']}")
        dynamic.install(self.cfg, self.tools, "v4", self.ports, self.limit(10))
        self.ev["observations"]["ipv6"] = {"hint": found[0]}
        return found[0]

    def provision(self):
        """Keys, the WAN fixtures and the calibrated router tables: what every case starts from."""
        spec, ev = self.spec, self.ev
        helper, keys = self.helper("keys", "wan", "keys", verify=False, SHAAR_NAT_DIRECTORY=str(self.work / "keys"))
        contract.require(self.sup.wait(helper, self.limit(20)) == 0, "identity provisioning helper failed")
        for name in ("server.key", "client.key"):
            status = (self.work / "keys" / name).stat()
            contract.require(status.st_uid == self.uid and status.st_mode & 0o777 == 0o600, "provisioned key ownership/mode differs")
        ev["observations"]["key_files"] = "owned by the unprivileged helper identity, mode 0600"
        self.server_key = keys["server_key"]
        self.wan, self.wan_ready = self.helper("wan", "wan", "wan", SHAAR_NAT_SERVICE_KEY=self.server_key,
                                               **({"SHAAR_NAT_DHT_OBSERVED": "1"} if spec.get("dht_observed") else {}))
        wan_started = time.monotonic()
        ready = self.wan_ready
        self.ports = {"dht": ready["dht_port"], "relay": ready["relay_port"], "transit": ready["transit_port"]}
        ev["wan"] = {**self.ports, "control_port": ready["control_port"], "relay_peer": ready["relay_peer"]}
        self.before = self.calibrate_and_install(self.ports)
        try:
            self.start_capture()
        except Exception as error:
            self.capture_error = f"{type(error).__name__}: {error}"[:200]
            ev["capture"] = {"status": "fail", "error": self.capture_error}
        return keys, wan_started

    def live_hook(self, after_live, **live):
        """Records the live products for the cleanup controls, then runs the controller's live-phase hook."""
        atomic(self.root / "records/children_started", {"nonce": self.nonce, "pids": {k: v.process.pid for k, v in live.items()}})
        after_live()

    def await_start_record(self, sealed):
        """Every mapped case, the refusing gateway included, starts the Client on a record that names the router (a
        refused mapping is still named by the voted address): the Client then has that endpoint to try and the closed
        gateway is really exercised. A chain that cannot be reached never names its outer router, so it does not wait."""
        spec = self.spec
        if spec.get("gateway") and not spec.get("chain"):
            self.publication = self.await_router_record(self.publication, sealed)
        if spec.get("chain") and spec["target_accepts"] > 0:
            self.publication = self.await_chain_record(self.publication, sealed)

    def bring_up(self, after_live):
        spec, ev = self.spec, self.ev
        if spec["net"] == "peer":
            return peer.bring_up(self, after_live)
        keys, wan_started = self.provision()
        client_key = keys["client_key"]
        if spec["net"] in contract.SEGMENT_NETS:
            kernel.isolate_segment(self.cfg, self.tools, self.limit(10))
        if spec["net"] == "ipv6":
            kernel.add_segment_v6(self.cfg, self.tools, self.limit(10))
        count = spec["target_accepts"]
        target_args = ["--deny"] if count == 0 else ["--accepts", str(count)] if count > 1 else []
        if spec.get("target_abandoned"):
            target_args += ["--abandoned", str(spec["target_abandoned"])]
        self.target = self.python_worker("target", spec["server_ns"], "target", *target_args)
        contract.require(self.await_event(self.target, "SHAAR_NAT_READY", self.limit(20))["port"] == contract.TARGET_PORT,
                         "fixed target port differs")
        self.identity(self.target)
        self.relay = None if spec.get("norelay") else self.wan_ready["relay_peer"]
        allow = self.owned_file("allowlist.txt", configs.allowlist_text(client_key))
        # One shared secret of the encrypted publication: the Server seals the record under it, the Client opens it with it.
        address_key = self.seed_key("address", 0xA7) if spec.get("publish") == "encrypted" else None
        server_cfg = self.owned_file("server.ktav", configs.server_text(
            self.case, str(self.work / "keys/server.key"), allow, self.ports, self.relay, address_key=address_key))
        for index in range(1, spec.get("fillers", 0) + 1):
            self.fillers.append(self.fill_relay(index, allow))
        if self.fillers:
            self.settle(RELAY_SETTLE_SECONDS)
        self.active_start = time.monotonic()
        self.active_end = min(self.active_start + ACTIVE_SECONDS, wan_started + 95)
        failing = contract.server_fails(spec)
        if spec.get("chain"):
            for router, profile in zip(("rtr_c", "rtr_b"), spec["chain"]):
                self.gateways[router] = self.start_chain_gateway(router, profile)
        elif spec.get("gateway"):
            self.gateway = self.start_gateway(spec["gateway"])
        server_markers = (RESERVE_FAIL,) if failing else ()
        server_markers += tuple(needle.encode("ascii") for needle in self.server_needles())
        self.server = self.product("server", spec["server_ns"], server_cfg, extra=server_markers)
        if failing:
            return  # the flow observes the Server's own typed startup failure; no record, Client or live-phase hook
        if spec.get("gateway") == "shifted":
            self.install_shifted_guard()
        self.publication = self.await_event(self.wan, "SHAAR_NAT_PUBLICATION", self.limit(45), watch=(self.server,))
        contract.validate_publication(self.publication, self.nonce, self.server_key, sealed=address_key is not None)
        server_ip = contract.ip_for(spec["server_ns"])
        if address_key is None:
            contract.require(any(item.rpartition(":")[0] == server_ip for item in self.publication["native_addresses"]),
                             "signed Server record lacks its namespace Native address")
        self.await_start_record(address_key is not None)
        ev["publication"] = self.publication
        hint = self.client_hint()
        client_config = configs.client_text(
            self.case, self.server_key, str(self.work / "keys/client.key"), self.ports, self.relay, hint, address_key=address_key)
        if spec.get("norelay"):
            contract.require(self.relay is None and "relay:" not in client_config and "relay_address:" not in client_config,
                             "a no-relay case must have no Client relay configuration fields")
            ev["observations"]["client_relay_config"] = False
        client_cfg = self.owned_file("client.ktav", client_config)
        punch = tuple(needle.encode("ascii") for needle in self.client_needles())
        self.client = self.product("client", self.client_ns, client_cfg, extra=punch)
        contract.require(("server_address=" + (hint or "none")) in ev["markers"]["client"],
                         "Client must be configured with the Server key only (plus the IPv6 hint of the IPv6 cases)")
        self.live_hook(after_live, wan=self.wan, target=self.target, server=self.server, client=self.client)

    def start_capture(self):
        """Bounded per-router observation started before any case traffic; purely
        diagnostic evidence: a capture fault is recorded and never changes the case verdict."""
        self.capture = kernel.Capture(self.cfg, self.tools, network.routers(self.case), self.sup, self.limit(2))
        kernel.BLOCK_RECORDER = self.capture.note_block
        self.capture.ready(self.limit(2))

    def stop_capture(self):
        """Joins every spawned sniffer on pass and failure; never raises."""
        kernel.BLOCK_RECORDER = None
        capture, self.capture = self.capture, None
        if capture is None:
            return
        try:
            result = capture.finish(self.limit(2))
        except Exception as error:
            result = {"status": "fail", "error": f"{type(error).__name__}: {error}"[:200]}
        if getattr(self, "capture_error", None):
            result["status"] = "fail"
            result["startup_error"] = self.capture_error
        self.ev["capture"] = result

    def run(self, after_live):
        spec, ev = self.spec, self.ev
        try:
            self.bring_up(after_live)
            scenarios.FLOWS[spec.get("flow", "single")](self)
            self.collect_client_lines()
            self.collect_server_lines()
            ev["active_seconds"] = time.monotonic() - self.active_start
            self.observe_nat()
            ev["client_exit"] = self.stop_all()
            contract.require(self.sup.wait(self.wan, self.limit(20)) == 0, "WAN helper did not stop gracefully")
            self.verify_kernel(self.before)
            contract.require(set(ev["identities"]) == set(contract.identity_roles(spec)), "verified identity set differs from the contract")
        finally:
            self.stop_capture()
        return ev
