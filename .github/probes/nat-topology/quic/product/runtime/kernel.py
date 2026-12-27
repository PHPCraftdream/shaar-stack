"""Root-side kernel facilities inside owned router namespaces: nft rules, quota proof, NAT tuples."""

import json
from pathlib import Path
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]))
sys.path.insert(0, str(HERE.parent))
import contract  # noqa: E402
import ctparse  # noqa: E402
import network  # noqa: E402

MAX_OUTPUT = 1024 * 1024
# Bounded per-router capture: one unbound AF_PACKET socket per router namespace (ETH_P_ALL,
# every device of that namespace via sockaddr_ll), header-only snap, hard counted bounds.
SNIFF_SNAP = 96  # one VLAN tag + IPv6 (40) + UDP (8) fits; payload bytes are never captured
SNIFF_RING = 16  # first + last kept records per router embedded into the case evidence
SNIFF_RESULT_BUDGET = 8000  # serialized SHAAR_NAT_RESULT payload bound, inside MAX_LINE (8192)
SNIFF_MAX_BLOCKS = 64
PROBE_LIMIT = 1024
PROBE_DATAGRAMS = 24
PROBE_PORT = 9
SENDER = ("import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
          "[s.sendto(bytes(100), (%r, %d)) for _ in range(%d)]" % (contract.IPS["wan"], PROBE_PORT, PROBE_DATAGRAMS))
SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}


def run_tool(argv, deadline, data=None):
    """One owned setup command: finite lifetime, reaped PID, bounded output (trusted system tools only)."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("setup command budget exhausted before admission")
    process = subprocess.Popen(argv, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=SAFE_ENV, close_fds=True)
    try:
        out, err = process.communicate(data, timeout=remaining)
    except subprocess.TimeoutExpired as error:
        process.kill()
        process.communicate()
        raise TimeoutError("setup command deadline exceeded") from error
    except BaseException:
        process.kill()
        process.communicate()
        raise
    contract.require(len(out) <= MAX_OUTPUT and len(err) <= MAX_OUTPUT, "setup command exceeded its output budget")
    return process.returncode, out, err


def checked(argv, deadline, data=None, what="setup command"):
    code, out, err = run_tool(argv, deadline, data)
    if code != 0:
        raise RuntimeError(f"{what} failed rc={code}: " + err.decode("utf-8", errors="replace")[:400])
    return out


def ns_argv(tools, cfg, key, *argv):
    suffix = contract.SUFFIXES.get(key) or contract.CHAIN_SUFFIXES.get(key)
    contract.require(suffix is not None and cfg["ns"].get(key) == cfg["prefix"] + "-" + suffix,
                     "foreign namespace")
    contract.require(all(type(item) is str and item.startswith("/") for item in tools.values()),
                     "tools must be absolute verified paths")
    return [tools["ip"], "netns", "exec", cfg["ns"][key], *argv]


def probe_rules(prefix, host_ip):
    """Throwaway tiny quota table proving enforcement before the product table exists."""
    table = network.table_name(prefix).replace("_product", "_qprobe")
    body = [f"add table inet {table}", f"add counter inet {table} probe_pass", f"add counter inet {table} probe_over",
            f"add quota inet {table} probe_budget {{ over {PROBE_LIMIT} bytes }}",
            f"add chain inet {table} f {{ type filter hook forward priority -400; policy accept; }}",
            f"add rule inet {table} f ip saddr {host_ip} udp dport {PROBE_PORT} quota name probe_budget counter name probe_over drop",
            f"add rule inet {table} f ip saddr {host_ip} udp dport {PROBE_PORT} counter name probe_pass"]
    return table, "\n".join(body) + "\n"


def probe_counts(document, table):
    counters, used = {}, None
    for entry in document.get("nftables", []):
        raw = entry.get("counter")
        if raw and raw.get("table") == table:
            counters[raw["name"]] = raw["packets"]
        raw = entry.get("quota")
        if raw and raw.get("table") == table:
            used = raw["used"]
    contract.require(set(counters) == {"probe_pass", "probe_over"} and type(used) is int, "quota probe inventory incomplete")
    return {"passed": counters["probe_pass"], "dropped": counters["probe_over"], "used": used}


def check_probe(counts):
    contract.require(counts["passed"] >= 1 and counts["dropped"] >= 1 and counts["passed"] + counts["dropped"] <= PROBE_DATAGRAMS
                     and counts["used"] >= PROBE_LIMIT, "kernel quota did not enforce its limit on live forwarded packets")
    return counts


def calibrate_quota(cfg, tools, router, host, deadline):
    """Real forwarded UDP from the owned host proves quota-over drops and counters work in this kernel."""
    table, text = probe_rules(cfg["prefix"], cfg["ip"][host])
    base = ns_argv(tools, cfg, router, tools["nft"])
    checked(base + ["--file", "-"], deadline, text.encode("ascii"), "quota probe install")
    try:
        checked(ns_argv(tools, cfg, host, tools["python"], "-I", "-c", SENDER), deadline, what="quota probe sender")
        document = json.loads(checked(base + ["--json", "list", "table", "inet", table], deadline, what="quota probe snapshot"))
        counts = check_probe(probe_counts(document, table))
    finally:
        # Cleanup of this exact owned table; a failure here is reported by the caller.
        checked(base + ["delete", "table", "inet", table], deadline, what="quota probe removal")
    return {"router": router, "limit_bytes": PROBE_LIMIT, "sent": PROBE_DATAGRAMS, **counts}


def install_rules(cfg, tools, router, case, ports, purpose, deadline):
    plan = network.commands(cfg, router, tools["nft"], tools["ip"])
    text = network.rules(cfg["prefix"], router, case, ports, purpose).encode("ascii")
    for setting in ("net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=0"):
        checked(ns_argv(tools, cfg, router, tools["sysctl"], "-q", "-w", setting), deadline, what="router forwarding " + setting)
    readback = {}
    for family, name in (("ipv4", "net.ipv4.ip_forward"), ("ipv6", "net.ipv6.conf.all.forwarding")):
        value = checked(ns_argv(tools, cfg, router, tools["sysctl"], "-n", name), deadline, what="forwarding readback")
        readback[family] = value.decode("ascii").strip()
    contract.require(readback == {"ipv4": "1", "ipv6": "0"}, "router forwarding state differs from the plan")
    checked(plan["check_rules"], deadline, text, "nft rule syntax check")
    checked(plan["install_rules"], deadline, text, "nft rule install")
    return {"router": router, "forwarding": readback, "rules_bytes": len(text)}


def isolate_segment(cfg, tools, deadline):
    """LAN cases: leave each router-namespace host with only its WAN-segment address (no unreachable LAN-side candidate)."""
    for router, suffix in (("rtr_a", "ra1"), ("rtr_b", "rb1")):
        checked(ns_argv(tools, cfg, router, tools["ip"], "addr", "flush", "dev", cfg["prefix"] + suffix), deadline,
                what="LAN-side address flush " + router)


def add_segment_v6(cfg, tools, deadline):
    """IPv6 cases: one documentation-prefix address per segment host (no router, no forwarding, no neighbor wait)."""
    for router, suffix in (("rtr_a", "ra0"), ("rtr_b", "rb0")):
        checked(ns_argv(tools, cfg, router, tools["ip"], "-6", "addr", "add", network.V6[router] + "/64", "dev",
                        cfg["prefix"] + suffix, "nodad"), deadline, what="segment IPv6 address " + router)


def flap_wan(cfg, tools, router, deadline):
    """Wipe the router's NAT state: cycling the WAN link makes masquerade drop every entry bound to it; then restore the route."""
    device = cfg["prefix"] + {"rtr_a": "ra0", "rtr_b": "rb0"}[router]
    steps = (("link", "set", "dev", device, "down"), ("link", "set", "dev", device, "up"),
             ("route", "replace", "default", "via", contract.IPS["wan"], "dev", device))
    for step in steps:
        checked(ns_argv(tools, cfg, router, tools["ip"], *step), deadline, what="NAT state flush " + " ".join(step[:2]))
    return time.monotonic()


def switch_client_address(cfg, tools, deadline):
    """Move the Client host from 10.0.1.2 to 10.0.1.3 on the same interface and restore its default route."""
    device = cfg["prefix"] + "ha"
    steps = (("addr", "del", "10.0.1.2/24", "dev", device), ("addr", "add", "10.0.1.3/24", "dev", device),
             ("route", "replace", "default", "via", "10.0.1.1", "dev", device))
    for step in steps:
        checked(ns_argv(tools, cfg, "host_a", tools["ip"], *step), deadline, what="Client address switch " + " ".join(step[:2]))
    return time.monotonic()


def snapshot(cfg, tools, router, deadline):
    plan = network.commands(cfg, router, tools["nft"], tools["ip"])
    return json.loads(checked(plan["snapshot"], deadline, what="nft snapshot"))


def conntrack_lines(cfg, tools, router, deadline):
    reader = "import sys; sys.stdout.write(open('/proc/net/nf_conntrack', encoding='ascii').read())"
    code, out, err = run_tool(ns_argv(tools, cfg, router, tools["python"], "-I", "-c", reader), deadline)
    contract.require(code == 0, "conntrack procfs table unavailable in the router namespace (no conntrack CLI fallback)")
    lines = out.decode("utf-8", errors="replace").splitlines()
    contract.require(len(lines) <= 4096, "conntrack table exceeds the bounded inspection size")
    return lines


def native_candidates(addresses, dht_port):
    """Published WAN-side Native endpoints; the DHT socket is never a Native candidate."""
    result = []
    for text in addresses:
        host, _, port = text.rpartition(":")
        if host == contract.IPS["wan"] and port.isdigit() and int(port) != dht_port:
            result.append(int(port))
    return result


# Per-router-namespace sniffer child (standard-library AF_PACKET, the fixture's
# python-in-namespace pattern): ONE unbound socket per router (ETH_P_ALL sees every device
# of the namespace; sockaddr_ll names the actual receiving interface), header-only records,
# hard counted bounds, and a single supervisor-protocol RESULT line (never a file).
SNIFFER_SOURCE = '''from collections import deque
import ipaddress
import json
import os
import signal
import socket
import sys
import time

stop = False


def _stop(_signum, _frame):
    global stop
    stop = True


# The helper node (DHT, relay, observation) and router discovery: their datagrams would fill the kept records
# and push out the traffic between the two ends, which is what a failed case is read for.
HELPER = "203.0.113.10"
DISCOVERY_PORTS = (1900, 5351)


def is_service(record):
    return HELPER in (record["sa"], record["da"]) or record["sp"] in DISCOVERY_PORTS or record["dp"] in DISCOVERY_PORTS


def parse_udp(data, offset, source, target, bound, direction):
    if len(data) < offset + 8:
        return None, "truncated"
    length = int.from_bytes(data[offset + 4:offset + 6], "big")
    if length < 8 or length > bound:
        return None, "truncated"
    return ({"dir": direction, "sa": source, "da": target,
             "sp": int.from_bytes(data[offset:offset + 2], "big"),
             "dp": int.from_bytes(data[offset + 2:offset + 4], "big"), "len": length}), None


def parse_ipv4(data, offset, direction):
    if len(data) < offset + 20 or data[offset] >> 4 != 4:
        return None, "truncated" if len(data) < offset + 20 else "non_udp"
    ihl = (data[offset] & 0x0F) * 4
    if ihl < 20:
        return None, "truncated"
    total = int.from_bytes(data[offset + 2:offset + 4], "big")
    if int.from_bytes(data[offset + 6:offset + 8], "big") & 0x1FFF:
        return None, "non_udp"
    if data[offset + 9] != 17:
        return None, "non_udp"
    return parse_udp(data, offset + ihl, ".".join(str(item) for item in data[offset + 12:offset + 16]),
                     ".".join(str(item) for item in data[offset + 16:offset + 20]), total - ihl, direction)


def parse_ipv6(data, offset, direction):
    if len(data) < offset + 40 or data[offset] >> 4 != 6:
        return None, "truncated" if len(data) < offset + 40 else "non_udp"
    remaining = int.from_bytes(data[offset + 4:offset + 6], "big")
    header, nxt = offset + 40, data[offset + 6]
    while nxt in (0, 43, 60):
        if len(data) < header + 8:
            return None, "truncated"
        step = (data[header + 1] + 1) * 8
        nxt = data[header]
        header += step
        remaining -= step
    if nxt != 17:
        return None, "non_udp"
    return parse_udp(data, header, str(ipaddress.IPv6Address(bytes(data[offset + 8:offset + 24]))),
                     str(ipaddress.IPv6Address(bytes(data[offset + 24:offset + 40]))), remaining, direction)


def parse_frame(data, pkttype):
    if len(data) < 14:
        return None, "truncated"
    ethertype = int.from_bytes(data[12:14], "big")
    offset = 14
    while ethertype == 0x8100:
        if len(data) < offset + 4:
            return None, "truncated"
        ethertype = int.from_bytes(data[offset + 2:offset + 4], "big")
        offset += 4
    if ethertype == 0x0800:
        return parse_ipv4(data, offset, "out" if pkttype == 4 else "in")
    if ethertype == 0x86DD:
        return parse_ipv6(data, offset, "out" if pkttype == 4 else "in")
    return None, "non_udp"


def collect(sock, snap, ring, records, recent, summary):
    """Read frames until the controlled stop: all UDP counted, first ring kept in order, last ring rolling."""
    while not stop:
        try:
            data, address = sock.recvfrom(snap)
        except socket.timeout:
            continue
        # sockaddr_ll: (ifname, protocol, pkttype, hatype, halen, address); the actual
        # receiving interface of this namespace is recorded, never a presumed device map.
        record, error = parse_frame(data, address[2])
        if error == "non_udp":
            summary["non_udp"] += 1
        elif error == "truncated":
            summary["truncated"] += 1
        elif is_service(record):
            summary["service"] += 1
        else:
            summary["udp"] += 1
            record.update({"t": time.monotonic(), "unix": time.time(), "if": address[0]})
            if len(records) < ring:
                records.append(record)
            else:
                recent.append(record)


def main():
    global stop
    router, snap, ring, budget = sys.argv[1:5]
    ring, budget = int(ring), int(budget)
    snap = int(snap)
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    sock.settimeout(0.2)
    print("SHAAR_NAT_READY " + json.dumps({"pid": os.getpid(), "router": router},
                                          separators=(",", ":")), flush=True)
    started = time.monotonic()
    records, recent = [], deque(maxlen=ring)
    summary = {"udp": 0, "non_udp": 0, "truncated": 0, "service": 0}
    collect(sock, snap, ring, records, recent, summary)
    sock.close()
    line = ""
    kept = records + list(recent)
    while True:
        payload = {"router": router, "seconds": time.monotonic() - started,
                   "unix": time.time(), "kept": len(kept),
                   "overflow": summary["udp"] - len(kept), **summary}
        line = "SHAAR_NAT_RESULT " + json.dumps(dict(payload, records=kept), separators=(",", ":"))
        if len(line.encode("utf-8")) <= budget or not kept:
            break
        kept.pop(len(kept) // 2)
    print(line, flush=True)


if __name__ == "__main__":
    main()
'''


class Capture:
    """One bounded UDP-header-only sniffer per used router namespace (unbound AF_PACKET,
    ETH_P_ALL: both sides and every device of that namespace through one socket).

    Children are spawned through the case supervisor with its capture allowance, so their
    startup failures and exit statuses join the controller's joined cleanup report; the
    case starts the capture before any traffic and stops it after the flow, on pass and
    on failure, so timing and source diagnosis stay possible from the evidence alone."""

    def __init__(self, cfg, tools, routers, supervisor, deadline):
        self.supervisor, self.blocks, self.started = supervisor, [], time.monotonic()
        self.blocks_overflow, self.children = 0, {}
        try:
            for router in routers:
                name = "capture-" + router.replace("_", "-")
                argv = ns_argv(tools, cfg, router, tools["python"], "-I", "-c", SNIFFER_SOURCE, router,
                               str(SNIFF_SNAP), str(SNIFF_RING), str(SNIFF_RESULT_BUDGET))
                owned = supervisor.spawn(name, argv, {}, capture=True)
                self.children[router] = {"router": router, "owned": owned}
        except BaseException:
            self.stop(deadline)
            raise

    def ready(self, deadline):
        """Wait for every sniffer's SHAAR_NAT_READY protocol event (never a readiness file)."""
        for name, child in self.children.items():
            while "ready" not in child:
                try:
                    child["ready"] = self.supervisor.event(child["owned"], "SHAAR_NAT_READY", deadline)
                except TimeoutError as error:
                    raise TimeoutError("capture readiness deadline") from error

    def note_block(self, kind, phase, router, at):
        """One dynamic block's per-router completion time, for IPv6 fault correlation."""
        contract.require(type(at) is float and type(router) is str, "block-event evidence invalid")
        if len(self.blocks) >= SNIFF_MAX_BLOCKS:
            self.blocks_overflow += 1
            return
        self.blocks.append({"kind": kind, "phase": phase, "router": router, "t": at,
                            "unix": time.time()})

    def stop(self, deadline):
        """SIGTERM every sniffer through the exact pidfd and join it; returns its faults."""
        faults = []
        for name, child in self.children.items():
            try:
                if not child["owned"].exited:
                    self.supervisor.signal(child["owned"], signal.SIGTERM)
            except Exception as error:
                faults.append(name + ": " + str(error)[:120])
        for name, child in self.children.items():
            try:
                code = self.supervisor.wait(child["owned"], deadline)
                if code != 0:
                    faults.append(f"{name}: exit status {code}")
            except Exception as error:
                faults.append(name + ": " + str(error)[:120])
        return faults

    @staticmethod
    def _validated(payload, name):
        contract.require(type(payload) is dict and payload.get("router") == name
                         and all(type(payload.get(key)) is int and payload[key] >= 0
                                 for key in ("udp", "non_udp", "truncated", "service", "overflow", "kept"))
                         and type(payload.get("seconds")) is float
                         and type(payload.get("records")) is list
                         and len(payload["records"]) <= 2 * SNIFF_RING,
                         "capture result line is malformed or over its bound: " + name)
        return payload

    def finish(self, deadline):
        """Stop the children and read their bounded RESULT evidence; partial results survive faults."""
        faults = self.stop(deadline)
        evidence = {"status": "pass", "started": self.started, "blocks": self.blocks,
                    "blocks_overflow": self.blocks_overflow, "routers": {}}
        for name, child in self.children.items():
            try:
                if "ready" not in child:  # a failed wait for another router left this event queued
                    child["ready"] = self.supervisor.event(child["owned"], "SHAAR_NAT_READY", deadline)
                payload = self._validated(self.supervisor.event(child["owned"], "SHAAR_NAT_RESULT", deadline), name)
                evidence["routers"][name] = {key: payload[key] for key in
                                             ("seconds", "kept", "udp", "non_udp", "truncated",
                                              "service", "overflow", "records", "unix")}
            except Exception as error:
                faults.append(name + ": " + str(error)[:120])
        if faults:
            evidence["status"] = "fail"
            evidence["errors"] = faults
        return evidence


# Set by the case to the live capture's recorder while the case runs; the IPv4 segment block
# reports its per-router install/remove completion times through it.
BLOCK_RECORDER = None


def note_block(kind, phase, router, at):
    if BLOCK_RECORDER is not None:
        BLOCK_RECORDER(kind, phase, router, at)


def nat_observation(lines, source_ip, router_wan, ports):
    """Replied UDP entry from the Client host to a published Native port with SNAT in the fixed range."""
    low, high = contract.TRANSLATED_RANGE
    wan = contract.IPS["wan"]
    for line in lines:
        entry = ctparse.parse_line(line)
        if not entry or entry["proto"] != "udp" or entry["unreplied"] or entry["reply"] is None:
            continue
        orig, reply = entry["orig"], entry["reply"]
        if (orig["src"] == source_ip and orig["dst"] == wan and orig["dport"] in ports
                and reply["src"] == wan and reply["sport"] == orig["dport"]
                and reply["dst"] == router_wan and low <= reply["dport"] <= high):
            return {"orig": orig, "reply": reply, "assured": entry["assured"]}
    return None
