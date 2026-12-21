"""Controller-owned PCP gateway of the mapped-port cases (leaf DIRECT-T).

Runs as root inside the Server's router namespace, started and reaped by the case controller like its nft commands (it is
the one privileged child of a product case and is never listed among the unprivileged identities). It answers the PCP MAP
requests of the one Server host on the router's LAN address and keeps one DNAT rule per granted port in a table of its own,
so the router's product table stays immutable. The `--protocol` profile picks the one protocol family the router answers: `pcp` (default, byte-for-byte unchanged), `natpmp` (RFC 6886 twin of the same modes), or `none` (no responder at all). No UPnP and no lease expiry (a case lasts minutes).
Self-contained on purpose: it runs under `python -I`, so nothing here imports a sibling module.
"""

import argparse
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time

PCP_PORT = 5351
VERSION, OPCODE_MAP, RESPONSE, UDP = 2, 1, 0x80, 17
MAP_LEN = 60
OK, NOT_AUTHORIZED, NO_RESOURCES = 0, 2, 8
MAX_LIFETIME = 7200
MIN_PORT = 1024
MAX_MAPPINGS = 4
MAX_EVENTS = 64
NFT_SECONDS = 10
# Leaf D1: the profile picks the one protocol family this router answers; `none` starts no responder at all.
PROTOCOLS = ("pcp", "natpmp", "upnp", "none")
# NAT-PMP (RFC 6886) request/reply shapes, mirrored from the product encoder in the mapping crate.
NP_VERSION, NP_REPLY, NP_ADDRESS, NP_MAP = 0, 0x80, 0, 1
NP_MAP_LEN, NP_MAP_REPLY_LEN, NP_ADDRESS_REPLY_LEN = 12, 16, 12
NP_NOT_AUTHORIZED, NP_OUT_OF_RESOURCES = 2, 4
# Shifted leaf: the fixed granted external port of the shifted gateway mode (deliberately below the product's fixed
# PCP external range that starts at 30000, so a same-port grant of the range can never collide with it).
SHIFTED_PORT = 29999
# Not "dnat": the nft grammar reads a chain named like a statement keyword as a syntax error (dispatch 44537954535).
CHAIN = "mapgw_in"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}


class Stop(Exception):
    """Raised by the signal handler: the controller asked the gateway to end."""


def mapped(address):
    """The IPv4 address as the 16-byte IPv4-mapped IPv6 form PCP carries."""
    return b"\0" * 10 + b"\xff\xff" + ipaddress.IPv4Address(address).packed


def parse_natpmp(data):
    """A NAT-PMP request (RFC 6886): ("address",), or ("map", internal port, suggested external port, lifetime), or None."""
    if len(data) < 2 or data[0] != NP_VERSION:
        return None
    if data[1] == NP_ADDRESS and len(data) == 2:
        return ("address",)
    if data[1] == NP_MAP and len(data) == NP_MAP_LEN:
        internal = int.from_bytes(data[4:6], "big")
        if internal < MIN_PORT:
            return None
        return ("map", internal, int.from_bytes(data[6:8], "big"), int.from_bytes(data[8:12], "big"))
    return None


def answer_natpmp_address(address, code, epoch):
    """The 12-byte external-address answer; the shifted profile reports the decoy address here."""
    out = bytearray(NP_ADDRESS_REPLY_LEN)
    out[0], out[1] = NP_VERSION, NP_REPLY | NP_ADDRESS
    out[2:4] = code.to_bytes(2, "big")
    out[4:8] = epoch.to_bytes(4, "big")
    out[8:12] = ipaddress.IPv4Address(address).packed
    return bytes(out)


def answer_natpmp_map(code, epoch, internal=0, external=0, lifetime=0):
    """The 16-byte MAP answer: the granted external port and lifetime, or the result code of a refusal."""
    out = bytearray(NP_MAP_REPLY_LEN)
    out[0], out[1] = NP_VERSION, NP_REPLY | NP_MAP
    out[2:4] = code.to_bytes(2, "big")
    out[4:8] = epoch.to_bytes(4, "big")
    out[8:10] = internal.to_bytes(2, "big")
    out[10:12] = external.to_bytes(2, "big")
    out[12:16] = lifetime.to_bytes(4, "big")
    return bytes(out)


def parse(data, client):
    """The UDP MAP request of `client` in `data` as (nonce, internal port, suggested external port, lifetime), or None."""
    if len(data) != MAP_LEN or data[0] != VERSION or data[1] != OPCODE_MAP or data[8:24] != mapped(client) or data[36] != UDP:
        return None
    internal = int.from_bytes(data[40:42], "big")
    if internal < MIN_PORT:
        return None
    return data[24:36], internal, int.from_bytes(data[42:44], "big"), int.from_bytes(data[4:8], "big")


def answer(nonce, internal, external, code, lifetime, wan, epoch, reported=None):
    """The MAP response: the granted external endpoint, or the result code of a refusal.

    `reported` replaces the address field when the fixture gateway must report an address that differs from the
    DNAT match address (the shifted mode keeps the Router-B WAN address as the actual rule match).
    """
    out = bytearray(MAP_LEN)
    out[0], out[1], out[3] = VERSION, RESPONSE | OPCODE_MAP, code
    out[4:8] = lifetime.to_bytes(4, "big")
    out[8:12] = epoch.to_bytes(4, "big")
    out[24:36] = nonce
    out[36] = UDP
    out[40:42] = internal.to_bytes(2, "big")
    out[42:44] = external.to_bytes(2, "big")
    out[44:60] = mapped(reported or wan)
    return bytes(out)


def setup_rules(table):
    return (f"add table inet {table}\nadd counter inet {table} hits\n"
            f"add chain inet {table} {CHAIN} {{ type nat hook prerouting priority -100; policy accept; }}\n")


def dnat_rules(table, wan, client, grants):
    """Replace the DNAT chain for granted mappings; legacy grants are a set of same-port values.

    Shifted grants use an external-port -> internal-port mapping, so q -> p renders WAN:q to Client:p.
    """
    mapping = ({port: port for port in grants} if type(grants) is set else grants)
    if type(mapping) is not dict or any(type(external) is not int or type(internal) is not int
                                        for external, internal in mapping.items()):
        raise ValueError("gateway DNAT grants must be a same-port set or external-to-internal mapping")
    lines = [f"flush chain inet {table} {CHAIN}"]
    lines += [f"add rule inet {table} {CHAIN} ip daddr {wan} udp dport {external} counter name hits dnat ip to {client}:{internal}"
              for external, internal in sorted(mapping.items())]
    return "\n".join(lines) + "\n"


def run_nft(binary, args, text=None):
    done = subprocess.run([binary, *args], input=text, capture_output=True, text=True, timeout=NFT_SECONDS, env=ENV, check=False)
    if done.returncode != 0:
        raise RuntimeError("nft failed: " + done.stderr[:200])
    return done.stdout


def read_hits(binary, table):
    """Packets and bytes that the DNAT rules matched: the proof that traffic crossed the mapping."""
    document = json.loads(run_nft(binary, ["--json", "list", "counter", "inet", table, "hits"]))
    for entry in document.get("nftables", []):
        raw = entry.get("counter")
        if raw is not None:
            return {"packets": raw["packets"], "bytes": raw["bytes"]}
    raise RuntimeError("the hits counter is missing")


class Gateway:
    """Answers MAP requests; `apply(mapping)` installs the DNAT rules for the granted ports."""

    def __init__(self, mode, wan, client, apply, reported=None, nonce=None, protocol="pcp", max_lifetime=MAX_LIFETIME):
        self.mode, self.wan, self.client, self.apply, self.protocol = mode, wan, client, apply, protocol
        self.reported, self.nonce = reported, nonce
        self.max_lifetime, self.refuse = max_lifetime, False
        self.ports, self.external, self.nonces, self.events, self.dropped, self.ignored = set(), {}, {}, [], 0, 0
        self.started = time.monotonic()

    def note(self, op, port, lifetime=0, external=None):
        event = {"op": op, "port": port, "lifetime": lifetime}
        if self.protocol != "pcp":
            event["protocol"] = self.protocol
        if external is not None:
            event["external"] = external
        if len(self.events) < MAX_EVENTS:
            self.events.append(event)
        else:
            self.dropped += 1

    def switch(self):
        """Switch to refusing mode once; a repeated switch adds no further event."""
        if not self.refuse:
            self.refuse = True
            self.note("switch", 0)

    def grant(self, nonce, port, lifetime, epoch):
        """One MAP grant or renewal; the shifted mode maps p to the fixed external port q and reports the decoy address."""
        renewal = port in self.ports
        if not renewal:
            if len(self.ports) >= MAX_MAPPINGS:
                self.note("refused", port, lifetime)
                return answer(nonce, port, 0, NO_RESOURCES, 0, self.wan, epoch, self.reported)
            self.ports.add(port)
        external = SHIFTED_PORT if self.mode == "shifted" else port
        self.external[port] = external
        self.nonces[port] = nonce
        if not renewal:
            if self.mode == "shifted":
                self.apply({self.external[item]: item for item in self.ports})
                emit("MAP", {"nonce": self.nonce, "pcp_nonce": nonce.hex(), "pid": os.getpid(),
                             "internal": port, "external": external, "wan": self.wan})
            else:
                self.apply(self.ports)
        granted = min(lifetime, self.max_lifetime)
        self.note("renew" if renewal else "map", port, granted, external=external if self.mode == "shifted" else None)
        if self.mode == "shifted":
            self.events[-1]["pcp_nonce"] = nonce.hex()
        return answer(nonce, port, external, OK, granted, self.wan, epoch, self.reported)

    def natpmp(self, data, source):
        """The NAT-PMP twin of the PCP semantics: same client, same modes; the wire carries no nonce (RFC 6886)."""
        request = parse_natpmp(data) if source == self.client else None
        if request is None:
            self.ignored += 1
            return None
        epoch = int(time.monotonic() - self.started)
        if request[0] == "address":
            self.note("address", 0)
            reported = self.reported if self.mode == "shifted" else self.wan
            return answer_natpmp_address(reported, OK, epoch)
        _kind, port, suggested, lifetime = request
        if self.mode == "refuse":
            self.note("refused", port, lifetime)
            return answer_natpmp_map(NP_NOT_AUTHORIZED, epoch, internal=port)
        if self.refuse and (lifetime != 0 or port not in self.ports or suggested != 0):
            self.note("refused", port, lifetime)
            return answer_natpmp_map(NP_NOT_AUTHORIZED, epoch, internal=port)
        if self.mode == "shifted":
            if lifetime == 0:
                if suggested == 0 and port in self.ports:
                    self.ports.discard(port)
                    self.external.pop(port, None)
                    self.apply({self.external[item]: item for item in self.ports})
                    self.note("delete", port, external=0)
                    return answer_natpmp_map(OK, epoch, internal=port, external=SHIFTED_PORT)
                self.note("refused", port, lifetime)
                return answer_natpmp_map(NP_NOT_AUTHORIZED, epoch, internal=port)
            if port == SHIFTED_PORT or (self.ports and port not in self.ports) or (port in self.ports and suggested != SHIFTED_PORT) \
                    or (port not in self.ports and suggested != port):
                self.note("refused", port, lifetime)
                return answer_natpmp_map(NP_NOT_AUTHORIZED, epoch, internal=port)
            return self.grant_natpmp(port, lifetime, epoch)
        if lifetime == 0:
            granted = self.external.get(port, port)
            if port in self.ports:
                self.ports.discard(port)
                self.external.pop(port, None)
                self.apply(self.ports)
            self.note("delete", port)
            return answer_natpmp_map(OK, epoch, internal=port, external=granted)
        return self.grant_natpmp(port, lifetime, epoch)

    def grant_natpmp(self, port, lifetime, epoch):
        """One NAT-PMP grant or renewal; the shifted mode maps p to the fixed external port q like the PCP one."""
        renewal = port in self.ports
        if not renewal:
            if len(self.ports) >= MAX_MAPPINGS:
                self.note("refused", port, lifetime)
                return answer_natpmp_map(NP_OUT_OF_RESOURCES, epoch, internal=port)
            self.ports.add(port)
        external = SHIFTED_PORT if self.mode == "shifted" else port
        self.external[port] = external
        if not renewal:
            if self.mode == "shifted":
                self.apply({self.external[item]: item for item in self.ports})
                emit("MAP", {"nonce": self.nonce, "pid": os.getpid(), "internal": port, "external": external,
                             "wan": self.wan, "protocol": "natpmp"})
            else:
                self.apply(self.ports)
        granted = min(lifetime, self.max_lifetime)
        self.note("renew" if renewal else "map", port, granted, external=external if self.mode == "shifted" else None)
        return answer_natpmp_map(OK, epoch, internal=port, external=external, lifetime=granted)

    def handle(self, data, source):
        """The reply datagram for one received datagram, or None when it is ignored (another sender, not a protocol request)."""
        if self.protocol == "natpmp":
            return self.natpmp(data, source)
        request = parse(data, self.client) if source == self.client else None
        if request is None:
            self.ignored += 1
            return None
        nonce, port, suggested, lifetime = request
        epoch = int(time.monotonic() - self.started)
        if self.mode == "refuse":
            self.note("refused", port, lifetime)
            return answer(nonce, port, 0, NOT_AUTHORIZED, 0, self.wan, epoch)
        if self.refuse and (
            lifetime != 0
            or port not in self.ports
            or suggested != 0
            or self.nonces.get(port) != nonce
        ):
            self.note("refused", port, lifetime)
            return answer(nonce, port, 0, NOT_AUTHORIZED, 0, self.wan, epoch, self.reported)
        if self.mode == "shifted":
            if port == SHIFTED_PORT:
                self.note("refused", port, lifetime)
                return answer(nonce, port, 0, NOT_AUTHORIZED, 0, self.wan, epoch, self.reported)
            if lifetime == 0:
                # A delete is valid only for the original nonce, same internal port and suggested external port zero.
                if suggested == 0 and port in self.ports and self.nonces.get(port) == nonce:
                    self.ports.discard(port)
                    self.external.pop(port, None)
                    self.nonces.pop(port, None)
                    self.apply({self.external[item]: item for item in self.ports})
                    self.note("delete", port, external=0)
                    self.events[-1]["pcp_nonce"] = nonce.hex()
                    return answer(nonce, port, SHIFTED_PORT, OK, 0, self.wan, epoch, self.reported)
                self.note("refused", port, lifetime)
                return answer(nonce, port, 0, NOT_AUTHORIZED, 0, self.wan, epoch, self.reported)
            if port in self.ports:
                # A renewal is bound to the original nonce, same p and suggested external q; reject without mutation.
                if suggested != SHIFTED_PORT or self.nonces.get(port) != nonce:
                    self.note("refused", port, lifetime)
                    return answer(nonce, port, 0, NOT_AUTHORIZED, 0, self.wan, epoch, self.reported)
                return self.grant(nonce, port, lifetime, epoch)
            # This shifted gateway owns exactly one mapping; another otherwise-valid initial MAP is refused unchanged.
            if self.ports:
                self.note("refused", port, lifetime)
                return answer(nonce, port, 0, NOT_AUTHORIZED, 0, self.wan, epoch, self.reported)
            # Initial MAP is bound to suggested external p. No state changes on any other tuple.
            if suggested != port:
                self.note("refused", port, lifetime)
                return answer(nonce, port, 0, NOT_AUTHORIZED, 0, self.wan, epoch, self.reported)
            return self.grant(nonce, port, lifetime, epoch)
        if lifetime == 0:
            if port in self.ports:
                self.ports.discard(port)
                self.apply(self.ports)
            self.note("delete", port)
            return answer(nonce, port, port, OK, 0, self.wan, epoch)
        return self.grant(nonce, port, lifetime, epoch)


def emit(label, event):
    sys.stdout.write("SHAAR_NAT_" + label + " " + json.dumps(event, sort_keys=True) + "\n")
    sys.stdout.flush()


def check_args(args):
    if args.protocol == "upnp":
        raise NotImplementedError("the upnp gateway profile is not part of leaf D1")
    if not 1 <= args.max_lifetime <= MAX_LIFETIME:
        raise ValueError("invalid maximum lifetime")
    if re.fullmatch("[0-9a-f]{32}", args.nonce) is None or re.fullmatch("sn[0-9a-f]{6}", args.prefix) is None:
        raise ValueError("invalid nonce or namespace prefix")
    if not args.nft.startswith("/") or "\0" in args.nft:
        raise ValueError("the nft tool needs an absolute path")
    for value in (args.listen, args.wan, args.client):
        ipaddress.IPv4Address(value)
    if args.mode == "shifted":
        # The shifted response reports a fixture-only address distinct from the DNAT match address.
        if args.reported is None:
            raise ValueError("the shifted gateway requires a reported address")
        ipaddress.IPv4Address(args.reported)
        if args.reported == args.wan:
            raise ValueError("the reported address must differ from the DNAT match address")
    elif args.reported is not None:
        raise ValueError("only the shifted gateway reports a second address")


def parse_args(argv):
    parser = argparse.ArgumentParser(prog="gateway.py")
    for name in ("nonce", "prefix", "nft", "listen", "wan", "client"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--reported", default=None)
    parser.add_argument("--mode", required=True, choices=("grant", "refuse", "shifted"))
    parser.add_argument("--protocol", default="pcp", choices=PROTOCOLS)
    parser.add_argument("--max-lifetime", type=int, default=MAX_LIFETIME)
    args = parser.parse_args(argv)
    check_args(args)
    return args


def silent(args):
    """The `none` profile: no responder, no socket and no nft table; only the controller's READY/RESULT framing."""
    def stop(_signum, _frame):
        raise Stop()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    ready = {"role": "gateway", "nonce": args.nonce, "pid": os.getpid(), "mode": args.mode, "protocol": "none"}
    emit("READY", ready)
    try:
        signal.pause()
    except Stop:
        pass
    receipt = {"role": "gateway", "nonce": args.nonce, "pid": os.getpid(), "mode": args.mode, "protocol": "none",
               "events": [], "dropped": 0, "ignored": 0, "active": []}
    emit("RESULT", receipt)
    return 0


def serve(args):
    if args.protocol == "none":
        return silent(args)
    table = args.prefix + "_mapgw"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.listen, PCP_PORT))
    run_nft(args.nft, ["--file", "-"], setup_rules(table))
    gateway = Gateway(args.mode, args.wan, args.client,
                      lambda grants: run_nft(args.nft, ["--file", "-"], dnat_rules(table, args.wan, args.client, grants)),
                      reported=args.reported, nonce=args.nonce, protocol=args.protocol,
                      max_lifetime=args.max_lifetime)

    def stop(_signum, _frame):
        raise Stop()

    def switched(_signum, _frame):
        gateway.switch()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGUSR1, switched)
    ready = {"role": "gateway", "nonce": args.nonce, "pid": os.getpid(), "mode": args.mode}
    if args.protocol != "pcp":
        ready["protocol"] = args.protocol
    emit("READY", ready)
    try:
        while True:
            data, (host, port) = sock.recvfrom(2048)
            reply = gateway.handle(data, host)
            if reply is not None:
                sock.sendto(reply, (host, port))
    except Stop:
        pass
    finally:
        hits = read_hits(args.nft, table)
        run_nft(args.nft, ["delete", "table", "inet", table])
    receipt = {"role": "gateway", "nonce": args.nonce, "pid": os.getpid(), "mode": args.mode, "events": gateway.events,
               "dropped": gateway.dropped, "ignored": gateway.ignored, "active": sorted(gateway.ports), "hits": hits}
    if args.protocol != "pcp":
        receipt["protocol"] = args.protocol
    if args.mode == "shifted":
        receipt["reported"] = args.reported
    emit("RESULT", receipt)
    return 0


if __name__ == "__main__":
    sys.exit(serve(parse_args(sys.argv[1:])))
