# Second audit (2026-12-25): findings and the plan of repairs

Ten read-only reviews of `main` at `b933f117`, of the phone train (`abd23537`) and of the QUIC 1.7 branch
(`150d1cff`), asked for by the owner. Nothing was run or measured: every consequence below is read from
the code or computed. The engineer confirmed in the code the main fact of the findings marked "read".
The full reports stay outside the public repository.

No critical finding. The repairs of the first audit that were checked are in the code, with a few small
rests that are part of the leaves below.

## 1. Findings, by weight

| Weight | Leaf | What happens | Basis |
|---|---|---|---|
| High | SEC-DRAIN-PLACES | Limits of inbound admission; details follow with the repair | read on both engine versions; the rate is computed |
| High | NETWORK-CHANGE | After a change of network a device names its old public address for 60 to 135 s, so the direct path cannot return | read; the failed punch is inferred |
| Medium | ROUNDS-LISTEN | Between two rounds the Client does not see a direct path that opened, and closes new local connections | read; phone train only |
| Medium | SDK-CLIENT-STATUS, SDK-HEALTH-EVENTS | A program cannot see the state of a Client, nor that the record of its Server is not published | read |
| Medium | CI-ADVISORY-GATE | The advisory check of a full run becomes strict | read |
| Medium | CI-SELECTION-GAPS | A targeted run skips cheap tests of the configuration and the network | read |
| Medium | LOOKUP-FUTURE-RECORD | One record dated ahead fails a lookup; an address that failed once is not dialed again | read |
| Low, goal 1 | NET-INPUT-2 | Receive errors of the birthday trial and of the hit socket on Windows; details follow with the repair | read; error codes not observed |
| Gain | IDLE-LOOKUP, IDLE-LINKS | An idle phone never rests: about 33 MB a day of lookups and 16 MB of link checks | loop read, traffic estimated |
| Low | YGG-PER-CONTACT-PLACES, PASSWORD-INPUT, KEY-GUARDS, MSG-HARDEN-2, CI-DISPATCH-HARDENING, TEST-HONESTY-2, SDK-SMALL-TRAPS, SDK-GUIDE-2, HIT-SOCKET-BUFFERS, INITIAL-RTT, MAPPING-ROUTER-RESTART | see the leaves | mixed |

A defect of the repair of the same day (a lost Retry was not repeated) was found by the review and
repaired at once on the QUIC branch (`ed966bc3`; linted, not run).

## 2. Order

Goals 1 and 2 first, then what a stranger can break, then the comfort of the SDK. A lane that needs no
phone never waits for one (rule 22). The fork holds less than one full run at a time, so the trains
follow each other in CI while the next one is written.

1. **Phone train.** ROUNDS-LISTEN on `train-four-2026-12-25`, a new full run, then one session with the
   phone: five runs of the series and the NAT lifetime. Merge by the known criteria.
2. **Train "network and safety"**, from `main`, no phone, written beside train 1. Lanes with separate
   files: (a) SEC-DRAIN-PLACES, then YGG-PER-CONTACT-PLACES; (b) LOOKUP-FUTURE-RECORD; (c) NET-INPUT-2;
   (d) NETWORK-CHANGE with IDLE-LOOKUP; (e) CI-ADVISORY-GATE. Lanes (b), (c) and (e) are small: if (a)
   or (d) takes long, the train leaves without it and the lane takes the next one.
3. **QUIC 1.7**: notices, `main` merged into it, the full run; then the backend gate, the controlled
   network and a phone series with both ends. INITIAL-RTT and HIT-SOCKET-BUFFERS ride with it, because
   both are judged by the same series. SEC-DRAIN-PLACES touches the same file as its branch
   (`admission/policy/pending.rs`): whichever is merged second takes the conflict.
4. **Train "SDK"**: SDK-CLIENT-STATUS with SDK-HEALTH-EVENTS (one design), SDK-SMALL-TRAPS, SDK-GUIDE-2.
5. **Train "small repairs"**: PASSWORD-INPUT, KEY-GUARDS, MSG-HARDEN-2, CI-SELECTION-GAPS,
   CI-DISPATCH-HARDENING, TEST-HONESTY-2. It needs no phone and fills the gaps of the others.
6. **Idle phone**: IDLE-LINKS, after QUIC 1.7 and after the measured NAT lifetime.
7. Last: VERSION-RANGES, MAPPING-ROUTER-RESTART.

## 3. Before each leaf

1. Trace the claim in the code; the reviewer's word is not a proof. A second pass of the engineer on
   the same day confirmed the main fact of every leaf of trains 1 and 2. Still the reviewers' word:
   SDK-HEALTH-EVENTS, most of SDK-SMALL-TRAPS, the WebView2 part of MSG-HARDEN-2, the Windows part of
   KEY-GUARDS, the sums of the traffic, and what Windows reports for a long datagram.
2. Write the failing test first where the report names one, then the repair.

## 4. For the owner

Defaults that are built unless the owner objects: a connection ends the Client's pause, at most once in
4 s; `address()` of the SDK becomes `key()`; roles built in code print nothing by default; an encrypted
key is encrypted anew at its export; two old workflow files with `sudo` are deleted
(their probes stay, the controlled network uses them). The seven older
questions stay open; the one about the dependency proof also decides a part of CI-SELECTION-GAPS and
the last proof of QUIC 1.7.

## The lost close of a punched session (design of 2026-12-27, not implemented)

**Defect** (older than QUIC 1.7): `Session::drop` and `ControlConnection::drop` request the application close and
detach the hit socket at once, so the frame may not leave. The peer learns by its idle timeout, logs `timed-out`, tries a
resume and reports the session as failed. No data is lost. Seen once in five live runs on 1.7, never in 32 on 1.3.0.

**Design** (three patches failed review before it):

1. Each reusable hit socket carries one permit (a semaphore of one). An attachment takes it before it publishes the
   socket and gives it back when the transport has detached **and** the last started poll has dropped its socket clone:
   the bridge (`shaar-p2p/src/bridge/hit.rs`, `poll_recv`, `poll_send`) reads the socket outside its lock, so an endpoint
   permit alone cannot keep two readers apart. A resume snapshot holds no permit.
2. A healthy session hands its endpoint to a bounded attached flush (8 at once, 250 ms proposed, not measured); a failed
   or stopped handover still detaches at once.
3. The wait for the predecessor, the bind and the handshake share one absolute deadline.
4. No mark of a taken resume: the live Client takes one before it waits for the loss.

**Open, found by the review:** the command line Client runs on a current thread runtime and returns right after
`shutdown()`, while the route lease still holds the session; a spawned flush may never be polled, and the cleanup queue
of the facade is not there. The flush must be joined for directly built roles too. Also not traced: the attached lane's
kept sessions (`server/dispatch/attached_role`, `client/route_link/held.rs`), trial cancellation, the serve guard of
forwarding.

**Order of the leaves:** the bridge permit with its two in-flight cases; then the joined flush with a current thread
shutdown case; then the deadline. Each with a run of its own and the eight controlled network groups.

**Why it waits:** it changes socket ownership in the bridge and about twenty tests for a report that reads wrong on the
peer's side. It is below the work that changes whether or how fast a path opens.

## Slower idle checks: the agreement of two ends (design, 2026-12-28, not implemented)

**Verdict.** Changing timers cannot do it. It needs an engine patch: a transport parameter for consent
and a probe with its own response deadline. Recommended: keep the leaf deferred until a phone
measurement shows that the 1.5 s checks cost something that matters.

**Why timers are not enough.** Today: keep-alive 1.5 s, path idle 4 s, connection idle 5 s
(`network/admission/mod.rs`, `udp_transport` and the constants below it, with two compile-time rules:
two intervals fit into the path idle, the path idle precedes the connection idle). The nominal time
from a block to the first byte on the standby is 5 s idle + 1.5 s interval + 2 s grace = 8.5 s plus
the first byte; the north-star limit is 10 s. At least 40% fewer checks needs an interval of 2.5 s or
more. The rules then need a connection idle above 5 s: at 2.5 s the sum is already above 9.5 s before
the standby carries a byte, and at 3 s (connection idle above 6 s) it is above 11 s. Keeping the 5 s
idle with a 3 s interval leaves no room for a second regular check inside the idle time.

**Carrier of the consent.**
- A new QUIC transport parameter, sent only by an end that opted in. An unknown parameter is ignored
  (noq-proto 1.7.0 `transport_parameters.rs`, the arm commented "unknown transport parameters are
  ignored"), so an old or not opted-in peer behaves as today. It needs no new ALPN and no round trip,
  and both ends know the answer when the handshake ends. Cost: a second engine hunk.
- The control channel is rejected. It is a separate `shaar/control/1` connection, opened for a key
  rotation and admitted only for an active contact (`network/session/control/mod.rs`, `wire.rs`); an
  ordinary session has none, and an old peer answers an unknown kind as malformed.
- A new message inside the session stream is rejected: it changes the forwarding protocol.
- `PATH_RESPONSE` is not consent: any peer answers a valid challenge by itself.

**The probe.** While both ends consented, the connection has exactly one validated direct path and
nothing waits for an acknowledgement, a `PATH_CHALLENGE` goes out every 3 s and its response is due
within 1 s. The challenge is repeated once inside that second, so one lost datagram is not a loss.
Without a response the path is reported lost through the existing route-loss signal. Block to first
byte: 3 s + 1 s + 0.5 s scheduling + 2 s grace = 6.5 s plus the first byte. These are budgets to prove,
not measurements. The connection and path idle timeouts stay; whether they tolerate a 3 s interval on
both ends at once must be proven on the engine, and the 4 s path idle leaves only 1 s of room.

**Runtime setters.** noq-proto has `set_path_max_idle_timeout` and `set_path_keep_alive_interval`
(`connection/mod.rs`); iroh 1.7.0 does not surface them to a caller. They would not add the response
deadline anyway.

**When it applies and stops.** Per connection, from the handshake on. A second validated path, a
network change or a resume returns the connection to 1.5 s until one direct path is validated again;
a reconnect negotiates anew. Withdrawal is a configuration change that the next connection carries;
an end that must withdraw at once closes and dials again. A role handover changes nothing. Hit, mixed
and spare paths, relay paths and the Yggdrasil carrier are out of scope.

**A lying or silent peer.** It cannot slow an end that did not opt in. It cannot choose the interval:
3 s is a constant of our side, not a value read from the peer. Silence is the loss case above and
costs what it costs today.

**Tests that must fail without each part.** (1) Idle datagrams of an opted-in pair are at least 40%
fewer than at 1.5 s, both directions, all QUIC traffic. (2) With one end not opted in, the timing is
that of `main`. (3) One lost probe keeps the path. (4) A silent block reaches the first byte on the
standby within 10 s, p95 on both systems. (5) A second path, a network change and a resume return to
1.5 s. (6) The peer's parameter is read only from the authenticated handshake.

**Not proven.** The engine timer and acknowledgement hooks for the probe are not traced, the battery
effect of halving the checks is not measured, and every future noq update has to carry the two hunks.
