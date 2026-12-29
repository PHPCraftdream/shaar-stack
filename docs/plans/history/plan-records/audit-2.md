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

**Read again on 2026-12-29, after the actions on a connection were merged.** A close with a reason is now something a
user asks for. Over ordinary direct QUIC and over the standby it is sent while the endpoint is alive; over a punched
session the socket may be detached first, so the reason can be lost there. Only a refusal at admission already waits for
its frame (at most eight at once, at most 1 s each). Decided: a narrow leaf before the engine patch. First a case with
the real drop of a punched session that expects the reason before the idle timeout; then the explicit closes use the
wait that a refusal uses; then a role that stops waits for it, the command line Client included. The permit of the
socket above stays a design: if the narrow leaf cannot be built without it, the leaf stops there.

**Built the same day, as decided and without the permit.** The end of a session tells its two cases apart by who closed
it. If this side closed it, by an action or by the stop of its role, the endpoint stays attached until the frame has
left, at most 1 s and at most 32 at once. In every other case it detaches at once, as before, because a resume may use
the socket; the dialer marks a session whose socket a resume took over, so a close that comes later cannot bring a
second reader. On the way: a Server that closed a punched session itself took that for a lost path and waited up to
20 s for the peer to come back; it does not any more. Not changed: a session that is only dropped, and the closes of a
failed handover.

## Control of a connection (design, 2026-12-28)

**Decision of the owner (2026-12-28):** the user controls the connections fully: how often the ends check
each other, how long a silence may last, which path is used, and actions on a live connection, through the
SDK and the ktav file. The defaults and the 10 s failover stay for everyone who sets nothing.

**What exists.** The path policy is a validated struct (`PolicyConfig`, `path/model.rs`: grace 2 s, attempt
3 s, pauses 0.5 to 4 s, maintenance up to 60 s, six attempts, hold 5 s), but only code inside the crate and
fixtures reach it. The transport timers are constants (`network/admission/mod.rs`: check 1.5 s, path idle
4 s, connection idle 5 s, with the rules "two checks fit into the path idle" and "path idle before
connection idle"). A Client reports `status()`, a Server has pause, resume and events, a Peer reports the
path of a key (`watch_path`). Nobody can ask for the round trip, for the last sign of life, for a check
now, or for another path.

**Settings.** One object `connection` in the ktav file of both roles and one struct in both SDK builders;
omitted fields keep today's values.

| Field | Default | Bounds |
|---|---|---|
| `check_interval_ms` | 1500 | 500 to 5000 |
| `path_idle_ms` | 4000 | above two check intervals, at most 15000 |
| `idle_ms` | 5000 | above the path idle, at most 60000 |
| `loss_grace_ms` | 2000 | 100 to 10000 (zero stays refused by the policy) |
| `retry_base_ms`, `retry_cap_ms`, `maintenance_cap_ms` | 500, 4000, 60000 | 100 to 300000, in this order |
| `max_attempts` | 6 | 1 to 32 |
| `slow_failover` | false | - |

Iroh ignores check intervals above 5000 ms and clamps path-idle values above 15000 ms.

- With a payload standby, `idle_ms` + `check_interval_ms` + `loss_grace_ms` above 8500 is refused unless
  `slow_failover: true` says that the user accepts a longer interruption. A role without a payload standby
  (`fallback` direct or signal) is not affected, so every file of today stays valid. The sum is a nominal
  budget: the transport may extend an idle time to three probe timeouts on a slow path.
- **Slower checks need no engine patch in this form.** The connection idle time is the smaller value of the
  two ends. An end that keeps the default still sends its own checks every 1.5 s, so a pair is slow only
  when both ends set it: that is the consent, without a new message on the wire.
- The values belong to a role. A value per contact comes later and only for what is decided after the
  handshake: the Server learns the contact when the handshake is over.

**Actions on a live connection.** For the connection of a Client and for the one of a key of a Server or a
Peer: read a snapshot (state, path in use, usable paths, round trip, counters of received and sent
datagrams, time since the received counter last moved); try the direct path now; prefer a path or give the
choice back; close with a reason. Pause and resume of one contact follow the pause of a Server. Streams
that are open never move to another path.

**Leaves**, each with tests in the ordinary CI:

1. **CONTROL-STATE-1.** The snapshot and its watch, both roles. Accepted when a loopback pair shows the path
   it really uses, a round trip, growing counters, and a silence that grows after the peer is cut off.
2. **CONTROL-SETTINGS-2.** The object `connection`, both roles, SDK and ktav. Accepted when the values reach
   the transport and the policy, today's files give today's values, each rule names its field, and a pair
   with both ends slow sends at least 40% fewer idle datagrams while a pair with one slow end does not break.
3. **CONTROL-ACTIONS-3.** Try direct now, prefer, give back, close with a reason. Accepted when a preferred
   standby carries the next stream while direct is up, and a manual attempt starts without waiting for the
   maintenance pause and stays inside the limits of the birthday trial.
4. **CONTROL-CONTACT-4.** Pause, resume and policy values for one contact.
5. **CONTROL-FAST-SLOW-5, engine patch.** Slow checks together with a failover inside 10 s: a transport
   parameter for the consent (unknown ones are skipped by noq-proto, `transport_parameters.rs`) and a
   `PATH_CHALLENGE` every 3 s with one repeat after 0.5 s and a deadline of 1 s counted from the moment it is
   due, not from the first send, so that a blocked send cannot extend it. Budget 3 + 1 + 0.5 + 2 = 6.5 s
   before the first byte, to be proven. Setters alone cannot do it: the idle timers restart on other traffic
   and on an eligible send, and they are never below three probe timeouts. It is the last leaf because every
   update of noq has to carry it.

   **Decided on 2026-12-29: not built.** A reading of the pinned engine showed that the proposal does not hold: each
   challenge and its answer are padded to 1200 bytes, so the checks would cost more bytes than they save; the pacer
   can hold them; and the last open path cannot be given up that way. A version with small pings needs changes in about
   ten places of the engine, carried by every update, and its reviewer found the deadline of the answering end, the
   mix with the engine's own loss probes and the order of late timers unsolved. The existing settings reach most of the
   goal without a patch: checks every 2.5 s, the idle times just above them and a grace of 0.7 s give about 40% fewer
   checks inside the same 8.5 s. They are the ready set `ConnectionSettings::economical()`. More than that needs
   `slow_failover`, or a measurement on a phone that shows the rest is worth the patch.

**Non-goals:** payload through a libp2p relay, moving open streams, a claim about the battery before a
measurement on a phone.
