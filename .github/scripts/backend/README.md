# Reviewed backend source preparation

This directory owns the Noq 1.3.0 application-payload transformation and the
minimal iroh 1.3.0 configuration forwarder. P03's isolated fixtures import the
same functions, rather than maintaining a second production policy.

`prepare.py` consumes separately downloaded, reviewed archives and the pinned
probe lock as **data**. It checks all three complete SHA256 values and lock identities
before creating a fresh output directory, extracts each package separately with
the data filter, verifies package/version/license, and applies exact-count source
edits. It preserves the upstream license files. Existing destinations are refused;
preparation never overwrites a previous source tree. A failed preparation is not
usable; `provenance.json` is emitted only after all edits finish successfully.
No archive code is imported or executed by preparation.

The production source contains application readiness/eligibility, STREAM and
DATAGRAM writer checks, bounded empty-DATAGRAM accounting, the iroh forwarder and
an optional pre-accept incoming-budget bridge. The same-version Noq async wrapper
also receives counted raw-datagram ingress admission.
It does not add fixture-only path-open/disable-NAT hooks, a Transmit constructor,
fixture tests, or encrypted packet logging. The completed-connection native path
bridge below is a bounded production operation, not the old spike instrumentation. Normal upstream qlog behavior is not
rewritten. Upstream versions and the original standalone lock remain unchanged.

### Owner-approved SDK-test Native packet gate (2026-11-10)

A narrow exception adds optional Native IP fault injection behind the empty
`shaar-native-gate` Cargo feature. Only the SDK dev dependency enables it; the
normal product graph rejects this feature. Default production builds compile
out the module, state, ingress/egress checks and public gate accessor entirely.
The gate is shared across all senders and IP receive paths of one endpoint,
including Mixed-address expansion, alternate discovered addresses and reconnects.
Custom/Relay transports are not filtered. It neither disables NAT discovery nor
logs packet contents, changes identities, refuses dials or forces Ygg selection.

The source now contains test instrumentation: provenance explicitly says so,
names the disabled-by-default feature and records the owned module hash. Source
checks remove only the exact reversible reviewed additions before the existing
archive byte comparisons; malformed, duplicated or ungated additions fail.
Normal graph negative controls reject feature leakage, and SDK tests require
real allowed traffic, actual IP drops in both directions, live signaling control
and joined cleanup. Allowed TX counters count attempts, not wire delivery; real
target bytes remain the payload oracle. Preparation still verifies the same
archives/pins/licenses, refuses existing output, and executes no archive code.
No package/version/lock or download-budget change is authorized by this exception.

## Pre-accept budgets for SDK endpoint work

Noq's incoming count and per-incoming/aggregate buffered-byte limits belong to its
listener configuration, before the SDK accepts a connection. The byte limits do
not include the first packet; count bounds that separate storage. An application
semaphore alone does not configure this earlier boundary. Noq defaults are 65536
pending entries, 10 MiB per-entry buffering and 100 MiB aggregate buffering.

The shared patch adds `Builder::incoming_limits(count, per_incoming, total)` and
stores the optional values in iroh's StaticConfig factory, including ALPN updates.
Omission preserves upstream defaults. Saturated Initials may be silently dropped;
this is not an authenticated access-denial response. The SDK still needs separate
handshake/active-connection/stream/task admission and lifecycle control.

This P06 prerequisite passed [CI 39886131924](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39886131924)
at `1b6506e` on Linux and Windows. Completed logs confirm both native tests passed
(two tests, zero failures; suite 12.64s/12.83s), with all companion workflows also
successful. The native test observes
and forwards a real complete Initial and checks incoming count 0/1 before accept,
both at bind and after an ALPN update. Positive admission with zero byte budgets
pins the first-packet exclusion; the external Noq config factory also checks byte
limit propagation. Preparation refuses a second listener patch without overwriting
source. Existing Noq queue-budget regressions remain part of backend CI. No new
metrics feature, dependency version or public SDK networking API is introduced.

## Permanent Noq driver exit

The owned runtime transformation closes a source-confirmed lifecycle gap: a fatal
UDP send could return before protocol/application event forwarding, while retained
connection and stream handles delayed the state's destructor. A destructor-only
`Drained` event cannot repair the active counter, which is decremented by `Draining`.
This mechanism is not established as the cause of the historical Windows deadline.

Noq-proto now owns an idempotent `abort_local` transition. It preserves a prior
terminal reason, resets timers, and produces the ordered terminal events through
its existing state machine. The runtime forwards them before exit. Application
observers receive `LocalIo(ErrorKind)` for a new fatal send; the original `io::Error`,
including its detail, remains the driver's return value and existing log input.
Observer detail is intentionally limited to the error kind, with no copied string
or new error allocation. Cancellation uses `LocallyClosed` only without a prior
reason. Drop is abort-only, not joined shutdown or peer notification.

The driver extracts its sender, queued event receiver, timer, stored driver waker,
and pending path watchers before releasing them outside the state mutex. Existing
application-notification logic is reused. Endpoint-driver cancellation also moves
out its sender table and wakes pre-registered shutdown observers after unlocking.

Authored regressions live under `../tests/noq_driver/`. They use real Noq endpoints,
TLS and loopback UDP, an independently owned barrier-controlled sender, retained
connection/stream/path handles, and a one-entry metadata quota to force slot reuse.
CI runs the archive dev graph separately from the shared runtime suite using
product package identities and prepared sources. It mirrors and verifies activated
features and normal/build edges throughout the driver's resolved dependency closure,
including Tokio and Rustls, and emits a feature receipt. Archive-only private probes
use nonblocking mutex inspection in active/queued sender, timer, stored-waker and
pending OpenPath callbacks; fixture hook reversal must recover every production byte.
Protocol controls preserve unread errors from genuine Closed and Draining states.
The reverted-runtime negative control must reach authenticated retained-handle and
chosen-send-error preconditions, then fail only POST_FATAL_NOTIFICATION_DEADLINE.
Handshake, barrier, outer, slot-reuse and cleanup timeouts cannot satisfy it.
These new regressions require CI validation; they have not been run locally.

## Close of a failed first flight

Our ClientHello carries a hybrid key share and fills two datagrams, so the server reads
its TLS part (the ALPN list included) from the second one. When that fails, Noq 1.3.0
sends CONNECTION_CLOSE only over a validated path, and no path is validated before a
Handshake packet arrives. The server stayed silent and the client waited for its own
timeout instead of learning the refusal (CI run 50990784163, 2026-12-22: a peer without
the control ALPN, and a Server with a full data pool).

`policy.connection` lets the close leave while the connection is still in the Initial
space. The remote must be the address of the path, and the limit of three times the
received bytes, which Noq checks on every server send over a path that is not validated,
still applies (RFC 9000, sections 8.1 and 10.2.3). The later phases keep the original rule.
The regressions are the SDK cases `exchange_to_data_only_endpoint_is_typed_and_bounded`
and `full_data_pool_refuses_data_before_the_client_has_a_session`.

## Published protocol memory limits

`limits/proto_memory.py` back-ports three limits that 1.3.0 lacks: two of noq-proto 1.4.0
(the fork counterparts of RUSTSEC-2026-0339 and RUSTSEC-2026-0185/0341) and one of 1.6.0.

A NEW_CONNECTION_ID that was already retired now passes the same pending-retirement
bound (50) as the sibling branch and fails with CONNECTION_ID_LIMIT_ERROR.

A stream reassembly buffer compacts once it holds more than 2,048 chunks, merging every
contiguous run, and fails the connection with INTERNAL_ERROR (as upstream does) when more
than 1,024 separate spans remain. After compaction a span means a hole in the stream:
alternate loss of 1,150-byte frames makes about 342 spans in a 768 KiB window and about
456 in the 1 MiB connection window, so both stay under half of the cap. Honest traffic
needs more than 1,023 open holes to reach it, one per 768 bytes of a 768 KiB window.
Unordered streams keep unread data below the read count during compaction, which 1.3.0
could discard. The CRYPTO stream uses the same cap.

A peer may retire only connection IDs that were sent to it (upstream 1.6.0, noq issue 7).
Each retirement queues a replacement ID, and 1.3.0 accepted the retirement of an ID still in
that queue, so a peer that never acknowledges could grow the queue without a bound. Such a
frame now closes the connection with PROTOCOL_VIOLATION.

The Rust cases (`memory_limits`) run in the main CI backend step against the prepared
protocol archive and its unchanged lock. No connection-level case injects a repeated
retired ID: the bound is tested on its helper, and `checks.py` pins that both branches call it.

## Raw datagram queue boundary

The async Noq wrapper used an unbounded channel to forward classified UDP events
to each connection driver (`endpoint.rs:982-991`), before connection flow control.
Its receive work limiter constrains scheduling work, not retained queue size. The
separate protocol-control producer (`endpoint.rs:658-668`) must not be treated as
raw datagram admission or have its lifecycle notifications silently discarded.

The owned `limits/ingress_budget.rs` module and exact `runtime.py` transform bound pending
raw datagrams to 256 per connection and shared retained receive allocations to
8 MiB per endpoint. Metadata is separately bounded by the event-count cap. This
is not a claim about total RSS, kernel buffers, decoded stream windows, pre-accept
storage or all active/draining connections. SDK admission must cover those other
boundaries too. The Noq endpoint receive payload default is 1472 bytes, not 65527.

Admission charges `BytesMut.capacity()` for each actual receive allocation. GRO
slices share one memory lease until the last queued owner drops. Non-GRO packets
move a lease without an additional shared-owner allocation. Record and byte leases
return on processing, failed send, receiver drop and cancellation. Relaxed atomics
are accounting only; channel ownership transfer publishes packet data. Local and
protocol-control messages retain their existing reliable delivery path. Overload
drops whole UDP input, not selected STREAM frames: the original pre-encryption
payload gate is unchanged and still supplies signaling-only enforcement.

This extends source preparation to the already-used `noq` 1.3.0 archive, verified
against its immutable registry digest. Only its Cargo source identity changes to a
prepared path; no version is raised. Provenance records every owned patch source.
[CI 39905452421](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39905452421)
at `a001d2e` passed on both OSes: five ownership/budget/concurrency tests and two
native dependency tests passed, with strict warnings. Completed logs were inspected.
The companion Noq, clean-source/bridge and full NAT workflows also succeeded. Rust
1.99.1's renamed `try_update` API is used without suppressing the deprecated-method
error exposed by the first run. This verifies the ingress layer, not every SDK
resource contract.

## Allocated connection metadata

Protocol Draining does not release a Noq endpoint's ConnectionMeta entry; only
Drained removes it. Releasing an SDK active-session permit on `closed()` therefore
does not itself cap metadata retained during teardown. CID-space exhaustion is
also not a useful application bound for ordinary long connection IDs.

The patch adds optional `EndpointConfig::max_connections` at the actual Noq table,
with an iroh `Builder::connection_limit` bridge before bind. Omission preserves
upstream behavior. Capacity includes accepted, closing and draining connections
until Drained, but not the separately limited pending Incoming queue. Local dials
fail before I/O with a dedicated `ConnectError::TooManyConnections`, not an invented
CID/authentication failure. Excess incoming attempts are dropped early or receive
standard CONNECTION_REFUSED if capacity changes after Initial admission. The local
error variant is an intentional extension of the workspace-only patched Noq API;
no wire format, package version or public SDK API changes.

Tests use the real sans-I/O harness to hold a one-connection quota through
Draining and prove allocation becomes possible after Drained, plus a native zero-
quota dial requiring the exact typed error and no emitted Initial. Source-repeat
and clean/gate parity controls cover the same implementation.

Completed logs at `020d386` were inspected. On both Linux and Windows,
[Noq CI 39910571447](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39910571447)
passed 17 gate tests and the full 444-test suite, including the Draining/Drained
regression. [Workspace CI 39910571177](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39910571177)
passed five ingress-budget tests and all three native dependency tests per OS;
the native suites took 12.64s/12.83s. The exact local quota error/no-Initial test
passed on both OSes. The corrected bridge reads the local StaticConfig owner
before it moves into EndpointInner, without widening visibility or changing limits.
The companion bridge and NAT watchers completed successfully; their latest detailed
logs and artifacts have not been re-inspected. CI remains the only compilation and
runtime environment; this accepts the metadata prerequisite, not the SDK endpoint.

## Bounded protocol-close grace

Windows CI `40244600817` localized the unreachable-native test failure to the old
control connection's legitimate close timer, not an unpromised inbound handshake
or fatal I/O. After native finalization returned `Deadline`, that connection's
maximum PTO was 5.620881776 seconds, setting a 16.862645328-second close period.
The server owner joined in 5.6417 milliseconds; the client's new connection timer
expired after its 3.072-second period. The old control connection's close deadline
lay beyond the unchanged 25-second test budget.

Iroh endpoint shutdown now allows at most three seconds for its existing
`wait_all_draining()` observer. Completion still proceeds immediately when peers
respond. Grace expiry drops only this observer, not an owner or join handle, and
always continues through actor abort/join, runtime cancellation/join and explicit
native socket close. The existing local-abort transformation terminates canceled
Noq drivers and their observers even when application handles remain alive.
No extra task, lock, registry, public configuration or dependency is introduced.

This bounds peer-notification grace, not total shutdown under arbitrary executor
or kernel stalls. Peer notification remains best-effort: expiry does not promise
remote delivery or full remote protocol drain; peers retain their own protocol
timers. Waiting for `wait_idle()` instead would prolong the peer-dependent wait.
SDK handshake and test deadlines, payload policy and retained-handle assertions
are unchanged.

Added helper regressions cover immediate completion, completion after observation,
grace expiry and cancellation without canceling the observed owner. A real Iroh
regression uses a live, silent UDP receiver and a high initial RTT, observes an
Initial from the exact endpoint socket, and requires joined close and immediate
socket rebind while both Connecting and endpoint aliases remain retained. The
old unbounded wait would exceed its dedicated close deadline. Source controls
pin call order and reject anchor drift without overwriting prepared inputs.
After production proofs, CI copies the prepared Iroh tree and reverses only the
exact protocol-observer call block. It verifies every copied file byte, records
hashes and exact reversal, and uses a command-scoped Cargo path override with
`--locked` for the same exact SDK test. The negative control must reach
`HIGH_PTO_INITIAL_WITNESS_OK` and fail only `HIGH_PTO_JOINED_CLOSE_DEADLINE`, with
exactly one failed test. Setup, witness, outer-budget, compilation and zero-test
failures cannot satisfy it. The production tree and product lock remain unchanged.
These regressions and CI controls are added, not locally executed; CI validation
is required.

## Joined actor shutdown

The later SDK matrix at `c20503d` again exposed an immediate UDP-rebind failure on
Linux (40 library tests passed, one failed; Windows succeeded). The Noq sender
release alone does not cover every native I/O owner. Inspection also found that
iroh's 100 ms actor grace timeout consumed an AbortOnDropHandle: timeout aborted
the actor but did not join its destructor. That is a definite shutdown gap and a
candidate mechanism for the observed intermittent socket retention; its occurrence
in that particular failed run was not logged, so it is not claimed as proven.

The owned `actor_shutdown.rs` helper retains the handle across the same 100 ms
grace, explicitly aborts on timeout and then awaits termination. Both production
and instrumented bridge preparation install the identical module and call it
outside the actor-task mutex. Source repeat/overwrite guards and provenance include
the helper. No data-path policy, shutdown grace or native-port assertion is weakened.

The SDK integration binary compiles this same helper with three tests:
graceful completion, forced timeout/abort with immediate UDP rebinding, and panic
propagation after resource drop. The timeout case runs on a current-thread runtime,
so abort without join cannot be hidden by another executor thread. The test ports
are dedicated ports outside the standard ephemeral ranges, not repeated retry binds.
[CI 39936878051](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39936878051)
at `4259f43` passed on both OSes; completed logs were inspected. The three actor
cases passed in the dedicated preflight (0.10s/0.11s), and again in the six-test
backend binary (three native dependency cases plus those three actor cases).
The unchanged immediate SDK UDP rebind, 41 library tests, three public SDK matrix
cases, five ingress tests and 88 Python guards also passed per OS. Known-fixture
output scans were clean. Companion Noq/bridge/NAT watchers succeeded; their latest
detailed artifacts were not re-inspected. See the
[SDK acceptance boundary](../../../crates/shaar/src/network/README.md#consolidated-p06-acceptance).

An exact dev-only n0-future 0.3.2 dependency reuses the existing resolved package;
the lock changes only the SDK edge, not any package version/source/checksum.
Its current SHA256 is `87f2ac01c1077ee86901e05ad5883ddd39f38c0eff5c04d7ef9b3a2e55b18632`.
No downloaded code ran locally.

### Nested peer actor destruction

The later `e907c04` [workspace run 39962623899](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39962623899)
failed the public sixteen-stream server UDP rebind on Ubuntu (`AddrInUse`, line
234); Windows passed. Joining the parent actor is not sufficient: its RemoteMap
owns a JoinSet whose drop requests child abort without waiting for child future
destruction. Peer inboxes and pending SendDatagram futures can own native senders.
This is a confirmed source ownership gap, not a traced sole cause of that run.

Preparation now shares the existing native Runtime TaskTracker with peer actors.
A child is tracked **before spawn**; its lease survives until its entire future
is destroyed, including queued messages and pending sends. Parent shutdown still
uses the same 100 ms grace and abort/join; the existing runtime shutdown then waits
for child destruction too. No extra task, channel, per-packet allocation, lock or
shutdown sleep is added. Browser behavior is unchanged and is not newly accepted.

The identical owned `track_child` helper is compiled in the SDK regression binary.
Two added tests cover unpolled/pending child leases and parent graceful exit,
forced abort and panic with immediate native rebind. A pending tracker-wait check
is a deterministic negative control against removing the child lease. Original
public SDK rebind assertions remain unchanged. At `ae16803`, actual completed
[CI 40112714369](https://github.com/PHPCraftdream/shaar-stack/actions/runs/40112714369)
logs confirm both OSes passed five actor preflight cases (0.10s/0.11s), eight backend
cases (five actor plus three native), all three public SDK cases including the
original immediate rebind, and all 41 SDK library cases. The P08 executor/codec
primitives each passed six tests per OS; these are not live carrier acceptance.
Ten P08 Python controls, four lease tests, five ingress tests and 88 structural
controls passed; fixture output scans were clean. All companion watchers succeeded.
The dev-only tokio-util 0.7.20 edge reuses the already resolved reviewed package;
no package version, source or checksum changes.

### Joined native kernel close — verified on Linux and Windows

At `6e2c84e`, [CI 40120036739](https://github.com/PHPCraftdream/shaar-stack/actions/runs/40120036739)
passed Ubuntu but failed the Windows public authorized-forwarding case at its
immediate **client** UDP rebind (`sdk_network.rs:123`, AddrInUse 10048). The server
rebind and sixteen-stream case passed. No relay-wire failure is inferred: Windows
stopped before that binary; all three HOP wire/fixture tests passed on Ubuntu.

Inspection of the existing pinned netwatch 0.19.3 archive found another concrete
ownership boundary. `src/udp.rs:902-914` moves the native socket into spawn_blocking
from UdpSocket::drop and discards the JoinHandle. Therefore joining every async
actor/driver does not join the later kernel close. The same dependency's explicit
`UdpSocket::close().await` (`192-207`) awaits that blocking task. The particular old
failing run did not trace the close task, so a sole historical-cause claim is not
made from source alone.

The shared preparation now retains native IP socket handles at bind, then calls
the owned close_native_sockets helper **after** the actor and runtime destruction
barriers and before publishing closed. This uses netwatch's safe API, not new FFI,
unsafe or a dependency-version change. Retained sender aliases can observe closed
state but cannot retain the kernel socket after the awaited explicit close. The
extra vector and Arc clones are per configured native bind, not per packet. The
same kernel-close task that Drop would detach is awaited; no shutdown sleep, extra
worker pool, queue or hot-path lock is introduced. Cancellation/Drop still does not
promise joined shutdown. This boundary concerns native IP transport sockets, not
an acceptance claim for relay/custom transports or every upstream probe resource.

Three authored regressions compile the same helper in the SDK binary: close with
live sender aliases, a negative calibration proving native Drop leaves the port
busy while the only blocking thread is held by a channel barrier, and explicit
close remaining pending until that barrier releases the kernel-close task. The
fixtures use bounded channels and joins, not sleeps or timed success assumptions.
Original SDK ports and immediate rebind assertions remain unchanged. Source guards
reverse only the two exact private socket-handle accessors before comparing every
other byte with the reviewed archive; packetization/ciphertext policy is untouched.
An exact dev-only netwatch 0.19.3 edge reuses the existing locked package.

At `5395a6a`, actual completed [CI 40122403791](https://github.com/PHPCraftdream/shaar-stack/actions/runs/40122403791)
logs were inspected for both OSes. All three kernel-close regressions passed in the
eight-case shutdown preflight and again in the eleven-case backend binary (eight
shutdown cases plus three native dependency cases, not nineteen unique cases).
The original public SDK matrix passed all three cases, including both unchanged
immediate native rebind assertions. Each OS also passed 41 SDK library cases,
19 carrier/executor cases, six codec cases, three HOP wire/fixture cases, five lease
cases, 12 P08 source/graph controls, five ingress cases and 88 structural/scanner
controls; known-fixture output scans were clean. The separate Linux unprivileged
reader probe passed. Companion results are recorded separately rather than inferred
from the main run. No downloaded code, compilation or test ran locally.

## Explicit authenticated native-path establishment — verified on Linux and Windows

A native address passed to Iroh connect is a peer-cache hint, not an exclusive path.
After a custom handshake, the selected custom path can carry a second handshake too.
Diagnostic workspace CI `40193934972` observed that second connection with only a
custom path on Linux: both handshakes succeeded, but APP waited because NativeOnly
correctly excluded that path. Windows passed; a blind retry is not a correction.

Preparation now adds one safe `Connection<HandshakeCompleted>::ensure_native_path`
method. It accepts only an explicit usable native client socket address, opens or
coalesces and retains one Backup path on that exact connection. Hard Noq admission
errors remain immediate; initial CID readiness uses the bounded event wait below,
without retry timers, extra queues or actor-wide cached-address replay. The SDK
uses only the original locally supplied address, after TLS/source/ALPN checks, on
the newly returned connection. The existing overall deadline includes both handshake
and path setup; an unpublished Session guard closes that connection on error/cancel.

Bare Noq ensure completion is insufficient when proto already created a still-pending
QNT path without a runtime waiter entry. The bridge therefore also waits for the
exact returned PathId/native remote in Iroh's established-path snapshot, subscribes
to abandonment before admission, handles event lag fail-closed and observes connection
closure separately. Cancellation stops waiting, not admitted validation; successful
return proves observed establishment, never future liveness. Only client completed
connections gain this API; zero-RTT, selected-path policy, NativeOnly and the actor's
pending-open-path queue are unchanged.

`checks.py` reverses only the exact owned method block before comparing connection.rs
with every original archive byte. Repeat/drift must fail without overwrite. The
source guards and SDK native-after-custom, exact-path reuse, invalid-input,
unreachable-path/cancellation and APP/resource regressions passed the final matrix
referenced below. No new unsafe, package version, public fork or local compilation
is introduced.

The first native-path run (`40199013113`) passed companion source/gate/NAT checks but
returned RemoteCidsExhausted on both OSes immediately after TLS. Connected precedes
the separate PATH_NEW_CONNECTION_ID delivery; neither handshake completion nor
handshake confirmation proves that an additional path can yet be admitted. The
existing actor uses a timer retry, which is not adopted here.

A new informational RemoteCidsAvailable PathEvent is emitted only after successfully
accepting the first CID for a PathId. Duplicate/retired/invalid CID frames do not
produce repeated readiness events. The async Noq wrapper forwards it through its
existing bounded broadcast; Iroh treats it as informational. No queue, timer, task,
cache, path-ID availability policy or wire format is added. The single native
operation subscribes before checking admission and waits on this state transition
only for RemoteCidsExhausted, within its original caller deadline. Every other
admission error remains immediate. Once a path ID exists, the original validation,
exact snapshot, abandonment, closure and lag barriers remain intact. Notification is
not a reservation; a wake causes an actual admission-state recheck, never payload
replay. Source guards reverse the exact CID blocks when comparing shared gate code.
The unreachable regression now requires UDP transmission from the expected client
source and a deadline/post-admission NotConnected error; an arbitrary pre-admission
NativePath error can no longer count as validation failure.

## Explicit native-path retention — verified on Linux and Windows

Windows reproduction run `40207768332` failed on trial 2 with
`PathId(1)` abandoned locally as `ApplicationClosed { error_code: 62 }`.
This is the error used by Noq's ordinary application path close. Iroh's automatic
pruning could close the explicitly admitted native path while custom remained
selected; its unchanged per-loop IP count could also close every unselected IP
path in one pass. A prior green matrix did not establish lifecycle correctness.

Retained admission now marks one boolean on the existing protocol `PathState`,
under the same Noq connection mutex as admission. Only automatic Iroh pruning uses
an atomic close-if-unretained operation under that mutex; a separate getter followed
by close would race with retaining a reused ID. No map, queue, task, allocation or
additional mutex is introduced. The bit follows the existing path-ID state through
migration and disappears with normal discard. Explicit close, remote abandonment,
network invalidation, idle timeout and connection shutdown remain authoritative.
Retention is not a future-liveness promise and does not change APP eligibility.

Each Iroh pruning pass chooses one live IP survivor, preferring the selected tuple,
before closing other unretained candidates. Explicitly retained IDs also survive
when another native tuple becomes selected. This is a bounded O(n) pass over the
existing path set, replacing repeated O(n) recounting inside the loop. The selected-
path policy and immutable NativeOnly filter are unchanged.

Source controls reverse the exact owned protocol fields/methods and Iroh pruning
changes, require original remaining archive bytes, and reject repeat/drift before
writing. Isolated calibration receives the matching protocol/runtime retention and
CID APIs; production inputs are not overwritten. Its StreamExt observer reuses the
already locked futures-lite 2.6.1 package through a generated CI-only dev edge,
without changing package versions or the product dependency graph.

Protocol lifecycle tests use a CI-only copy of the prepared crate and its untouched
archive lock, not the product lock's graph. They distinguish immediate abandonment
from per-path discard: a path closed before its first transmission is unknown to the
peer, so there is no reciprocal PATH_ABANDON to arm that path's drain timer. The
prune-first case instead verifies the closed old ID, retained replacement and both
explicitly closed connection owners reaching Drained. Established-path cases still
require actual per-path Discarded events.

### Verified matrix at `5647335`

Completed run conclusions and full job logs were inspected:

- [Main CI 40213704569](https://github.com/PHPCraftdream/shaar-stack/actions/runs/40213704569):
  Linux and Windows passed all 8 selected protocol retention cases, 53 SDK cases,
  40 P2P cases and all 7 relay lifecycle cases, plus formatting, clippy, scanner and
  structural checks. Other upstream protocol unit tests were filtered, not claimed
  executed. Windows additionally passed all 12 exact executions of the original
  custom-first/native-second SDK regression; each execution required its successful
  harness marker. These finite CI executions add no retry to the product.
- [Iroh bridge 40213704761](https://github.com/PHPCraftdream/shaar-stack/actions/runs/40213704761):
  both OSes passed 19 production preparation checks and the actual actor regression.
  A test-only selector retains custom selection while IPv4 A is explicitly admitted
  and ordinary B reaches Opened then Closed through normal actor pruning. Selection
  then moves to a distinct IPv6 C. A later ordinary IPv4 D reaches Opened then Closed
  while the test rejects closure of A or C, preventing a stale snapshot or a minimum-ID
  survivor-only fix from false-passing. Exact A remains non-selected; real STREAM and
  DATAGRAM traffic succeeds in both phases. Both qlogs show one original authenticated
  connection, native APP and no custom APP. Endpoint close is awaited with connection
  handles retained. The selector and admission hook exist only in the fixture.
- [Noq gate 40213704596](https://github.com/PHPCraftdream/shaar-stack/actions/runs/40213704596):
  Linux and Windows passed the existing packet-policy regression lane.
- [Two-NAT proof 40213704686](https://github.com/PHPCraftdream/shaar-stack/actions/runs/40213704686):
  the existing traversal, physical direct-path loss and re-punch lane passed.

This accepts the explicit native establishment/retention boundary, not all P08
requirements. Bounded Amino discovery and consolidated owned-relay/public availability
proofs remain separate work. No local compilation, tests or native smoke ran. The
matrix does not claim exhaustive coverage of every upstream migration/interleaving.

## Explicit preparation, not a build script

Run the script from the repository root, with Python isolated mode:

```text
python -I .github/scripts/backend/prepare.py --noq-archive <archive-dir>/noq-proto.crate --iroh-archive <other-archive-dir>/iroh.crate --runtime-archive <runtime-archive-dir>/noq.crate --lock .github/probes/iroh-paths/Cargo.lock --destination target/backend
```

Archive acquisition is a separate bounded HTTPS operation; the script does not
fetch from the network and is never called by `build.rs`. All actual dependency
compilation and runtime checks in this project run in GitHub CI, not locally.
Keep downloaded archives, extracted sources and maintained scripts separate.

Trade-off: this unpublished source workspace needs an explicit preparation stage
before Cargo can consume the patched dependencies. It avoids a new public fork,
package publication, checked-in upstream source copies and network-dependent
build-script rewriting. The generated third-party trees are dependency artifacts,
not a way to hide maintained project code from its 700-line/7-item rules. Our
maintained patch scripts and tests remain subject to both limits.

## Verification and current integration boundary

`checks.py` runs only in CI. It compares all six patched Noq runtime files with
the spike's output, requires original bytes for the packet builder/qlog and other
untouched iroh files, checks absence of fixture hooks, and exercises checksum,
size, lock, source-anchor and existing-destination failures. It also prepares a
clean calibration package using the same-version standalone lock. Linux/Windows
CI compile the clean sources and run the real constant deny/allow iroh control
and payload calibration, separately from instrumented wire/NAT fixtures.

[Run 39871119928](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39871119928)
at `3bcd2f6` passed on Linux and Windows. Each OS ran five preparation checks,
18 unit tests and one real deny/allow calibration against the clean sources;
completed job logs were inspected. The instrumented bridge matrix, Noq regression,
workspace CI and physical loss/re-punch regression also completed successfully.

### Verified product lock and dependency test

[Run 39875127492](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39875127492)
at `043b222` passed the staged product workspace on Linux and Windows, including
formatting, clippy and the real native dependency test. Completed logs and both
lock artifacts were inspected. The Linux/Windows locks are byte-identical (SHA256
`2a2ae5b3f1f02df6f767a348562034d14974d1b14cb874fc93332e336704080e`).
All 120 previous registry package identities/checksums are retained; the additional
network dependency closure comes from the reviewed pinned graph. No project or
existing dependency version was raised. The backend family remains exactly 1.3.0.

The actual workspace now adopts that verified lock and the same iroh dependency.
Its root `[patch.crates-io]` entries point to the prepared sources under
`target/backend/{iroh,noq-proto}/`. Preparation is mandatory **before any Cargo
command that resolves the workspace**, including formatting or clippy. A missing
prepared source fails; there is no silent fallback to stock upstream. Main CI
prepares fresh sources before its ordinary `--locked` checks. The temporary
workspace-copy/resolution tool has been removed; normal CI does not regenerate
the committed lock.

The owned test is now `crates/shaar/tests/backend_gate.rs`. It uses real loopback
UDP and public synthetic Ed25519 fixtures, verifies peer identity, control-only
handshake, both payload directions, bounded backpressure, reset and shutdown,
with constant deny/allow calibration. It uses no probe transport or qlog hooks.
RESET_STREAM is allowed control: it can expose lower stream IDs without STREAM
bytes. The test first checks both no-delivery directions, then verifies lower-ID
non-delivery and the exact peer reset code while STREAM/DATAGRAM counters stay zero.
The earlier failure was a fixture interleaving mistake, not a reason to weaken the
payload gate. Full dependency graph resolution and immutable-identity guards also
passed before adoption; `--no-deps` metadata alone was correctly rejected as proof.

Actual-workspace adoption at `6a33fdf` passed Linux/Windows
[CI 39876917468](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39876917468):
formatting, clippy, tests and structural checks, including the native/reset gate
(1.20s/1.37s) and the explicit Linux unprivileged key-reader probe. Completed logs
were inspected. The final
[QUIC regression 39879270527](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39879270527)
at `78a0097` passed all seven topology cases after observer/capture fixes: 126/126
native observations, zero kernel drops, no truncated frame, full ciphertext
correlation, zero custom payload and clean owned-resource teardown. Its artifacts
were independently inspected; legacy NAT and current workspace CI also passed.
The production dependency delivery baseline, raw-ingress hardening and allocated-
connection metadata quota are accepted. None is a working public SDK networking API
or selected-custom transport authority; those remain separate
implementation tasks. Yggdrasil integration's permission/lifecycle gate is unchanged.
