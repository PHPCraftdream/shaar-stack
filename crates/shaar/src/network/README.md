# Native SDK admission boundary

## Optional stream slowdown

Slowdown is an optional policy on a constructed forwarding gate. With no policy, forwarding is unchanged. Configured admissions below the soft share are unpaced; streams admitted from the soft threshold up to (but below) the hard quota receive a shared per-stream aggregate byte-rate limiter; admissions at the hard quota receive status 3. Existing streams are not re-paced. Slowdown is a token bucket: after an idle period a stream may burst up to 8 KiB immediately, then continues at the configured rate, and the soft and hard thresholds compare the key's live streams before the new one is admitted. EOF after the last paid byte is observed only at the next credit, so close propagation can be delayed. Policy is not yet exposed by the SDK builder or ktav; those wiring leaves are C and D.

`Endpoint` binds one native socket with the Minimal preset, no n0 preset, relay,
port mapping or external lookup. The caller supplies the exact public peer key
and native socket address. It offers only `shaar/tcp/2` and never exposes early
data, a raw iroh builder/connection, or a cloneable endpoint. The crate-private
identity bridge clones the safe SecretKey object, not seed bytes.

An immutable sorted allowlist accepts at most 256 input entries, rejects oversize
input before allocation, deduplicates once and uses O(log n) authenticated lookup.
Empty denies all inbound peers. Outbound TLS pins the exact supplied server key;
server-side client authorization happens after a complete handshake and before
returning a Session. A successful outbound handshake is not confirmation that a
future TCP forwarding request has been accepted. No target TCP socket is opened
by this layer. Forwarding and target errors belong to the next P06 layer.

## Bounds and ownership

- Limits accepts 1..=32 session slots, shared by outbound handshakes and returned
  sessions. Inbound handshakes are driven concurrently in a per-endpoint pending set capped at
  the same session limit, separate from the slot pool: slots are charged only after
  authentication, a parked Initial holds none, and attempts beyond the cap are
  refused. Admission uses only
  immediate semaphore acquisition, never an unbounded waiter queue. Tokio's proven
  semaphore owns its internal synchronization; the SDK holds no lock across await
  and does not claim formal lock-freedom for dependency internals.
- Each started handshake has a 10-second deadline. A waiting accept with no Initial
  remains caller-owned and cancellable; no SDK task is spawned or detached.
- The Noq listener retains at most the configured session count of pending Initials,
  16 KiB subsequent bytes each and 512 KiB aggregate. The first packet is outside
  these byte counts and separately bounded by the Initial count. The SDK pending
  set is an additional per-endpoint cap on concurrently driven inbound handshakes,
  so parked and live connections together stay within the twice-the-session-count
  connection quota.
- Allocated metadata has twice the session count, including protocol closing/drain
  state. Closed Session handles continue holding their SDK slot until dropped;
  dropping one releases that slot, not the separate Noq metadata quota.
- Transport flow control is 16 concurrent bidirectional streams, no unidirectional
  streams, 768 KiB per-stream receive credit, 1 MiB aggregate receive credit and
  1 MiB unacknowledged send bytes. Application DATAGRAM receiving is disabled and
  its send budget is zero. These are protocol windows, not a total heap/RSS proof.
  The shared raw-ingress layer additionally bounds retained UDP input independently.
- The existing native-only application policy denies every internal synthetic
  fabric subnet. This is denial, not authorization of a selected custom transport.

Sessions contain no Endpoint clones. Session drop requests synchronous immediate
connection close; it cannot perform asynchronous drain. `Endpoint::close(self)`
waits for backend shutdown and then drops the sole SDK endpoint owner, including
when Session handles still exist. Cancellation of close does not promise completion
of drain. Outbound handshake cancellation returns the SDK slot via ownership and
abandons the attempt; inbound attempts are not consumed by accept cancellation —
they are parked in the endpoint's pending set and a later call completes the same
handshake. Backend metadata may persist until Drained.

The first Windows run at `538f399` passed formatting, clippy and nine of the ten
network tests, but immediate UDP rebinding failed with AddrInUse while Session
handles remained alive. Absence of Endpoint clones alone is insufficient: Noq's
retained connection State owns a UDP sender, which holds iroh's Socket and native
senders. The shared runtime patch now makes that sender optional and releases it
when the connection driver finishes or is cancelled, outside the connection state
lock. Read-only closed connection handles no longer need native I/O ownership.
The original immediate-rebinding regression is unchanged. After correcting the
Rebind event's optional-sender assignment, `a0c9098` passed the real test on both OSes.

## Verification scope

The authored tests cover real loopback authentication, allowlist denial, wrong
pinned key, admission saturation without a new Initial, observed-Initial outbound
cancellation, stalled inbound handshake deadline, invalid address/policy bounds,
and explicit close/UDP rebinding while Session handles remain alive. They run in
GitHub CI only. Completed job logs for
[CI 39921459207](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39921459207)
at `a0c9098` were inspected: all ten admission tests passed on Linux and Windows;
library suites passed 24 tests with zero failures in 13.55s/13.30s, respectively.
All three native dependency tests and five ingress-budget tests also passed per OS.
This accepts endpoint admission, not the entire P06 stage.

## Fixed-target forwarding

`Session::forward(tcp)` owns one local TCP socket and one bidirectional QUIC stream.
It admits at most 16 calls without queued admission. Under `shaar/tcp/2`, the client
writes request byte 1; the server reads it before opening its locally configured,
validated nonzero loopback target. No peer supplies a host or port. Server status
0 means target connected, 1 means target unavailable, 2 means invalid request, and 3
means the peer's stream-budget limit was reached: status 3 carries no body — the
server sends the one status byte and then finishes its send direction (FIN) — and
the client maps it to the typed `ForwardError::LimitReached`. Unknown
request/status values fail closed. Setup is bounded by ten seconds. No
TCP application bytes are read by the client pump before a successful status.

`Session::serve(target, stop)` owns at most 16 tasks in a JoinSet and never accepts
another stream while full. Each task owns its stream and TCP socket. The two copy
futures run concurrently with fixed Tokio copy buffers, no application data queue
and borrowed TCP halves, not additional per-half Arc allocations. EOF finishes only
the corresponding write direction; a completed QUIC send also awaits its final ACK
or peer stop. Stream failure/cancellation resets the affected pair, not the session.
Typed error mapping inspects actual backend error variants, never peer text.
The server-side stream gate (`StreamGate`) is installed by the startup facade
when a Server draws on a program stream budget (`ProgramBudget`); without a
budget the served loop runs ungated and every admission is unchanged. An installed gate, even over an uncapped budget, differs from no gate:
it takes one of 16 local service slots per admitted stream (held by the worker
while it runs) and may start the extra setup-only OPEN below. The budget charge
is held by the stream, so a `ServiceStream` handle kept outside its callback
keeps the charge until it is dropped, also after the connection has ended; a
finite budget affects only newly admitted streams, never streams already
admitted. While all 16 slots are busy, the accept loop admits at most one
additional bounded setup-only OPEN: it reads the request, is refused with status
3 at once when the budget has no room (a probe that takes no charge, and records the key's
demand when the pool is full or its pass comparison is lost; a charge is never taken just to
wait), and otherwise waits inside its setup deadline for a free
slot and charges at the actual admission, so local slot backpressure never
surfaces as a false quota response to the peer. That extra worker never becomes
a seventeenth concurrent service worker, and it frees the extra flag as soon as
it owns a slot.

On `stop`, serve closes the session, aborts outstanding workers and awaits every
terminal result. Per-stream I/O failures are counted and isolated; worker panic is
reported as TaskFailure after cleanup. Report counters saturate at u64::MAX. Dropping
the serve future is only an abort fallback and cannot promise joined shutdown;
callers use the stop future and await serve for that guarantee. Whole-connection
loss terminates its TCP sessions; it does not promise TCP survival across reconnect.

Admission lives under `admission/`, forwarding under `forwarding/`; the public
admission API is unchanged. Forwarding tests are authored alongside implementation,
including both half-close orders, four-way concurrent streams, malformed request,
target failure, stream reset/cancellation isolation, setup timeout, status ordering,
capacity and joined shutdown. Completed Linux/Windows logs for
[CI 39927766167](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39927766167)
at `de90779` were inspected: all 13 forwarding tests passed per OS, with library
suites of 37 passed and zero failures (13.16s/13.30s). The three native dependency
and five ingress-budget tests also passed per OS. This accepts the forwarding
leaf; consolidated P06 acceptance remains separate.

The first forwarding run at `417e3c6` passed on Windows but exposed a Linux test
ordering error: client exchange completion does not guarantee that the server
worker has observed its own final FIN ACK. Immediate stop may legitimately count
that worker as failed or cancelled, even after exact client bytes were delivered.
Tests require successful exact-byte exchanges and a live connection **before**
stop, then complete accounting of all workers, not an unsupported exact shutdown
failure count. The intentionally reset/cancelled worker cannot count as completed.

A separate backpressure test calls the same private copy loop as production,
with real QUIC but a 32-byte local duplex instead of OS-dependent TCP buffer sizes.
After observing an actual data byte, the peer stops reading. A 2 MiB write must
remain pending beyond the 1 MiB send window plus 768 KiB receive window and copy
buffers. The pinned write future is retained, reading is released, all remaining
bytes are checked and both FIN/ACK directions complete. Production continues using
borrowed TCP halves without an extra shared split allocation. The duplex's internal
synchronization belongs only to the test fixture; this is not a kernel/RSS claim.

## Consolidated P06 acceptance

`tests/sdk_network.rs` uses only the public SDK API for real target counters:
unauthorized and wrong-pinned peers must open zero TCP targets, authorized traffic
opens exactly two connections with exact request/response bytes, and sixteen live
forward calls saturate admission without creating a seventeenth target. All client
workers are joined; both UDP ports and the TCP listener port are rebound after
shutdown while Session handles still exist. No raw backend handle or mock target
is the success oracle in these integration cases.

Additional same-copy-loop tests exercise reverse-direction backpressure and cancel
an already blocked partial write, requiring peer RESET_STREAM code 3 rather than
successful partial FIN. Truncated request/status fields are protocol failures;
only EOF inside the setup frame is mapped this way, not ordinary application EOF.
Authenticated access denial arriving during connect is classified by its real
backend close-code variant, not left as a generic connection error. Actual Noq
metadata exhaustion is similarly classified as Capacity; a zero-backend-quota
fixture checks it before any Initial while an SDK slot is still available.

The bounded output scanner now includes the SDK/dependency fixture seeds as well
as the earlier identity fixtures. Independent scanner tests cover the same raw,
hexadecimal and Debug representations. The all-space fixture is checked only in
hexadecimal/Debug form: raw spaces are indistinguishable from normal indentation.
This checks listed fixtures, not all possible secrets or unknown generated keys.

### Inspected acceptance result

[CI 39936878051](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39936878051)
at `4259f43` passed on Linux and Windows. Completed job logs were inspected, not
just workflow status. The same code also passed the Noq, bridge and full NAT
companion watchers; their latest detailed artifacts were not re-inspected.

| Check | Linux | Windows |
| --- | --- | --- |
| Actor forced-boundary preflight | 3 passed, 0.10s | 3 passed, 0.11s |
| SDK library | 41 passed, zero failed, 13.21s; one Unix reader case separately run | 41 passed, zero failed, 15.75s |
| Native backend/resource binary | 6 passed, 12.63s | 6 passed, 12.81s |
| Public SDK target/admission matrix | 3 passed, 0.24s | 3 passed, 0.37s |
| Raw ingress budgets | 5 passed | 5 passed |
| Python structural/scanner guards | 88 passed | 88 passed |
| Known-fixture test-output scan | clean | clean |

The actor preflight repeats the three actor tests also present in the six-test
backend/resource binary; they are not nine distinct tests. The Linux ignored Unix
reader case additionally passed when run with its explicit unprivileged UID probe.

The matrix reopened an earlier UDP-rebind regression before acceptance: releasing
Noq's sender did not address iroh's abort-without-join actor timeout. The shared
owned helper in `4259f43` retains the handle during the unchanged 100 ms grace,
then aborts and joins before returning. Its deterministic current-thread native
resource test, graceful/panic cases and the **unchanged** immediate SDK UDP rebind
all passed on both OSes. The exact old failed run did not log actor-timeout entry,
so this is not a claim that its sole historical cause was traced conclusively.

This accepts P06 native SDK authentication, fixed-target forwarding and the stated
bounded lifecycle contracts. It does not accept Server/Client command programs,
selected-custom transport authority or Yggdrasil fallback, libp2p signaling,
Mainline discovery, arbitrary cancel/retry safety, total RSS/performance bounds,
home/mobile deployment or release readiness. Explicit stop/close must be awaited;
Drop remains an abort fallback. No local build, test, native fixture or performance
load was used as acceptance evidence. Package versions and registry identities
are unchanged; the new dev-only edge to the existing n0-future 0.3.2 package is a
test utility, not use of n0 infrastructure.
