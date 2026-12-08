# Development plan archive: finished stage briefs and early status

Moved verbatim from [development.md](../../development.md) on 2026-12-08, when the plan was trimmed to what is live (original line ranges are marked before each part). Only relative links were rebased to this folder; new headings and notes are added in English.

<!-- original lines 3-23 of development.md -->

Status: foundation CI (P02), identity (P04) and ktav configuration (P05) acceptance
passed; see [the SDK evidence](../../../verification/sdk-foundation.md). P03 experimental
acceptance passed for the reviewed patched backend, including physical direct loss
and automatic re-punch; see [the proof boundary](../../../verification/iroh-paths.md#13-accepted-physical-native-loss-and-automatic-re-punch).
[Production dependency delivery](../../../verification/iroh-paths.md#14-accepted-product-dependency-delivery)
also passed. Native SDK networking (P06) is accepted on Linux and Windows at
`4259f43`; see [the API, bounds and acceptance matrix](../../../../crates/shaar/src/network/README.md#consolidated-p06-acceptance).
The Yggdrasil adapter (P07) is required for v1, remains unaccepted and externally gated.
Revision (2026-11-04): finish existing P09 acceptance, then gated P07, then P10.
This supersedes the 2026-10-31 deferral; scope restoration does not open execution gates.
D1 (direct-only Server/Client) passed real-process acceptance on Linux and Windows at
`341e14b` and `86080b9`; see [the usage guide](../../../direct-only-usage.md#7-acceptance-status).
P01 contract research is reconciled to the native Rust requirement.
Date: 2026-10-21. Revised: 2026-10-27 — prioritize usable direct Server/Client delivery;
P03 controlled recovery and P06 native SDK remain accepted;
native Rust replaces Go/cgo in the intended architecture. Yggdrasil-ng (`yggdrasil` 0.3.1, source revision
c9a54f1587bb133a06072596484c972a336db0d2) is a candidate, not an integrated
dependency. Its shutdown/ownership source gate is open; see
[the investigation](../../../verification/rust-ygg.md). Preparation of actual
third-party integration was denied by the tool; source review is not CI proof.


<!-- original lines 38-48 of development.md -->

Decision history: on 2026-10-31, P07/Yggdrasil, including negotiation and standby
payload fallback, was deferred beyond v1. **Superseded by the user's decision on
2026-11-04:** restore the original architecture to v1: direct iroh/QUIC, Mainline
publication/key lookup, strict libp2p signaling, and the key-derived Yggdrasil path.
Direct QUIC has data priority. Yggdrasil supports negotiation in `signal` and
payload fallback in `standby`; libp2p relay is exclusively for negotiation, never
application data. Scope restoration is not implementation acceptance or permission
to integrate third-party code or contact public peers. Existing source/lifecycle,
legal and public-network gates remain explicit. Server and Client startup configs
use ktav 0.8.*.


<!-- original lines 76-102 of development.md -->

Target structure, not an instruction to create all components immediately:

```text
shaar-stack/
├── CLAUDE.md
├── Cargo.toml
├── Cargo.lock
├── .gitignore
├── .github/
├── crates/
│   ├── shaar/
│   ├── shaar-ygg/
│   ├── shaar-p2p/
│   ├── shaar-server/
│   ├── shaar-client/
│   └── shaar-platform/
└── docs/
    ├── architecture/
    ├── plans/
    └── verification/
```

Exactly 7 project items at the root; `.git` and the generated `target` are not counted.
Before creating the workspace, move the original draft into `docs/architecture/`
and fix the references. If one more root file is needed, reconsider the layout
first without breaking the limit. Nested directories are checked too.


<!-- original lines 115-126 of development.md -->

Choose compatible versions of iroh, libp2p, and ktav 0.8.* from sources and
documentation, not from the draft's pseudocode. The native Rust Yggdrasil core is
pinned as the gated P07 candidate: native Rust crate `yggdrasil` 0.3.1
(Revertron/Yggdrasil-ng), commit c9a54f1587bb133a06072596484c972a336db0d2,
MPL-2.0. The initial choice of dependencies is not permission to upgrade versions
later. Pin the Rust toolchain/MSRV required by these versions.

Verify the availability of custom transports, NAT traversal, path observation,
publishing custom addresses, discovery configuration, and fully disabling n0.
For ktav, verify the exact library name, syntax, the supported format branch,
parser behavior, and diagnostics. Do not invent config syntax.


<!-- original lines 131-132 of development.md -->

Yggdrasil support on both OSes is a P07 acceptance dependency for v1, not yet proven.


<!-- original lines 177-379 of development.md -->

### P01. Verify external contracts and formalize architectural decisions

Dependencies: none.

Deliverable: a table of exact versions and APIs, licenses, and limitations; contracts
for keys, transport, configs, and OSes; a verification scenario matrix.
Open questions are marked as unconfirmed, not masked by an API choice.
Acceptance: every key contract has a link to a source or to the specific
P03 experiment; continuation and stop conditions are known.

### P02. Create the workspace skeleton and GitHub CI

Dependencies: P01.

Create the five crates and place documentation according to the target structure.
Configure the unsafe lint policy with a local exception only for FFI.
Add CI for formatting, clippy, tests, and checks of file and directory
limits. Build jobs account for the platform linker requirements of the native Rust core.
Heavy network tests are separated from deterministic checks.

Acceptance: CI checks the workspace on the agreed OSes, rule violations
are caught by the checks, and the skeleton contains no fabricated working implementations.
If the repository is not yet connected to GitHub, CI execution is recorded
as blocked until a remote repository and push permission are provided.

### P03. Prove the feasibility of the custom transport and the signaling policy

Dependencies: P01, P02.

Create the minimal isolated experiment described in section 4.2,
including the controlled NAT. Save the results, chosen APIs, and limitations
in `docs/verification/`. The experiment does not become a spurious public SDK mode.
Acceptance: observations confirm the transition to the direct path, recovery,
and the absence of application data on forbidden paths. Otherwise — a stop
of dependent stages and renegotiation of the architecture.

### P04. Implement identity and secure key storage

Dependencies: P01, P02.

A single Ed25519 seed and verified conversions for all stacks.
Key creation is atomic and never overwrites an existing file; access is restricted
immediately at creation: Unix permissions and the corresponding Windows ACLs.
Read, format, and access errors never lead to silently generating a new identity.
Secrets never reach output or diagnostics; no unnecessary secret copies are created; required staging is zeroized best-effort.

Acceptance: conversion vectors, re-reading, corrupted files,
concurrent creation, and permission errors are covered by tests. The identity is stable.

### P05. Implement ktav 0.8.* startup configs

Dependencies: P01, P02.

Define the minimal Server and Client schemas, mandatory fields, defaults,
and the precedence of CLI arguments over configuration. Separate parsing from startup.
Do not duplicate shared types and checks; do not put the parser in the hot network path.
The secret key is stored separately; the config references it.

Acceptance: real ktav 0.8.* examples parse; erroneous syntax,
invalid values, unknown fields, and source precedence are tested. Errors
occur before the network starts and do not expose secrets.

### P06. Implement the SDK core and direct TCP-over-QUIC

Dependencies: P03, P04.

Create an endpoint without n0, a protocol/ALPN, remote key authentication,
TCP stream multiplexing, bounded backpressure, and explicit shutdown.
Public error types distinguish access denial, path unavailability, and target failure.

Acceptance: direct connection, parallel streams, half-close, stream reset,
cancellation, and endpoint shutdown lose no resources. Failure of an individual stream
does not abort the others. Established TCP sessions make no promise to survive
closing of the whole QUIC connection; new connections may establish a new one.

P06 accepted: [CI 39936878051](https://github.com/PHPCraftdream/shaar-stack/actions/runs/39936878051)
at `4259f43`, with completed Linux/Windows job logs inspected. Each OS passed
41 SDK library tests, six backend/resource tests, three public API integration
cases, five ingress-budget tests and 88 Python guard/scanner tests. The public
cases verify zero target connections for denied/wrong-pinned peers, exact authorized
bytes, 16-stream admission and joined shutdown with socket-port reuse. Forced actor
abort/join tests additionally passed before the full matrix. This is native SDK
acceptance, not completed Server/Client programs, selected-custom fallback, general
cancel/retry safety, total RSS/performance proof, home/mobile deployment or release
readiness. P07's external permission/lifecycle gate remains unchanged.

### P07. Implement the Yggdrasil transport as an isolated adapter over the native Rust core

Dependencies: P03, P04, P06, accepted current P09 (#253 and #212/#213), and explicit
permission #224. P07 is on the v1 critical path before P10; do not open it in parallel
with current P09 work. Retain the pinned source, lifecycle/ownership gates, and
no-TUN/no-root/no-routes constraints below. Record one observable acceptance
criterion and non-goals before implementation; the three-consecutive-CI-failure
stop-and-consolidate rule remains mandatory.

Select and verify a native Rust core before implementing `shaar-ygg`.
Yggdrasil-ng (`yggdrasil` 0.3.1, source revision
c9a54f1587bb133a06072596484c972a336db0d2) has unresolved detached-task and
strong-ownership-cycle findings. Calling `close()` alone does not satisfy
SDK shutdown; resolving that gate is mandatory, not optional polish.
Its candidate packet interface is:
`Core::new(SigningKey, Config)`/`start`/`close` lifecycle; bounded read/write
buffers respecting the core's payload range semantics (in-place `read_from`
returns a `Range<usize>` and strips the 1-byte session type; `write_to`
prepends it and returns n − 1); MTU handling (`mtu()` = inner − 1, cap 65535);
cancellation and shutdown without leaked tasks; key→`Addr` mapping (a 32-byte
peer key); explicit state ownership to exclude conflicts between multiple SDK
instances. Feature hygiene: the `tun`/`ckr`/`systemd` features must not be
enabled — no OS routes, no TUN, no root. The isolated Rust adapter exposes only a
safe Rust API and forbids unsafe. Do not add Go or FFI for P07; the historical
Go/FFI sketches are superseded. Existing unrelated platform FFI is not a P07
exception. Actual interoperability with the deployed Yggdrasil network is
verified on Linux and Windows CI; the retired Go c-archive ABI check is
historical evidence only, not a prerequisite.

Acceptance: datagram exchange by key without TUN, correct start/stop, startup
errors (adapter validation/startup failures; `Core::new` is not fallible), backpressure and
queue bounds, cancellation, and concurrent operations are covered by tests.
Builds on the target OSes are confirmed in CI. On 2026-11-04 the user separately
approved integration of the exact pinned candidate and reviewed lifecycle repairs
after P09, with Linux/Windows GitHub CI. The user also made controlled blockade
resilience mandatory and conditionally approved a bounded public smoke; exact
peer endpoints still require agreement before any contact. Record decisions and
limits in [the permission record](../v1-focus-implemented-sections.md#2026-11-04-permission-decisions-and-remaining-gate).
Owned fixtures are not public interoperability proof. This is not permission for
local execution, TUN/root/routes or a bypass of any subsequent tool refusal.

### P08. Implement the libp2p signaling transport

Dependencies: P03, P04, P06.

Amino bootstrap, discovery and relay reservation, slot renewal,
failure handling, a cache of available peers. Do not treat the infrastructure as
unlimited. Bounded framing of QUIC datagrams over the stream with length checks,
backpressure, re-opening on demand, and bounded retry/backoff.

First-version libp2p is strict signaling only; it carries no application data.

Acceptance: deterministic checks against an owned test relay cover
limits, reservation expiry, partial read/write, malformed frames, and reconnect.
A separate smoke scenario checks the public infrastructure, but its transient
failure is not masked as a defect of the deterministic test.

### P09. Implement Mainline discovery and address records

Dependencies: P06 and D1 for native address records. Custom-address integration
requires its corresponding accepted adapters. Finish current native/libp2p address
acceptance before P07; do not introduce a circular prerequisite. The Yggdrasil
address is key-derived, not a new Mainline record requirement.

Publish and refresh signed records, resolve addresses, serialize applicable addresses,
and enforce the record budget and IP publication policy. The key-derived Yggdrasil
path is delivered separately in P07 for v1 after current P09 acceptance.
Acceptance: round-trip of addresses and signatures, the size limit, stale records,
a wrong key, absence of the DHT, and the mode without publishing the home IP are verified.
Do not promise anonymity: the IP may be visible to other layers and to communication peers.

### P10. Implement first-version path selection and recovery

Dependencies: accepted P07, applicable P06/P08, and accepted P09. Existing #214
starts only after P09 and P07 acceptance; #215 owns composed recovery checks.

V1 data prioritizes direct QUIC. In `signal`, Yggdrasil and libp2p carry negotiation
only; in `standby`, Yggdrasil may carry authenticated payload when the native path
is unavailable. Libp2p never carries application data. An available Yggdrasil route
is selected explicitly by policy, not enabled as relay data or an implicit route.
Existing unsupported standby behavior remains rejected until implemented and
accepted. Scope restoration does not silently change schemas or defaults.
Path observation, keepalive, channel reactivation and bounded retries use mechanisms
confirmed by P03.

Acceptance: both `signal` and `standby` cover native/Yggdrasil/signaling path
availability, network changes, loss and bounded recovery/re-punching. Confirm
exact-key authentication, applicable data-path prohibitions, no cyclic switching,
and no unbounded state growth. P07 must be accepted before this policy can be
verified as a complete v1 path matrix.

### P11. Implement the Server

Dependencies: P05 and P06 for the accepted D1 direct-only slice; accepted P07/P10
for complete v1 networking and recovery. Preserve D1 acceptance and its direct-only
startup contract; it is a foundation, not complete v1 acceptance.

Config, allowlist, a fixed target, stream servicing, and a clean stop.
For the first version the target is restricted to loopback; do not add opening other
addresses without a separate requirement. Access is checked before connecting to the target.
Limit the number of connections and streams and the greeting/connection timeouts.
Acceptance: allow and deny, empty/invalid allowlist, unreachable target,
a slow client, limit exhaustion, and shutdown are covered by tests.

### P12. Implement the Client

Dependencies: P05 and P06 for the accepted D1 direct-only slice; accepted P07/P10
for complete v1 networking and recovery. Preserve D1 acceptance and its direct-only
startup contract; it is a foundation, not complete v1 acceptance.

Config, a local loopback listener, verification of the server key, connection
reuse, and creating a new connection after one closes. Connection-establishment
coordination does not hold a lock across `.await`. Local connections
and recovery waiting have bounded queues and deadlines.
Acceptance: parallel connections, server failure, wrong key, busy port,
cancellation, recovery for new streams, and shutdown are covered by tests.


<!-- original lines 399-423 of development.md -->

### P14. Verify resources, complexity, and performance

Dependencies: P13.

Check hot-path complexity, allocations per packet/stream, copying,
queue bounds, idle CPU, absence of busy-loops, FFI shutdown,
and resource release after cancellation. Agree on target budgets before measuring.
Run load and long-duration measurements only with explicit permission,
in CI/on a testbed; the existence of this task does not authorize load on the local machine.

Acceptance: reproducible measurements with the environment described, no leaks
and no unbounded queues; optimizations preserve the verified contracts.
Do not claim optimal complexity or lock-freedom without justification.

### P15. Complete SDK and operations documentation

Dependencies: P11, P12, P13.

Describe the public SDK, ktav 0.8.* configs, key creation and the allowlist,
Server/Client startup, path modes, address disclosure, errors, and recovery.
Record the OS, NAT, relay, and FFI limitations, as well as the checks actually
performed. Config examples are exercised in parser tests.
Acceptance: a new user can go from keys to a TCP connection following the
instructions; the documentation promises no unverified properties.


<!-- original lines 444-555 of development.md -->

### 6.1. Current evidence and immediate priority

> Historical record (2026-10-29 to 2026-11-04) of the D1 delivery. D1 and stages
> P01–P12, P14 and P15 are accepted since then. The current distance to v1, the
> active leaves and the remaining order are kept in
> [v1-focus.md](../../v1-focus.md), not in this section or in section 6.2.

P03's strict payload gate, controlled NAT recovery and production dependency delivery,
and P06's authenticated native forwarding are accepted; they are not current research
blockers. P08 has accepted Carrier, role-guard and owned-relay foundations at `740964d`
(Linux/Windows CI `40447870611`). Discovery, candidate handoff, SDK caller and
source-only contracts are accepted separately; finite real-carrier bootstrap
#203 is accepted at `56303d351233486337bcef393663c00a3a17586b` (feature CI
41252896400,
upstream postdelivery CI
[41253787814](https://github.com/PHPCraftdream/shaar-stack/actions/runs/41253787814),
Linux/Windows). This does not complete P08: public smoke #204 remains fresh-human-
approval gated, and native gain/loss, re-punch and reconnect remain deferred to
#215/#218. Direct-only Server and Client sources were merged into `develop` at
`63e2f90`; this does not complete D1 acceptance.

As of 2026-10-29, candidate `89a8881` passed full CI `40773760958` and focused CI
`40773843667` attempt 2 on Linux and Windows. The focused lane exercised real processes,
exact forwarding, successive streams, client half-close, empty-allowlist and wrong-pin
rejection, and child/worker cleanup regressions. Candidate `ebd8040` passed full CI
`40783014028` and focused CI `40783155770` on both platforms; it adds eight concurrently
held target streams and exact forwarding after forced Client termination and restart.
This forced Client restart is not graceful shutdown, Server restart or survival of
existing streams. Candidate `e13088d`, delivered to remote `develop`, passed full CI
`40788893903` and focused CI `40789008760` on both platforms; it adds startup validation,
busy-listener and unavailable-target recovery scenarios. The target recovery fixture
releases and rebinds a port, so that interval remains a race.

Candidate `ef0ae60` passed full CI `40796922678` and focused CI `40797022573` on both
platforms and is integrated locally. Its process test sends SIGINT on Unix or targeted
Ctrl-Break on Windows after the target observes an active stream, then checks successful
Server exit, target closure and UDP rebind. This does not independently prove a joined
production worker or exercise Windows Ctrl-C.

Combined candidate `341e14b` was delivered to remote `develop` after full CI
`40807624299`, focused CI `40807774299`, and post-integration CI `40813234362` passed
on Linux and Windows. The focused
logs show graceful Server restart, Client shutdown during an observed native UDP dial,
and joined shutdown of an accepted production Server worker. The UDP packet is not
decoded; it is not a signaling-only frame oracle. Windows Ctrl-C itself was not tested:
the process test uses targeted Ctrl-Break. The target recovery port race remains, and
these results alone do not establish all D1 acceptance criteria.

Candidate `3b3976d` additionally passed full feature CI `40855394533` on Linux and
Windows and was delivered to upstream `develop`. Both logs show
`ready_session_waits_for_server_worker_capacity ... ok`. It feeds two already
authenticated SDK sessions to the same Server loop through a private session source:
the second ready session is not consumed while the first worker holds capacity,
then forwards exact target bytes after release. This proves the Server loop's
admission boundary, not receipt or queuing of a second transport Initial. SDK tests
separately cover 16-stream capacity and copy-loop backpressure. No new public SDK
API or dependency was added; Windows Ctrl-C and the target port race limits remain.

The next usable milestone is **D1: direct-only Server and Client**. Its prerequisites
are accepted P04/P05/P06, not completion of P07/P08/P09/P10. This is an incremental
subset of P11/P12/P13, not a new fallback mode or completion of the full first version.

D1 uses the existing identity, ktav 0.8.* configuration and native SDK. The caller
provides the server's exact public key and numeric native endpoint through the
existing validated configuration surface. Inspect that surface before implementation;
if it cannot express the input, make only the minimal documented schema change with
parser regressions. Do not add a second configuration format, SDK configuration
loading, public transport traits, automatic discovery or unrelated CLI switches.

D1 acceptance, executed in GitHub CI on Linux and Windows:

- Actual Server and Client programs start from validated configs and forward exact
  TCP bytes through authenticated direct QUIC to one fixed loopback target.
- Wrong server key, denied/empty client allowlist and invalid configs fail closed;
  unauthorized clients produce zero target TCP connections. Validation precedes
  network startup, and diagnostics never expose private keys.
- Concurrent local streams have bounded admission/backpressure and preserve half-close.
  Busy ports, unavailable targets and cancelled setup have explicit outcomes.
- New local connections can recover after a server/session restart within bounded
  attempts/deadlines; existing TCP streams are not promised transparent reconnection.
- Stop closes admission, cancels and joins owned workers, closes the SDK endpoint,
  and permits immediate socket reuse. CI supervises real child processes with bounded
  waits and cleanup; no local build, test or smoke execution is authorized.
- No n0, DHT, libp2p, Yggdrasil, TUN, root, routes or router configuration is required.

Implement the Server runtime and Client runtime as distinct reviewed leaves, then
verify the composed real-process path. Independent source work may run in isolated
in-repository worktrees with configured smart/worker; compilation and execution remain
GitHub CI only. Freeze new P08/Amino/discovery work until D1 is delivered and its
bounded process acceptance is complete. Preserve existing P08 code and evidence;
fix concrete failures affecting current CI, but do not expand that work into new
capabilities or proof frameworks.

### 6.2. Remaining stages

Delivery path: accepted P04/P05/P06 and D1 → finish existing P09 acceptance
(#253, final combined #267 graph obligations, #212/#213) → permission #224 and
P07 (#33/#34) → P10 (#214/#215) → Server/Client integration and P13 (#218).
Task #212 depends technically on accepted P06/D1, not on P07 or Amino. Complete
current #213 against its applicable accepted libp2p adapter without making it wait
for a Yggdrasil address that is derived from the key. No P07 work starts in parallel
with P09. P10, P13 and P16 explicitly require accepted P07; P07 cannot be silently
removed again to obtain a native-only green.

The [P08 frame-acceptance plan](../p08-carrier-frame-acceptance.md) retains finite
#203 bootstrap and separately gated public smoke #204 at P13. It is not permission
for public Yggdrasil traffic. Strict signaling-only remains invariant: libp2p never
becomes an application-data backup path. The restored P07 requires the pinned
external Rust core and resolved lifecycle/ownership findings; no child executable,
IPC API, privilege-free runtime proof or joined shutdown is assumed accepted.
Human source-integration and exact public-target/budget permissions remain open.


<!-- original lines 608-627 of development.md -->

The immediate outcome is runnable direct-only Server and Client in `develop`, not
additional feature branches or another general research phase. This is the first-
version foundation, not the entire v1. The 2026-11-04 decision restores Yggdrasil
and supersedes the 2026-10-31 deferral. Preserve the historical D1 sequence below;
the current remaining order is P09 → gated P07 → P10 → complete v1 acceptance:

1. **Deliver the existing D1 implementation.** The direct-only Server and Client
   sources, project license metadata, both direct dependency edges and DNS graph
   baseline have been integrated into `develop`. The full Linux/Windows CI for
   `89a8881` passed; this is source delivery, not completed process acceptance.
   Continue to fix observed CI failures and concrete product correctness or security
   blockers without making P08 a prerequisite for the direct slice.
2. **Complete the finite D1 process acceptance in section 6.1.** Exercise real
   binaries, provisioned keys/configs, authorized exact-byte forwarding, denied and
   wrong-key attempts with zero target connections, concurrent streams, half-close,
   new streams after reconnect, shutdown and socket reuse. Include the specified
   startup/error cases and bounded child cleanup. Record each result and any gap.
   Source integration and accepted D1 are separate milestones; do not close D1
   acceptance merely because the source or component tests were integrated. A new
   proof mechanism is justified only by a specific unmet case in this list.

<!-- original lines 634-651 of development.md -->

4. **Deliver first-version networking extensions.** After D1 acceptance and
   consolidation/review, finish existing P09 (#253, final combined normal graph,
   #212/#213). Then complete permission-gated P07 (#224/#33/#34), including safe
   Rust integration, joined lifecycle and authorized interoperability, before P10
   (#214/#215). Complete strict libp2p signaling and the native/Yggdrasil two-mode
   P13 fault matrix (#218). Do not open P07 or another direction in parallel while
   P09 is unfinished. A local demonstration or public-network run still requires
   separate permission; scope restoration is not implicit authorization.

Keep the already requested license work bounded: finish and validate the current
license gate, report actual policy findings, and retain the distinction between
SPDX acceptance, notice evidence and distribution obligations. Do not start further
notice-generator features or redesign the whole CI while D1 is undelivered. Finish
or diagnose existing CI runs; a failure must be fixed, not hidden by another green
branch or postponed as an unrelated backlog item. Broader dynamic test-inventory
migration follows validation of the current implementation and D1 delivery, except
where a concrete existing failure requires it sooner.


