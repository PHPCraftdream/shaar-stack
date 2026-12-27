# QUIC 1.7: how the patches of iroh and noq move from 1.3.0 to 1.7.0

Design of 2026-12-25 from a reading of both source trees; nothing here was compiled when it was
written. Functions are named, not lines: the lines move with every patch. The recipes live in
`.github/scripts/backend` (`policy/`, `runtime.py`, `limits/`) and `.github/probes/iroh-paths/gate`.

## 1. Payload scheduling (`policy/payload.py`, noq-proto)

**Rule that must hold:** application payload (STREAM, DATAGRAM) leaves only on a path that the
application filter allows. Control frames, acknowledgements and probes keep using every path.

**What changed upstream.** `scheduling_info` now has `can_send_data` (connection IDs, not abandoned,
handshaking or validated) and `status_allows_data` (handshaking, Available, or Backup without a
validated Available path). `space_will_send` sends `space_specific` data whatever the status is, and
that now includes a stream pinned to a path (`set_affinity`; iroh does not call it). `can_send_1rtt`
splits pinned data from the rest. The DATAGRAM writer needs both flags, the STREAM writer only
`can_send_data` and passes `status_allows_data` on as `include_affinity_any`.

**Ways out for payload:** a stream of any affinity, a pinned stream, a DATAGRAM, a retransmission (it
keeps its affinity and uses the same writer), 0-RTT, 0.5-RTT and the resend after a refused 0-RTT (the
handshake must not bypass the filter). Loss probes, MTU probes, path challenges and
CONNECTION_CLOSE carry no stream payload and stay unfiltered, as on 1.3.

**Design,** with no change of `spaces.rs`; without a filter it is exactly the upstream behavior:

1. `PathSchedulingInfo` gets `application_path` (the filter allows the network path) and
   `may_send_application_data`: `can_send_data`, `application_path`, and (handshaking, or Available, or
   no other path that is validated, Available, has connection IDs, is not abandoned and is allowed).
2. `can_send_1rtt`: both results are false on a path that the filter refuses.
3. The last branch of `space_will_send` keeps the upstream expression and adds: space Data,
   `may_send_application_data`, and payload that is not pinned is waiting. Do not use
   `can_send.other` for that: it also means control frames, and the loop would build empty packets.
4. The DATAGRAM writer needs `may_send_application_data`. The STREAM writer needs `can_send_data` and
   `application_path`, with `include_affinity_any = may_send_application_data`.
5. A stream pinned to a refused or dead path stays queued; it never spills to another path.

**Tests.** The eight cases of `payload_policy.rs` and two of `payload_policy_resources.rs` carry over.
`payload_policy_bounds.rs` and the three datagram budget cases of the resources file assert our old
units and go: 1.7 charges `memory_used` itself. Missing: a pinned stream on a refused Available path
(no STREAM, also after a loss, and a PING still flows); a pinned stream on an allowed Backup beside an
allowed Available; two allowed paths (other data avoids the Backup); a refused Available beside an
allowed Backup with STREAM only and with DATAGRAM only, without a busy loop; a refusal with MTU
discovery on; a path that migrates to a refused address; a filter that changes on a refused path.

## 2. Ingress budget (`runtime.py`, `limits/ingress_budget.rs`, noq)

**Still needed in full.** The channels between the endpoint and the connection drivers are unbounded in
1.7. The patch bounds them to 256 datagrams per connection and 8 MiB per endpoint; a lease lives
until the driver has processed the event. No limit of the SDK covers that queue.

**New problem.** 1.7 copies a whole received batch into one `BytesMut` and splits it. A slice reports
its own length as capacity but keeps the whole block alive, so one small packet could pin tens of KiB.

**Design:** one exact allocation for each received datagram group, as on 1.3: drop the batch buffer and
its copy, walk the metadata together with the receive buffers, copy `buf[..meta.len]`, reserve its
capacity or skip it. The module of the budget does not change. Trap: never skip a refused group while
a shared buffer is still being split, or the next groups are read at wrong offsets.

**Tests missing today as well:** a stalled driver under a flood stays inside both bounds and recovers; a
refused group in the middle does not damage the next one; a group of coalesced packets is charged
once; a queued slice is backed by its own allocation only.

## 3. What else changes

1. Goes, because upstream has it: the memory limits of `limits/proto_memory.py`, `datagrams()`,
   `spaces()` and the hunk about a CONNECTION_CLOSE before validation. Stays: `endpoint_capacity`, the
   CID event, path retention, the native path bridge, listener limits, the connection limit, the joined
   shutdown, local abort, the packet gate.
2. Known broken anchor: `forwarder()` in iroh; `send_fairness` is deprecated and has a new body.
3. Helps: idle and close timers are extended by at most 60 s; the end of a key update is tracked per path;
   direct addresses are refreshed at once after a network change when there is no relay.
4. To watch: pacing before the first round-trip sample may burst up to the congestion window (time to
   first byte and loss on the phone); the clock of iroh follows the clock of tokio, so tests with paused
   time and real endpoints can see idle timers expire at once; the UDP socket code changed on Windows
   and Android and was not compared.

## 4. Order

The recipes and their tests (four lanes: payload, runtime, iroh, DNS), then one commit that moves the
manifests, the lock, the digests, the notices and the guards, then full CI, the backend gate, the
controlled network and a series on the phone with both ends on 1.7.

## 5. State on 2026-12-25 and what is open

Done, not compiled: the four recipe lanes (the backend recipe applies to the real 1.7.0 archives), the
manifests, the preparation of the sources, the simple version and digest moves of the guards, five tests
that build their session before the clock is paused. simple-dns moves to 0.13.1 with `parse_exact`
ported, n0-dns-resolver to 0.1.2, so that one simple-dns stays. Archives of all twelve crates are
verified and older than seven days (table in the commit history of this file's branch).

Open, in this order:

1. The lock files: `cargo update -p n0-dns-resolver --precise 0.1.2` for the probe manifest, then the
   sources prepared afresh, then the same for the root; every new entry is checked against the
   quarantine. The lint lock of the scratch tools follows.
2. The compiler: `lint-backend.sh` for the recipe, then clippy of the workspace.
3. The digests that depend on the result: the text `PENDING_` marks each one (prepared trees and manifests
   of iroh, noq and noq-proto, the backend recipe, both lock files, `protocol_close.sh`).
4. The comparison of the dependency graph with its control (`.github/probes/native-graph`): the control
   stays on 1.3.0 and can no longer be prepared from the archives of the candidate. It needs its own
   1.3.0 archives, its iroh-dns recipe taken from a pinned revision, and a third reviewed set (U3) written
   from the receipts of a CI `resolve` and `verify` on both systems. If the owner replaces this proof by a
   short list (open question 6 of the audit), this step is not needed.
5. Licence notices and the inventory (`docs/legal`), generated.
6. Full CI, the backend gate, the controlled network, a phone series with both ends on 1.7.

## 6. First full CI run (51768963183, `92217f84`)

The first run of the tests on 1.7.0. Of the `shaar` library, 2755 tests passed on Windows and 2 failed.

1. **A refused connection could block a place for seconds.** The two failed tests refuse a connection and
   then expect the next one to be accepted; the accept ended with a deadline instead (the idle timeout
   of 5 s on the native endpoint, the handshake deadline of 10 s over Yggdrasil). The
   first flight of our Client has two datagrams, because the hybrid key does not fit into one. The
   pacing of 1.3.0 held the second back for about 30 ms, and by then the refusal had arrived; 1.7.0
   sends both at once (section 3, point 4). A second datagram that reaches the Server after the
   refusal looks like a new attempt, can never complete, and holds a place until the deadline.
   This cause is derived from the two sources of the pacing and from the code of the refusal; the test
   `the_late_half_of_a_refused_first_flight_takes_no_place` delivers the two halves by hand and is its
   proof once it has run. Nothing in 1.3.0 excludes the same order, it is only rare there.
   Repair: the patched iroh names an attempt (`Incoming::attempt_id`), and the native and Yggdrasil
   accept loops remember the last 64 answers without a place and repeat them. The accept of a hit pair
   (`admission/hit`) needs none: its endpoint accepts once and is closed after any error.
2. **Tests of the engine, not the product:** the receive buffer now follows the configured payload size
   and a poll needs a started work cycle (four ingress tests); the tests of noq-proto have no standard
   prelude any more (path retention); aligning the lock of an existing application needs more rounds.
3. **Expected:** the graph comparison with its 1.3.0 control (section 5, point 4).

## 7. State on 2026-12-27

Steps 1 to 5 of section 5 are done: the branch holds the upstream main with the fourth train, the source
pins come from a fresh preparation, the reviews of the RustSec entries name the 1.7.0 forks, and full CI
run 52054575950 was green on Ubuntu and Windows (`4b4483fe`).

**Found by the phone series, not by CI:** the debug Server built from that commit died at start on
Windows with a main thread stack overflow: about 1.01 MiB of nested command line frames against the
1 MiB that Windows gives a main thread; 1.25 MiB was enough. The executables now reserve 8 MiB
(`build.rs` of `shaar-server` and `shaar-client`, read back by `tests/stack.rs`). Not covered: a program
that embeds the SDK and serves on its own main thread, and release builds.

The first full run after that repair (52076108184) stopped in the planning job: the two `stack`
binaries were not reachable from any source of the CI ownership check. Their build scripts are now
listed there.

**Phone series, both ends on 1.7** (2026-12-27, Server on the computer, Client on the phone on
mobile data, debug builds of `2cfc32bc`; the later commits change tests, CI maps and documents only):
six runs, five valid, all five passed. Lookup 3153, 3314, 2703, 4469 and 3915 ms (median 3314 ms; the
series of the fourth train on 1.3.0 had 3259 ms), every exchange exact, every valid run ended on the
direct path. One pair, not a rate. Two observations:

1. Run 3 is void. The computer lost its network (both Yggdrasil peers of the Server went down in one
   millisecond, those of the Client stayed up). The Client lost the direct link and ended for lack of a path.
2. In one valid run the Client's close of the direct connection did not reach the Server, which learned
   of the end by its idle timeout and reported the native session as failed; the Client had every echo.
   The drop of a punched session detaches its socket before the close frame has left. That order is
   older than this move; whether 1.7 loses the frame more often is not established. Not repaired here.

## 8. Merged on 2026-12-27

Upstream `main` is `5a25d8ff` (full CI run 52104074491, Ubuntu and Windows green).

1. Two more full runs failed on the way, for CI reasons (the header order of the four stack files) and
   for a test that expected a real disk read inside the 250 ms warm cache bound (run 52090286511).
2. Controlled network on `5a25d8ff`: base, nat, shifted, chain and peer passed (52112363616,
   52112369538, 52112391112, 52112396382, 52112400725). Faults, punch and mapped failed (52112375663,
   52112380688, 52112385441), each with the same problems as on `e7c41d26`, the main before this move
   (52114359689, 52114365010, 52114370122). They are not from this move. Faults and mapped were
   repaired the same day; punch is open (section 13 of `docs/verification/scenarios.md`).
3. Resource budget on `5a25d8ff` (52112405974): every limit met; composed peak memory 29.3 MiB
   (Server) and 31.2 MiB (Client).
4. Test names against the run of the fourth train (52037259769): 183 added, 26 gone on both systems.
   Nine moved or were replaced (the pure cases of the pending set, the first packet cases, the Retry
   token case, now `retry_token_state_stays_inside_the_initial_budget`); fifteen left with the memory
   limits that 1.7 has itself; two are changes of engine tests, one of them our deterministic variant
   `open_path_validation_fails_server_side_key_discard_first`, which the move dropped.
5. Phone series: the first exchange started about as early as on 1.3.0 (median 5.0 s and 4.9 s after
   the launch), but went over the direct path first in one run of five, against three of five. Five
   runs of one pair do not decide this. In two of the five the birthday trial was skipped because less
   than its minimum was left of the round (883 and 862 ms), and came 8 s later; such skips also occur
   in the series on 1.3.0.
6. New in the Client's output on Android, once per process: a panic message `android context was not
   initialized`. Read from the sources: netdev 0.48 still catches it, but no longer silences it as 0.45
   did. The lookup of the context gives nothing in both versions.
