# V1 focus archive: the public live smoke contract (D2, scenarios E3)

Moved verbatim from [v1 focus](../../../v1-focus.md) on 2026-12-08, when the plan was trimmed to what is live (source lines: 120-476 of the file as of 2026-12-08). Nothing was reworded and item numbers are unchanged; only relative links were adjusted to this folder.

## Public live smoke contract (D2, scenarios E3, task #12): relay-optional, first run executed

Status: **one bounded live smoke executed (fork run 43629141158): the public Mainline
bootstrap nodes and both Yggdrasil peers worked, while the pinned public libp2p
bootstrap used as the signaling relay accepted TCP but gave no reservation, so the
Server never became ready.** The second bounded live smoke (relay-less, fork run
43671098240 on source 289bb1f, contract SHA-256 32671262002e...7134aa) passed: see
"Second run" below. The user's 2026-11-04 and 2026-11-09 decisions authorize
a smoke in principle, and the 2026-11-14 decision authorizes execution through this
default-off contract. The contract is now relay-optional (`libp2p_relay: null`,
approval recorded 2026-11-14); the next run is relay-less. A pass is a bounded
live-network observation, not acceptance of the end-to-end claim. The
machine-readable form is `.github/probes/public-smoke/contract.json`; the recorded
approval binds its exact bytes through the SHA-256 given at dispatch.

**Scenario steps advanced:** 1–3 (signed record in the public Mainline DHT, key-only
Client resolves), 5 (Yggdrasil standby over public peers) and 6 (allowlist check and
one fixed-target request/reply). With `libp2p_relay: null` the composed products start
without any signaling relay fields (leaf L0): the Server publishes through the DHT
record and the Yggdrasil bridge, the Client dials direct candidates and falls back to
Yggdrasil. With a relay pinned, step 4 is covered only on the Server side: the
composed Server must reserve a slot on a libp2p relay to start at all.

**Acceptance (one observable criterion):** in one dispatch, the normal CI-built
`shaar-server` on runner A and `shaar-client` on runner B (two separate GitHub-hosted
Ubuntu runners, so the path is genuinely over the Internet) complete exactly one
request/reply of fixed APP bytes in `standby` mode with a Client configured with the
Server key only, within every budget below. Anything else is a fail, reported as is.
From the third run on (2026-11-15, owner decision "the live smoke additionally attempts a direct
path within its contract and records the observed route either way") the same run also records
whether the coordinated punch produced a direct Native path; that observation never decides
the pass.

**Non-goals:** no `signal`-mode live run (its outcome depends on NAT behaviour between
two cloud NATs, which P13 already covers in a controlled network; the standby run only
observes whether a punch happens to succeed), no load or efficiency measurement, no scanning, no Windows run, no real devices, no release or
legal claim, no retry or rerun, no product change.

### Exact targets

| Network | Target | Operator and why using it is lawful |
|---|---|---|
| Mainline DHT | `dht.libtorrent.org:25401` | Default of libtorrent's documented `dht_bootstrap_nodes` setting; run by the libtorrent project for exactly this purpose (libtorrent blog, 2016-09 "DHT bootstrap node"). |
| Mainline DHT | `router.bittorrent.com:6881` | BitTorrent, Inc. router named in BEP 5 and listed as a bootstrap node in the libtorrent settings reference. |
| Yggdrasil | `tcp://ygg-pa.incognet.io:8883` | IncogNET, Allentown PA. Listed by its operator in the official `yggdrasil-network/public-peers` repository (`north-america/united-states.md`). |
| Yggdrasil | `tcp://mo.us.ygg.triplebit.org:9000` | Triplebit, Kansas City MO. Same list and same basis. |
| libp2p relay | **none** (`libp2p_relay: null`) | The contract is valid and ready without a relay; see the relay-optional paragraph below. |

Honest limits of the legal basis: the public-peers list states no formal terms of use
and no uptime guarantee; its purpose is that anyone may peer with the listed nodes
and its README advises two or three peers. The DHT bootstrap hosts publish no terms
either; they are documented default entry points. The two bootstrap hostnames are
resolved once by the harness (the product accepts only numeric IPv4); every address
must be globally routable or the run aborts before any contact. Beyond the bootstrap
hosts, joining the DHT means exchanging UDP packets with arbitrary volunteer nodes and
asking about 8 of them to store one signed record of at most 1000 bytes; this is
inherent in the protocol and is bounded only by the byte caps below. The record
contains the runner's own interface addresses (the products do not filter private
ones), which are ephemeral.

**Relay optional (2026-11-14):** the first smoke showed exactly why the relay was the
blocker: a public libp2p bootstrap accepts TCP without granting third-party
reservations. Since leaf L0 the composed Server and Client start with **no**
`network.signaling.relay*` fields: the Server skips reservation entirely and serves
through the DHT record and the Yggdrasil bridge; the Client constructs its dialer
without a relay lease and falls back to Yggdrasil. With `libp2p_relay: null` the
contract validates, the ready check reports no blocker, the rendered Server and
Client network sections contain no relay lines, the meter's allowed-address set and
caps cover only Mainline and Yggdrasil, and no relay connection is required or
asserted; the evidence states plainly that no relay was used. A relay may still be
pinned later; it then needs an operator whose published terms permit the use, and
the behavior is exactly as before (one reservation by the Server). The Client's
owned silent loopback relay is used only when a relay is pinned; without one the
Client config carries no relay fields at all.

**Second run, relay-less (2026-11-15, fork run 43671098240, source 289bb1f0d02e, contract
SHA-256 32671262002e0deed31915942c4863a4e8c099a9ceae27a64d4704b57a7134aa):** the
plan, build, Server (runner A) and Client (runner B) jobs all passed, with the products
started without any relay field. Observed by the harness: the Client, configured with the
server key only (`server_address=none`), completed one exact application exchange (43 byte
request, 43 byte reply, content match, first byte and total 0.87 s) through the Server's
fixed target; the Server accepted one connection and the target saw the request; each
role held two Yggdrasil connections to the contract's public peers and no connection to any
unlisted address or relay. Metered per job against the caps: NIC 201,674 B (Server) and
70,820 B (Client) of 5 MiB, Yggdrasil TCP 25,741 B and 18,085 B of 3 MiB, DHT UDP 175,933 B
and 52,735 B of 1.5 MiB, zero violations. Both products exited with code 0 and the Server
stayed alive until the stop. **What this does not prove:** the route is Yggdrasil standby
inferred by exclusion (Native is blocked by construction on the cloud NAT runner, no relay
is configured) and was not directly observed; the harness cannot observe whether the Client
resolved the DHT record (the products log nothing about it; it is inferred only from the
exchange succeeding by key alone); no direct path, no hole punching and no NAT traversal were
exercised; one run on two GitHub-hosted runners is not acceptance of the end-to-end claim,
and real devices were not involved. The evidence artifacts are `public-smoke-server-evidence`
and `public-smoke-client-evidence` of that run.

**Third run, direct-path attempt (2026-11-15, fork run 43751396899, source 5d43914197e8, contract
SHA-256 ba8a28f77f06a85200569051d58f29d3b7f2adf18ec7c1886b737a1c42c5acf3):** the plan, build, Server
(runner A) and Client (runner B) jobs passed. The Client, configured with the server key only,
completed one exact application exchange (43 byte request and reply, first byte and total 0.88 s)
through the Server's fixed target over Yggdrasil standby: each role logged one `ygg-standby` route
and session line, held two Yggdrasil connections and no relay or unlisted connection, and both
products exited with code 0. Metered per job: NIC 316,420 B (Client) and 351,922 B (Server) of
5 MiB, DHT UDP 282,512 B and 317,044 B of 1.5 MiB, zero violations. **Direct-path observation: none,
and no punch exchange took place.** The Client printed six punch attempts, every one with
`candidates=0` (it knew no public address of its own), four of them lasting 0 ms; the Server
printed no punch line (an Offer without candidates starts no probe burst). The cause of the 0 ms
attempts is **not established**: the trace carries no end reason. Hypotheses from the code, none
observed: the 3 s attempt deadline was already spent by the DHT lookup before the punch phase began
(`started >= deadline`), or the control datagram path refused or closed the send. The first
reflexive vote also arrives seconds after start, so early attempts offered no candidate. The next
step is an end-reason token on the punch trace (task NAT-L4e), so that the next live run can tell
these apart. None of this says anything about the cloud NAT: no cloud-NAT punch has been tried
yet. What this does not prove: any direct path,
any hole punching or NAT traversal on a public network, or acceptance of the end-to-end claim.

**Fourth to sixth dispatches, traced binary (2026-11-15, upstream runs 43760623868, 43762751996 and
43772367278, sources `a2abd4a` and `745076f`, same contract digest):** the first two ended before
any exchange because GitHub started a role job after its window had closed (the Server in the
first, both roles in the second, 1 s to 6 min after the shared origin that then carried a 90 s
margin); the late role refused before any public contact and no evidence was written in the second
run. The window origin margin was then widened to 600 s for the idle wait only. The third
(`745076f`) passed: the Client, configured with the server key only, completed one exact exchange
(43 byte request and reply, 6.67 s) through the Server's fixed target over Yggdrasil standby,
both roles logged one `ygg-standby` route and session line, two Yggdrasil connections each, no
relay, zero violations. **Direct-path observation: none, and still no punch exchange.** What the
traces now establish: the Client printed eight punch attempts, every one with `candidates=0`
(`deadline` 2, `no-answer` 6); the Server received eighteen Offers, every one with no candidates,
and answered none; the reflexive watcher of each role never produced an observation, all windows
`skipped` (Client 7, Server 4), so neither side learned a public address in about 33 and 39
seconds. The cloud NAT was therefore never attempted: a punch with nothing to offer cannot start.
The first dispatch's Client alone showed the same (four of four windows skipped). The Client's
windows after the first ended within 0.4 s each, the Server's took roughly 3 to 9 s, so the
skips are not all the 10 s bound. **Not established:** why every window is skipped (lookup error,
no network answer or the 10 s bound; the line did not say). The next leaf step reads
`info().public_address()` even when the window's own lookup did not complete, because the pinned
crate sets that address on any finished query that collected a vote, and adds the lookup and info
tokens to the window line so the following smoke can tell the causes apart.

**Seventh dispatch, window tokens (2026-11-16, upstream run 43776379518, source `6cd0bcf`, same
contract digest):** passed over Yggdrasil standby again (one exact exchange, 43 bytes each way in
6.75 s, zero violations, no direct path, no punch exchange). The window tokens named the cause of
the empty windows. Client: the first window `lookup=incomplete`, the five after it
`lookup=failed:RpcLimit`; Server: `incomplete`, one `failed:DeadlineExceeded`, then
`failed:RpcLimit` four times; `info=none` in every window of both roles, so no public address was
ever held and the read added nothing. The Client printed seven punch attempts and the Server
received twelve Offers, none with candidates. **Observed:** the owned DHT actor refuses the
reflexive lookup with `RpcLimit` on the live network. **Hypothesis, from the pinned source and not
yet proven on the network:** the owned profile caps in-flight RPCs at 16 per operation (128
aggregate) while an iterative query round visits up to `MAX_BUCKET_SIZE_K` = 20 closest candidates
at once, so once the routing table holds a full bucket the 17th visit fails the whole operation;
the namespace and loopback fixtures hold only a handful of DHT nodes and never reached it. If it
holds, every owned operation (record publication, record resolution, the reflexive lookup) fails
on the live Mainline DHT, which fits `resolve=timeout` in every live smoke so far, and the smokes
passed on the Yggdrasil fallback alone. Leaf DHT-L1 caps a round at the operation's remaining
room (the caps themselves unchanged) in the two visit loops of the owned patch, with a query-level
and an actor-level regression test; the next live smoke is the check.

**Eighth dispatch, after DHT-L1 (2026-11-16, upstream run 43779762033, source `8149259`, same
contract digest):** passed over Yggdrasil standby once more (one exact exchange, 43 bytes each way
in 0.84 s, zero violations) and confirmed the leaf on the network: no `RpcLimit` in any window,
lookups end `ok` or bounded with `info=some`, and both roles learned a public address (Client
exposed at 24.0 s, Server at 35.3 s after their starts; two agreeing windows each, the second one
counted although its own lookup hit the 10 s bound, which is what the info read is for). The
route line now reads `resolve=cached` where it read `timeout` before. **First punch exchange on a
public network, and no direct path:** the Server answered two Offers with its candidate and the
Client probed it twice (`reason=probe`, about 2.1 s each, `direct=0`), but the Client had no
candidate of its own yet, so the Server had nothing to probe back and a one-sided probe cannot
open the Server's NAT. The Client's one attempt that did carry a candidate (`candidates=1`) ended
`reason=deadline` after 0 ms: its record lookup spent the 3 s attempt deadline before the punch
phase began. The observation window closed 30 s after the exchange, a few seconds after the
Client's own address was known. **Established:** the cloud NAT has still not been tried with a
coordinated punch; the limits are the 20 to 35 s each side needs to learn its address, the 3 s
attempt budget the punch phase shares with the record lookup, and the 30 s observation window.
The next step shortens the fast-start pauses and widens the observation window (see Timeline).

**Ninth dispatch, shorter fast start and a 45 s window (2026-11-16, upstream run 43784413811,
source `6a3c75b`, contract digest `6ee285ea…`):** passed over Yggdrasil standby (one exact
exchange, 43 bytes each way, zero violations). The fast start worked: the Server exposed its
public address at 9.3 s (was 35.3 s) and the Client at 19.0 s (was 24.0 s), with the window tokens
`lookup=ok info=some` and no `RpcLimit`. **The punch phase never ran:** all nine Client attempts
ended `reason=deadline` after 0 ms, five of them already carrying a candidate, and the Server
received no Offer at all. Cause, from the code and the traces together: `NativeDialer::dial`
waits for the record lookup before the punch phase, the lookup of a cold live DHT takes 6 to 10 s,
and the attempt deadline is 3 s, so every attempt ended inside the lookup (`resolve=timeout`).
The lookup of a record that is not cached is also cancelled when its waiter gives up, so the wait
cannot be lengthened to let it finish. **Established:** with the DHT working, the attempt
deadline shared with the record lookup is what keeps the cloud NAT from ever being tried. The
leaf caps the lookup wait at one second while a punch channel exists (two seconds of the attempt
stay for the Offer, the Answer and the probe burst). **Separate finding, not fixed here:** the
same cancel-on-give-up rule means the record of a Server is practically never resolved on the
live network within a 3 s attempt; the Yggdrasil standby carried every smoke, and the first byte
criterion for a cold DHT lookup holds only in the fixtures. That needs its own leaf (the lookup
must outlive its waiter and cache its answer).

**Tenth dispatch, punch phase unblocked (2026-11-16, upstream run 43788557511, source `429f9f7`,
contract digest `6ee285ea…`):** passed over Yggdrasil standby (one exact exchange, 43 bytes each
way, zero violations). **The first coordinated punch on a public network took place and found no
direct path.** The Client ran ten attempts, every one ending `reason=probe` after about 2 s, six of
them carrying its own candidate (its address was exposed at 14.6 s); the Server received ten
Offers, answered every one, and ran six probe bursts toward the Client's candidate
(`outcome=fallback reason=probe`, 0.5 s each). Both sides therefore probed each other's candidate
in the same moment with the candidate learned from the DHT, and neither QUIC handshake completed.
The candidate pairs a runner's public IP with the local port of its QUIC socket, which is right
only for a NAT that keeps the port; the traces carry no port, so whether the cloud NAT remaps
ports or filters differently is not established, and the contract records this as the observed
route either way. **Side effect found in the same run:** each attempt now waited one second for
the record lookup and then cancelled it, so the owner restarted the whole query every time; the
Client's DHT traffic rose to 1.13 MB (0.35 MB before, cap 1.5 MiB) and one reflexive window ended
`failed:CandidateLimit`. Leaf DHT-L2 stops cancelling: the attempt hands the lookup to a task of
its own, a later attempt collects the same lookup, and the owner's cancel-on-give-up contract is
unchanged.

**Thirteenth dispatch, the first run with the port and role traces (2026-11-16, upstream run 43870725952, source `8be550f`, contract digest `6ee285ea…`):** passed over Yggdrasil standby (one exact exchange, 43 bytes each way, first byte 6.66 s, zero violations). **No direct path, and this time the cause is visible in the evidence: the Server never learned its own public address.** All five of its reflexive windows were `skipped` (lookups: 3 `bounded`, 2 `incomplete`; `info=none` in every window), so it had no candidate and, by the Answer rule, answered none of the 30 Offers it received (20 of them carried a candidate). The Client ran ten attempts, every one ending `reason=no-answer` with at most one candidate offered (its own address was exposed at 22.3 s). The `punch ports` trace never appeared because no Answer was sent, so whether a cloud NAT rewrites the source port is still open. This differs from the tenth dispatch, where both sides learned an address: it is one runner's DHT observation, not a product conclusion, and by the decision of 2026-11-15 it is recorded as an observation. Cost visible in the same run: an Offer that goes unanswered holds the Client for its whole exchange window (up to 1.5 s) in every attempt; answering with an empty candidate list would end the wait at once, which is a possible later leaf, not done here.

### Native is not blocked (third run onward): the direct attempt

The first two runs ended on Yggdrasil standby because no punch existed; the route was then
established by exclusion. Since leaf L4 the relay-less products punch, so nothing blocks
Native any more and no sudo, firewall rule or namespace is used. Both runners sit behind cloud
NATs and the Server's record lists only its private addresses (`publish_address` stays off), so
a direct path exists only if the coordinated punch succeeds: an Offer and Answer over the
Yggdrasil control datagrams, then QUIC probes from both sides toward the NAT egress addresses.
The harness still refuses to start if a runner has a globally routable local address.

- **Contact beyond the targets above:** UDP between the two owned runners' NAT egress addresses
  only, inside the NIC cap; no new third-party target, no scanning. The products print counts
  only (`shaar: <role> punch candidates=<n> outcome=direct|fallback`), never addresses.
- **Timeline:** the Client keeps running `client_punch_observe_s` after the single
  exchange and stops early on a `route path=native` line; the Server stays up
  `client_punch_observe_s + 5` s after its target saw the exchange, bounded by its window end.
  The observation window was 30 s with a 25 s readiness wait and a 20 s exchange budget; after
  the live traces showed that each side needs 20 to 35 s to learn its public address (two
  DHT lookups of 6 to 10 s each), it is 45 s, with a 12 s readiness wait (took 1 to 2 s) and a
  15 s exchange budget (took 0.8 to 6.7 s): the Client now ends at most 92 s after the origin
  (20 + 12 + 15 + 45). The 120 s per-process window and every byte cap are unchanged.
- **Allowed observed paths:** `ygg-standby` (the exchange) and `native` (a punched path);
  `ygg-signal` is a violation. Evidence carries the route sequence, the punch attempt counts and
  `claims.direct_path`, a sentence written from the observed lines only.
- **Meaning of the outcomes:** a direct path is an observation of a public-network punch, an
  unpunched cloud NAT (likely: the cloud SNAT does not keep ports) is recorded as that
  observation, and neither decides v1. The acceptance of the punch is the namespace matrix
  (`scenarios.md` A5). The contract bytes of the first six dispatches had SHA-256
  `ba8a28f77f06a85200569051d58f29d3b7f2adf18ec7c1886b737a1c42c5acf3`; the amended timeline above
  has `6ee285ea56c21e252c01e4114c80582a3d12b5aa55f354b908eac0fb24be3e34`.

### Enforced budgets (per dispatch: one run, zero retries, two runners)

All numbers are the contract file's; the harness also embeds ceilings, so editing the
JSON can only tighten them. They restate the 2026-11-04 conditional bounds.

| Budget | Value | Enforcement |
|---|---|---|
| Runs | 1 per dispatch, Linux only; rerun refused (`GITHUB_RUN_ATTEMPT` must be 1) | Inline check in the plan job and in the harness |
| Product window | at most 120 s per process: Server T0 to T0+105 plus 15 s stop grace, Client T0+20 to at most T0+92 plus grace | Absolute epoch deadlines from one shared origin; SIGINT then kill of the owned PID |
| Job | 15 min step limit, 18 min job limit (the first minutes are an idle wait for the shared origin) | GitHub `timeout-minutes` |
| Yggdrasil TCP connections | at most 2 per job (4 per run) | Metered per socket; a third connection is a violation |
| Relay TCP connections | at most 2 (Server only; only when the contract pins a relay) | Metered per socket; without a relay the row stays zero and is not asserted |
| Bytes per job | NIC rx+tx at most 5 MiB (10 MiB per run); Yggdrasil TCP 3 MiB; relay TCP 256 KiB (zero without a relay); DHT/UDP (NIC minus TCP) 1.5 MiB | Metered every 500 ms; a breach kills the product |
| TCP peers | only the resolved addresses of the allowed hosts | Any other non-loopback TCP peer is a violation |
| APP payload | one exchange, 128 B request and 128 B reply (64 KiB ceiling) | The fixture accepts exactly one connection and one exact request |

Metering uses `/proc/net/dev` (all non-loopback interfaces) and `ss -tine` for sockets
owned by the product PID (inode match). It needs no privilege. It is conservative:
counters are runner-wide, so background traffic counts against the caps and the meter
can over-count but not under-count; sampling is every 500 ms, so an overshoot is at
most one interval; very short failed connection attempts can be missed (the cap on
established connections is what is enforced). UDP bytes are derived, not read per
socket. If `ss` or the counters cannot be read the run is refused (fail closed). A
violation, a meter failure or a crash is a fail: no automatic rerun.

### Dispatch (default off)

The mode lives in `sdk-lock.yml` as input `public_smoke` (default `false`) beside the
existing modes and is exclusive with them. Jobs: `public-smoke-plan` (inputs and
contract validation, harness unit tests, no network), `public-smoke-build` (normal
products with the native packet gate OFF through the existing `product-manifest`
recipe, staged as an artifact kept one day), then `public-smoke-server` and
`public-smoke-client` in parallel on separate runners. Validation order: the 40-hex
revision, attempt number, mode exclusivity and digest shape are checked inline before
the checkout; then the contract schema and ceilings, the recorded approval and the meter
availability; a pinned relay is validated when present, and `null` is a valid,
runnable value. The two roles check the product digests against
the manifest and the window origin before any contact.

The approval is recorded in the contract itself (date 2026-11-14, the user's words,
decision-log reference) and `libp2p_relay` is `null`; any later edit (for example
pinning a relay) changes the digest, which is
`sha256sum .github/probes/public-smoke/contract.json`. Then:

```text
gh workflow run "SDK lockfile preparation" --repo <repo> --ref <branch> \
  -f source_revision=<40-hex SHA of that commit> -f public_smoke=true \
  -f public_smoke_contract_sha256=<that digest>
```

Window origin: the two role jobs start independently, so the build fixes a shared origin
`t0` (build end plus 600 s) and each role waits idle until its offset from it. Two
dispatches on 2026-11-15 (runs 43760623868 and 43762751996, both on a2abd4a) failed with
no public contact from the late role: GitHub started the role jobs 1 s to 6 min after
the origin that then carried a 90 s margin. The margin and the role step and job timeouts
(15 and 18 minutes) were widened for that idle wait only; the contact windows and every
traffic, connection and time cap of the contract are unchanged.

One-command entry (leaf PUNCH-SMOKE, decision of 2026-11-15): the same dispatch as a
script that only drives the `gh` CLI. The compile and the run stay in CI; the script
runs no product and contacts no public target itself.

```text
python -I .github/probes/public-smoke/launch.py plan    --repo <repo> --ref <branch>
python -I .github/probes/public-smoke/launch.py run     --repo <repo> --ref <branch> --out <new dir>
python -I .github/probes/public-smoke/launch.py collect --repo <repo> --run <id> --sha <SHA> --out <new dir>
```

`plan` dispatches nothing: it requires the ref to sit exactly on the SHA, a green
ordinary CI run of that SHA and a contract at that SHA that is approved with one run
per dispatch and zero retries, then prints the exact dispatch inputs (the contract
digest is computed from the bytes at the SHA). `run` checks the same, refuses an
unusable `--out` before spending the single run, dispatches exactly once, makes one
lookup of the run, watches it with a 300 s interval and downloads only the two
evidence artifacts into the new directory. `collect` does the watch and download for
a run that was dispatched elsewhere. A clean pass exits 0; any other run or role
result exits 1 with the evidence still collected; a refused check exits 2; a
dispatched run whose id is not listed yet exits 3 (find the id with `gh run list`
and use `collect`). The unit tests of the script run in the ordinary CI policy suite
and in the dispatch's plan job; they use a fake `gh` and no network.

Digest of the proposal as committed here (not runnable: approval and relay are
`null`): see the delivery report; any edit of the contract changes it.

### Evidence recorded

Per role, `evidence.json` (artifact kept 14 days; never keys, seeds or configs):
revision, run id, contract digest, product digests, native gate off, public keys,
resolved bootstrap and peer addresses, runner addresses, established Yggdrasil and
relay connections with first-seen time, the metered totals against each cap, product
exit code, stderr tail (redacted if key bytes appear), and the APP result. Claim
levels:

- **Observed:** Yggdrasil peer connections, the relay connection (Server, only when
  the contract pins a relay), DHT bootstrap traffic (NIC UDP bytes; destinations are
  not readable), APP bytes and match, the target seeing exactly one valid authorized
  exchange, byte and connection totals, product exit codes.
- **Inferred, not observed:** the route (Yggdrasil standby, by exclusion) and that the
  Client resolved the DHT record. The products log nothing about either, and the
  harness has no privilege to see UDP destinations. A pass therefore proves that a
  key-only Client reached the Server end to end while Native was excluded, not that
  the DHT lookup itself was seen. Closing that gap needs a product-side status line
  or a privileged capture, both out of scope here.
- **Not claimed:** libp2p negotiation across a public relay (Server reservation
  only, and only when one is pinned), hole punching, efficiency, behaviour under a
  different NAT, Windows. A pass is a bounded live-network observation, not
  acceptance of the end-to-end claim.

Identities are disposable: seeds are derived from the run id and attempt, so they
protect nothing and are never uploaded; the allowlist admits one such client key and
the only target is a local echo fixture bound to loopback.


