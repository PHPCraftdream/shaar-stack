# P13 controlled NAT and UDP-blockade execution contract

Status: this contract is the binding bound of the privileged namespace dispatches (the decision log of [north star](north-star.md) names it). The twelve base product cases and the three cleanup controls were executed and accepted in the fork on 2026-11-12 (workflow_dispatch runs 43229756778, 43245366525 and 43262321962, phase status `pass`), and the sixteen remaining-row cases ran in six dispatches; the last change of the branch head (the fixture punch control) was not dispatched. The execution records, with their failures, are archived in [the P13 records](history/plan-records/p13.md): [execution record](history/plan-records/p13.md#execution-record-2026-11-12), [extension record](history/plan-records/p13.md#extension-execution-record-2026-11-12) and [remaining-row record](history/plan-records/p13.md#remaining-row-execution-record-2026-11-12). This is not full P13 acceptance: the open and gated rows are listed in the P13 report, `docs/verification/scenarios.md` section 10.

This is not full P13 acceptance: the open and gated rows are listed in the P13 report,
`docs/verification/scenarios.md` section 10.

## Authorization and fixed scope

On 2026-11-11 the user explicitly approved the two described actions with
“ок, разрешаю”: four exact pinned JNI license downloads, and an isolated Linux
GitHub CI test network using sudo only after its scheme and limits are fixed.
The license acquisition is separate; its four-request budget is now consumed.

This contract fixes the network scheme and tighter execution bounds below.
Permission covers disposable GitHub-hosted Ubuntu runners only. It does not cover
local sudo, TUN, host/router/firewall reconfiguration, public Yggdrasil or relay
peers, LAN/device/home/mobile tests, new package downloads, legal clearance or a
release. Production Server and Client remain unprivileged and keep one Ed25519
identity, key-only lookup, Native QUIC priority and signaling-only libp2p.

North-star steps: 4–5, with real step-6 fixed-target application bytes. This is
functional evidence, not another P10 efficiency campaign or a performance load.

## Topology and exact targets

Reuse the existing topology's address plan, invocation nonce, unique `sn<6-hex>`
resource prefix and ownership-based cleanup. Never reuse a previous case directory.

| Namespace role | Addresses | Purpose |
| --- | --- | --- |
| WAN | `203.0.113.10/24` | Owned DHT, relay and Ygg transit fixtures; Server in single-NAT cases |
| Router A | WAN `203.0.113.1/24`, LAN `10.0.1.1/24` | Client-side NAT and per-case packet controls |
| Client A | `10.0.1.2/24`, gateway `10.0.1.1` | Normal `shaar-client` |
| Router B | WAN `203.0.113.2/24`, LAN `10.0.2.1/24` | Server-side NAT in double-NAT cases |
| Server B | `10.0.2.2/24`, gateway `10.0.2.1` | Normal `shaar-server` in double-NAT cases |
| Off router/host | `203.0.113.3/24`, `10.0.3.1/24`, `10.0.3.2/24` | Existing forwarding-disabled calibration control only |

There are at most seven namespaces. The WAN bridge and every veth endpoint live
inside these namespaces after setup. The WAN namespace has no Internet/default
route or interface to the runner's primary network. Fixture ports are dynamically
allocated and recorded, never substituted with public services. Loopback TCP
fixed targets live in the same namespace as their Server; Client frontends are
loopback-only inside the Client namespace. Cross-namespace helpers are explicit
owned fixture processes, not exposed production control interfaces.

UDP MASQUERADE retains the existing translated-port range `41010–41020` on both
routers. TCP NAT must also be configured **inside router namespaces** for owned
relay/Ygg TCP connectivity; the old UDP-only calibration is insufficient for
this product path. Only router namespace forwarding sysctls may change. IPv6
forwarding is denied for this IPv4 topology, including the blockade cases, so it
cannot bypass the selected controls. This is not IPv6 NAT acceptance.

## Four product cases

All cases use normal CI-built binaries, secure provisioned test keys, actual
Server records and a Client configured with only the Server key. No fabricated
address record, synthetic public socket or production route hook is allowed.
Product policy, retry counts, idle timers and deadlines remain unchanged.

1. **Single NAT / signal / Native positive control.** Client A reaches a Server
   in WAN through Router A. Native UDP, owned DHT and signaling are available;
   router rules deny Ygg transit TCP. Require exact request/reply, half-close/EOF
   and the fixed target. Native data is established by path exclusion plus real
   NAT observations, not a plaintext guess from encrypted packet sizes.
2. **Single NAT / standby / unavailable Ygg.** Same network and exclusion as case
   1, with `standby`. Require Native APP success despite unavailable Ygg peers.
   A failure to start or serve is a defect, not permission to weaken the case.
3. **Double NAT / standby / UDP blockade.** Client A and Server B are behind
   distinct NATs. Router rules deny all forwarded Native UDP; Client relay TCP
   is also denied. Only the owned Ygg transit TCP path is available between the
   devices. Require a fresh exact fixed-target APP exchange and successful
   normal shutdown. Observe the installed matching rules and nonzero dropped
   UDP attempts; silent bootstraps alone do not establish UDP blockade.
4. **Double NAT / signal / fail closed.** Same controlled blockade and reachable
   Ygg transit as case 3, changing only the mode/identity fixture inputs needed
   for isolation. Require actual local TCP admission followed by terminal stream
   failure and normal CLI error exit, zero target accepts through child reaping,
   and successful Server shutdown. Timeout or a crashed child is not success.
   Case 3 is the positive connectivity control; absence of target traffic alone
   cannot prove that a working alternate path was forbidden to carry APP.

Case 3 proves fallback under controlled double NAT, **not successful Native
hole punching through arbitrary double NAT**. A later direct-double-NAT claim
requires its own observed mapping and data-path proof; do not manufacture it by
routing the private Server address across WAN or by forging the DHT record.
The approved historical `nat-peer` QUIC fixture is supporting calibration, not a
substitute for any normal-product case above.

## Extension cases (recorded 2026-11-12)

The extension reuses the same disposable-runner, namespace-only scheme, the same
normal products and the same dispatch job. It adds eight product cases and a
kernel-side observation of traffic to non-owned destinations; the four cases above
are unchanged. North-star steps: 3 (published address), 4–5 (path choice and
failover), 6 (allowlist denial), plus the "no n0" goal. Non-goals: new networks,
real devices, IPv6, NAT type variety, direct double-NAT punching, throughput.

Each case below names its observable acceptance criterion.

| Case | Row | Mode | Topology and rules | Acceptance (all exact) |
| --- | --- | --- | --- | --- |
| `lan-signal`, `lan-standby` | E1 | both | Client in the Router A namespace, Server in the Router B namespace; both are hosts on the owned `203.0.113.0/24` segment next to the DHT/relay/Ygg fixtures. Their router-side LAN interfaces are flushed after the calibrations so each host has exactly one address. No NAT, no forwarding on the path. Client Ygg dial blocked on its output hook so APP can only use Native | APP 61/61 bytes, target accepts 1, Client exit 0; the signed record lists exactly the Server's segment address `203.0.113.2`; on both routers forwarded quota bytes 0 and `udp_nat`, `tcp_nat`, `native_snat`, `native_drop` all 0; `lan_sent` and `lan_native` > 0 on both routers (Native UDP was sent and received on the segment) |
| `relay-denied-signal` | C4b | signal | Single NAT (Server in WAN); Client-side router denies relay TCP, allows Ygg transit, UDP open | APP 61/61, accepts 1, Client exit 0, `udp_nat` and `native_snat` > 0; `tcp_drop` is recorded, not required (the product may not dial a relay when the direct path works) |
| `failover-standby` | D2, D3 | standby | Single NAT, relay and Ygg transit open, UDP open at start. APP 1 over Native, then a runtime Native UDP block table (both routers, DHT exempt), then APP 2, then the block is lifted and a Ygg TCP block table is inserted, then APP 3 | APP 1: `native_snat` > 0 (Ygg is open, so Native carriage is policy plus counters, not exclusion). APP 2 succeeds within **10 s** of block insertion (north-star failover bound), exact bytes, `native_snat` growth during the block exactly 0, dropped Native UDP > 0, Ygg TCP packets grow. APP 3 succeeds within **40 s** of the block removal with Ygg blocked, so Native carried it by exclusion, and `native_snat` grows again. Target accepts 3, 183/183 bytes in total |
| `failover-signal` | D2 | signal | As above without recovery | APP 1 as above; after the block APP 2 fails closed (terminal EOF/reset, 0 reply bytes), `native_snat` growth 0, dropped Native UDP > 0, target accepts stay 1. The Client process stays alive (a lost path mid-session fails the stream, it does not end the Client; first dispatch evidence), so it is stopped by console interrupt and must exit 0 |
| `denied-blocked-standby` | G2 | standby | Double NAT, Native UDP blocked, Ygg only (the `blocked-standby` network) | Authorized Client first: APP 61/61, accepts 1, clean exit 0. Then a second Client with a different valid key: terminal EOF/reset, 0 reply bytes, target accepts still 1, second Client exits 1, Server stays up and stops cleanly |
| `dht-drop-signal` | C2 | signal | Single NAT; Client-side router drops UDP to the DHT socket (all queries) | Hypothesis "fail closed" was refuted by dispatch 1 (the fixed target saw an admission). Accepted oracle: APP 61/61, target accepts 1, Client exit 0, `dht_drop` > 0, `udp_nat` and `native_snat` > 0. In signal mode only Native can carry APP, so the Client reached the Server over Native after discovery without the DHT; `relay_tcp` shows the libp2p signaling traffic that supplied the candidates |
| `outage-standby` | C7 | standby | Double NAT, Native UDP blocked and Client-side relay and Ygg TCP both denied | Local admission then terminal failure, 0 reply bytes, target accepts 0, Client exit 1 on its own within the case bound |

Notes on the oracles.

- **LAN honesty.** The segment uses documentation-range addresses because the DHT
  fixture admits only `203.0.113.1/2/10` as query sources. It proves direct IPv4 Native
  over one shared L2 segment without NAT or forwarding, and that discovery finds the
  segment address. It does not prove RFC 1918 LAN address handling, multicast LAN
  discovery, Wi-Fi, or real devices.
- **Runtime blocks are separate tables** (`<prefix>_dnative`, `<prefix>_dygg`, forward
  hook priority -250, own named drop counter), inserted and deleted whole, so the
  verified product table stays immutable. Failover time is measured from the commit of
  the last router's insertion to the controller receiving APP 2's result, so it includes
  the APP worker's process start and is conservative. The recovery bound of 40 s is a
  fixture choice that fits the 90 s active window; it is not a north-star criterion.
- **Observed no-n0 (F1).** Every case installs, in both router namespaces, a counter-only
  `<prefix>_obs` table: forward and output hooks, counters for any destination outside
  `10.0.0.0/8`, `203.0.113.0/24` (which contains the `203.0.113.10/32` WAN host),
  loopback and link-scope multicast/broadcast, plus UDP/53 and TCP/443 to such
  destinations. Before each case the exact installed rules are proven live by known probes
  to TEST-NET-1 `192.0.2.77` (a destination no namespace routes or answers), then the
  table is reinstalled with zero counters. The case fails if any observation counter is
  nonzero at the end, except the bounded TTL-limited chain walk at the two Server-side routers of the `chain` group (see its amendment). Limits: IPv4 only (IPv6 forwarding is separately dropped and counted);
  products running in the WAN namespace have no route out at all, so their attempts are
  prevented rather than counted; traffic that never leaves a host namespace is not seen.
- **Rule dependencies.** `nft --check` of every generated ruleset (now 53: the 48 case
  tables, two calibration tables, the observation table and the two runtime-block tables)
  stays the first step of the dispatch.
The measured timings of the extension cases are archived in [the P13 records](history/plan-records/p13.md).

## Remaining-row cases (recorded 2026-11-12)

This leaf closes or honestly records the remaining open rows of
`docs/verification/scenarios.md` section 10 with the same disposable-runner,
namespace-only scheme, normal products and dispatch job. It adds sixteen product
cases in two new dispatch groups; the twelve accepted cases are the unchanged `base`
group. North-star steps: 3 and 4 (hole punching after relay signaling), 5 (blockade
fallback), 6 (allowlist denial). Non-goals: new networks, real devices, throughput,
public peers, RFC 1918 or device LANs, NAT types other than the two below, product
changes. Written and syntax-checked here; the execution records below say what ran.

**Dispatch groups.** `workflow_dispatch` takes `controlled_network_group` (a closed
choice `base`, `nat`, `faults`, default `base`) and passes it to `phase.py --group`.
Every group runs its cases, then the same three cleanup controls, inside the same 20
minute phase; the 28 cases together would not fit, so a dispatch never runs more than
one group. Forwarded-traffic allocation per group: `base` 56 MiB (12 cases and two live
controls, as before), `nat` 48 MiB (10 cases), `faults` 32 MiB (6 cases); each product case
and live control keeps its own 2 MiB per router quota, so every group stays under 64 MiB.
The in-dispatch `nft --check` still runs first and now covers every generated ruleset
(all cases x 2 routers x {product, fault}, 2 quota probes, 2 NAT probes, the observation
table and 3 runtime blocks).

| Case | Row | Mode | Topology and rules | Acceptance (all exact) |
| --- | --- | --- | --- | --- |
| `dnat-cone-signal`, `dnat-cone-standby`, `dnat-cone-relay-signal`, `dnat-cone-relay-standby` | A5 | both | Client A behind Router A, Server B behind Router B, WAN segment shared. Both routers NAT UDP and TCP with plain `masquerade` (the kernel keeps the source port: endpoint-independent, port-preserving, cone-like). Native UDP allowed. Client-side router denies Ygg transit TCP (relay allowed), so APP cannot use Ygg. No private address is routed across the WAN and no record is forged. The `relay` variants drop the Client's DHT queries, so the Client has no direct candidate and must go through relay negotiation | Live NAT probe on both routers before the case: 3 of 3 datagrams from one fixed source port to three destinations keep the port; a fixture punch control is recorded. **Expectation after dispatch 43255837358 (the first version expected a punch and failed, preserved):** no direct path in either mode: terminal EOF/reset, 0 reply bytes, target accepts 0, Client exit 1, `peer_recv` 0 on both routers (no Native UDP reached the other router), `ygg_tcp` 0 on the Client-side router; relay variants additionally `dht_drop` > 0 and `relay_tcp` > 0 on the Client-side router (relay negotiation was reached) |
| `dnat-cone-relaypunch-signal`, `dnat-cone-relaypunch-standby` | A5 | both | The stateful cone topology of the punch group, but the relay is pinned in both configs (`network.signaling.relay` and `relay_address`) and the Client-side router allows only the relay TCP service, so Ygg carries nothing and the only rendezvous is the carrier link of the relay circuit (leaf L4b). The DHT fixture stamps `ip` votes and the Server publishes the voted endpoint (`publish_address: plain`); the Client's DHT is open | Expectation (written before the run; executed 2026-11-16, dispatch 43867617110 on `b95f1a5`, both cases PASS: `outcome=direct` after 13 ms and 11 ms, `ygg_tcp` 0, `relay_tcp` 134 and 136): exact APP, target accepts 1, Client exit 0, `peer_sent`/`peer_recv` > 0 on both routers, `ygg_tcp` 0 and `relay_tcp` > 0 on the Client-side router, the Client log carries the native route line and a punch attempt that ended `outcome=direct` with at least one candidate. The oracle changes only after a preserved failed run, never to force green |
| `dnat-mapped-signal`, `dnat-mapped-standby`, `dnat-mapped-refused-signal` | DIRECT-T | both | The stateful cone topology of the punch group with the Client-side router allowing no owned TCP at all (no Ygg rendezvous, no relay), so no punch can be coordinated. Inside Router B's namespace a **privileged child of the controller** (`quic/product/gateway.py`, root like the controller's `nft` commands, started before the Server and reaped after it, never listed among the unprivileged identities) listens on UDP 5351 of the router's LAN address and answers PCP MAP requests of the Server host: on a grant it installs one DNAT rule for the asked port (external port equal to the internal one) in a table of its own, so the product table stays immutable, on a lifetime of zero it removes the rule, and it keeps a bounded receipt (events, rule hit counter) that the controller stops and reads after the Server's close. The Server finds this gateway as its default router and maps its bound port (step 3c). The `refused` control runs the same topology with the gateway answering NOT_AUTHORIZED. Own dispatch group `mapped` (3 cases, 20 MiB allocated) | Expectation (written before any run): **grant** (both modes): exact APP, target accepts 1, Client exit 0, one granted port that is a port of the signed record, a deletion of that port after the grant (the Server's close) and no rule left, the DNAT rule matched packets and bytes, `peer_sent` > 0 on the Client-side router and `peer_recv` > 0 on the Server-side router, `ygg_tcp` 0, the Client log carries the native route line. **refuse**: the gateway logged a refusal and nothing else, its rule matched nothing, `hole_in` > 0 on the Server-side router (the Client's datagrams reached the closed gateway), `peer_recv` 0 on both routers, terminal EOF/reset, 0 reply bytes, target accepts 0, Client exit 1. The oracle changes only after a preserved failed run, never to force green |
| `dnat-sym-signal`, `dnat-sym-standby` | A6 | both | Same topology; both routers use `masquerade fully-random` (a new random port per flow: not endpoint-independent, symmetric-like). Ygg and relay TCP allowed | Live NAT probe: 3 of 3 datagrams change the source port. Expectation: `signal` fails closed (terminal EOF/reset, 0 reply bytes, target accepts 0, Client exit 1); `standby` succeeds exactly through the Ygg fallback (accepts 1, exit 0, `ygg_tcp` > 0). Peer counters are recorded, not forced |
| `hole-signal`, `hole-standby` | D4 | both | Single NAT, Server in WAN, Ygg denied on the Client side so only Native can carry APP. APP 1, then Router A's WAN link is cycled down and up: masquerade drops every conntrack entry bound to that interface (no conntrack CLI is needed), and the default route is restored. Then APP 2 | APP 1 and APP 2 exact (2 accepts), APP 2 within **40 s** of the flush (fixture bound), `native_new` (new Native UDP flow admitted by the NAT chain) grows after the flush, which proves the old mapping was really gone; `hole_in` (UDP addressed to the router itself, i.e. no longer matching a mapping) is recorded |
| `switch-signal`, `switch-standby` | D2 | both | As above, Client binds wildcard sockets, NAT matches the whole `10.0.1.0/24`. APP 1, then the Client host moves from `10.0.1.2` to `10.0.1.3` on the same interface (old address deleted, new added, default route restored), then APP 2 | Same as `hole-*`; `native_new` growth proves a new NAT mapping from the new address |
| `relay-full-signal`, `relay-full-standby` | C5 | both | The owned relay allows two reservations. Two extra Servers (`filler1`, `filler2`, other identities, same normal binary) are started first and given 8 s to reserve (the reservation has no observable signal; a fixed bounded delay). Then the real Server starts. No Client | The real Server ends by itself with exit status 1 and the typed message `relay reservation failed at startup` within 70 s (finite, typed), fillers still alive, target accepts 0, fillers and WAN stop gracefully. Client-side exhaustion is not separately run: the Client reserves only after every direct candidate failed, so with the UDP/relay conditions of B1, B2, C4 and C4b its outcome is the already accepted one |
| `ipv6-signal`, `ipv6-standby` | A2b | both | As the LAN cases (Client and Server are hosts on the owned segment, no NAT, no forwarding), plus documentation-prefix IPv6 addresses `2001:db8:13::1` and `2001:db8:13::2` on the two segment hosts (router IPv6 forwarding stays denied). A runtime table drops IPv4 Native UDP between the two hosts for the whole case, and the Client is given the Server's published IPv6 candidate as its `server_address` hint. The first version had both families open and switched mid-session; it was not deterministic (dispatch 43257222340, preserved) | The signed record lists the Server's IPv6 address; APP exact (accepts 1) with Client exit 0, so only IPv6 Native UDP can have carried it; `lan6_native` and `lan6_sent` > 0 on both hosts, `lan_native` (IPv4 input) 0, `ipv6_drop` 0 (no forwarding), quota 0. The hint is an explicit exception to "Client configured with only the Server key": the key-only dial tries the published IPv4 candidate first and a silent candidate consumes the attempt |
| `denied-native-signal` | G2 | signal | Single NAT, Server in WAN, Native over the NAT, Ygg denied on the Client side | Authorized Client first (APP exact, accepts 1, exit 0); a second Client with a different valid key gets terminal EOF/reset, 0 reply bytes, target accepts stay 1, second Client exit 1, Server stays up and stops cleanly |
| `recover-standby` | C7 | standby | Single NAT, Server in WAN. Runtime tables block Native UDP (DHT exempt) and Ygg TCP before the first APP. APP 1 fails closed and the Client ends on its own (status 1). Both blocks are removed, a fresh Client (same key) starts, APP 2 | APP 1 terminal failure, 0 reply bytes, Client exit 1; both blocks dropped packets; APP 2 exact (accepts 1 in total) within **40 s** of the block removal (includes the fresh Client's start); final Client exits 0 |

Notes on the oracles.

- **NAT type honesty.** The live probe is an independent oracle for the mapping flavor on
  each router, run in a throwaway table with the same `masquerade` statement before the
  product table exists (same pattern as the quota probe). `cone` means "port-preserving,
  endpoint-independent for outgoing packets; Linux conntrack still filters inbound packets
  by the contacted address and port". It is not a claim about every home router.
  `fully-random` is symmetric-like for the purpose of this test, not a full NAT-type survey.
- **Nothing forces green.** A5 and A6 oracles encode the expectation of the case. If the
  product does not behave that way the dispatch fails and the execution record keeps the
  failure; the oracle is only changed afterwards to the observed behavior, with the failed
  run preserved and the finding written down. A5 went through exactly this: the first
  oracle (APP exact over a punched path) failed, and the cases now record the finding.
- **Fixture punch control.** For the cone cases the harness also lets two plain UDP sockets
  (20 datagrams each, 0.1 s apart, never echoing) punch through both routers using the
  public endpoints it knows. The outcome is recorded (`pass` or `fail` with receipts) and
  never decides a product verdict; a miss means the fixture could not show a punched path in
  that run.
- **The relay-configured A5 cones stay unflipped after L4b.** `dnat-cone-relay-*` drop the Client's DHT answers and publish no reflexive address, so neither side has a candidate to exchange over the carrier link, and they block Ygg; fail closed is still the expected behavior and the regression control for a config that names a relay without any reflexive source. The L4b proof is the `dnat-cone-relaypunch-*` pair in the `punch` dispatch group (seven product cases, 36 MiB allocated).
- **Stateful gateway for the punch group.** The `dnat-cone-norelay-*`, `relaypunch` and `dhtdrop` cases
  drop UDP addressed to the router itself on input (counter `hole_in`, rule `p13-stateful-in`),
  as a gateway firewall does. Without it, dispatch 43742025339 (preserved) failed with both
  routers reporting `peer_recv` 0 although the products exchanged Offer and Answer and
  probed each other: an early peer packet that the router accepted left a conntrack entry that
  moved the port of the later outbound mapping, so neither direction matched. The same race is
  the likely cause of the two fixture-control misses of dispatch 43262313789. Replies are
  de-translated and forwarded, so the rule only ever sees unsolicited packets; `hole_in` now
  counts how many arrived early. Dispatch 43743773385 (`119fbe8`) then passed all three cases:
  `hole_in` was 4 on Router B and 0 on Router A in both direct cases, and `peer_recv` was
  positive on both routers.
The interim tally of the remaining-row dispatches is archived in [the P13 records](history/plan-records/p13.md).

- **Counters.** New named counters: `peer_sent` (translated Native UDP leaving a router toward
  the other router), `peer_recv` (the reverse direction, after de-translation), `native_out`
  (any translated non-DHT UDP leaving a router, including attempts toward unroutable
  addresses), `native_new` (new Native UDP flows seen by the NAT chain), `hole_in` (UDP
  addressed to the router's own WAN address), `lan6_native`/`lan6_sent` (IPv6 UDP between the
  two segment hosts, input and output hooks).
- **Mapping probe.** `masquerade` (cone) and `masquerade fully-random` are applied in a
  throwaway table with the same statement as the product rules; 3 datagrams from one fixed
  source port to three destinations must all keep the port (cone) or all change it (random).
- **Operations inside owned namespaces only.** Link down/up of a router WAN interface, delete
  and add of the Client host address, IPv6 address add on the two router WAN interfaces, and
  extra nft tables. No host state changes; forwarding sysctls stay as in the base contract.
- **Process count.** `relay-full-*` runs three product processes at once (two fillers and
  the real Server; no Client). The base text "at most two product processes per case" is
  amended for these two cases only; total owned children stay at most 16.
- **Dispatch budget.** At most six dispatches for these rows, each on a SHA with green ordinary
  CI; three consecutive failed dispatches stop incremental repair in favor of one reviewed
  consolidated repair.

## Enforceable resource and lifetime bounds

- One Ubuntu job, one exact reviewed source SHA, cases sequentially; no fan-out.
- Job wall limit: 90 minutes including ordinary unprivileged pinned preparation
  and compilation. Privileged network phase: **20 minutes total**, with the final
  45 seconds reserved for forced owned cleanup. No arbitrary timeout increase.
- Each product case: 150 seconds including setup, at most 90 seconds of active
  functional work and up to 45 seconds of teardown. These are fixture bounds,
  not raised product deadlines or relaxed efficiency thresholds.
- At most 16 simultaneously live owned descendants including supervision and
  namespace wrappers. At most two product processes per case, eight application
  or infrastructure roles, and two concurrent transient setup commands. Admission
  must prevent exceeding the total; draining later is not a concurrency cap.
- At most 16 fresh APP transactions per case, at most two simultaneously active
  APP streams, and at most 64 KiB request plus 64 KiB reply per transaction. No
  throughput loop or artificial load. Retry only actual typed transient I/O
  failure under one absolute transaction-campaign deadline.
- Forwarded IP traffic: **64 MiB maximum across the privileged phase**. Re-split on
  2026-11-12 for twelve product cases: each product case receives 2 MiB per router
  (48 MiB maximum total); the live-failure and interruption controls receive 2 MiB per
  router each (8 MiB total); 8 MiB stays unallocated. The first run of the original four
  cases used 160,332 B in total, so 2 MiB per router and case keeps a margin of more
  than two orders of magnitude. Setup-failure controls start no traffic. Namespace-local
  kernel quotas must enforce these allocations; a quota hit is a recorded failure, not
  a passing blockade.
- The 150 s per-case ceiling is unchanged. Twelve cases at their ceiling would exceed
  the 20 minute phase, so the worst case no longer fits by arithmetic; the phase refuses
  to start a case whose ceiling plus the 45 s cleanup reserve no longer fits the
  remaining time, records that as a failure, and orders the slowest cases last. The
  observed duration of the original seven runs was 53.6 s in total.
- Metadata/capture artifacts: at most 64 MiB aggregate, bounded files and packet
  capture buffers. Never dump production secrets or unbounded packet streams.
- Setup-failure, live-child-failure and SIGTERM cleanup controls: at most 60
  seconds each, within the same privileged-phase budget. No automatic rerun.

## Privilege, tool and trigger gates

Compile and prepare the exact normal products **without sudo**, using the existing
reviewed pinned recipes and locks. Confirm product source/profile/executable/hash
provenance and that `shaar-native-gate` is OFF. Test-only upstream packet gating
must not be silently enabled in these normal products.

The root supervisor creates only its own prefixed namespaces/veth/rules and enters
namespaces for setup and observation. Drop to the runner's unprivileged identity
before launching product processes and ordinary fixture helpers. Provision keys
for that identity; root-created permissive keys cannot bypass the normal loader.
No TUN interface, host route, host firewall rule or host forwarding change.

Require preinstalled `ip`, `nft` (including namespace quota support), Python and
the existing capture/conntrack facilities. Record their versions and the runner
image. Missing tools or kernel capabilities fail preflight; **do not run apt,
rewrite mirrors, install packages or use a fallback download URL** under this
permission. An unavailable required tool is a concrete blocker to report.

All new privileged execution is explicit `workflow_dispatch` on a recorded exact
source revision, never a side effect of an ordinary source push or pull request.
Before implementing probe changes, audit the legacy auto-triggers: the
former `nat-topology.yml` and `quic-nat.yml` matched the topology subtree and
contained sudo/apt steps; both workflow files have since been deleted, and no
replacement workflow may accidentally execute their old installation/calibration
jobs when this leaf is promoted. Keep any privileged legacy jobs manual and
separately scoped; ordinary CI still checks syntax, ownership, bounds and
oracle tests. Note that `sdk-lock.yml` still uses probes and must keep doing
so.

Reuse an existing workflow rather than creating an eighth workflow file. A new
product helper can live under `.github/probes/nat-topology/quic/product/` without
exceeding seven direct directory items. Split by resource ownership/responsibility;
existing `run.sh` and `fixture.py` are already near the 700-line limit. Update the
ordinary impact map for every new owned source; no unknown-path or empty-green
fallback. No new workflow, helper or test is executed by writing this document.

## Mandatory evidence and cleanup

Preserve raw evidence separately from the verifier's conclusions: actual source
SHA, normal product provenance, configs without secret key bytes, namespace and
PID identities, actual Server publication, observed NAT/conntrack tuples, rule
identity and drop/quota counters, local admission, exact APP assertions, terminal
outcomes and target accepts. Do not equate control bytes with application routes.

Calibration must establish that a live sender and live receiver observe the real
NAT translation and that a controlled drop actually prevents the intended path.
A test that reuses its own fabricated observations is not an independent oracle.

The supervisor owns every child handle and records TERM/KILL escalation, waits
and survivors. Normal cases require graceful product exit; failure cleanup does
not convert a failed functional case to success. Delete only resources created
by the nonce-bound invocation. Compare host firewall, routes, forwarding state,
interfaces and namespace inventory before/after; failed capture or any unexpected
change is itself failure. Cleanup controls must cover partial setup, live-child
failure and supervisor cancellation with bounded reaping and zero survivors.

Acceptance distinguishes written, compiled, executed, verified and delivered.
Preserve failed runs. Three consecutive leaf CI failures require one joint review
and one reported reviewed repair before more CI. Verify in fork; upstream receives
only the exact reviewed green SHA, then custody transfer and branch/worktree
cleanup. No skipped or permission-blocked applicable P13 row counts as passed.

The execution records of 2026-11-12 (the original, the extension and the remaining-row dispatches, with the failed dispatches kept as evidence) are archived in [the P13 records](history/plan-records/p13.md). Three facts bind how they are read: (1) the runner has no conntrack table or tool, so native NAT admission is established by named nftables counters with exact rule identities, not by NAT tuples, no tuple is claimed, and case 3 stays a fallback result, not hole punching; (2) the nft syntax of all generated rulesets is checked inside the dispatch, in one throwaway owned namespace before any case, because the runner restricts unprivileged user namespaces; (3) a failed or skipped applicable row never counts as passed.

## Reflexive address source and hole punching without a helper server (design)

The status of this design as of 2026-11-15 (partly implemented, no dispatch yet against the new behavior) and its source-reading setup are archived in [the P13 records](history/plan-records/p13.md); later states are in the decision log of [north star](north-star.md) and in [v1 focus](v1-focus.md).

**Superseded recommendation.** The earlier revision of this section recommended an owned
iroh-relay QAD server (its mechanisms M1 and R1) and, as an alternative, an own UDP reflector
(M5). Both are superseded by the **owner decision of 2026-11-14**: the public (reflexive)
address of a device and the coordination of a hole punch must come from what the products
already use — the Mainline DHT, Yggdrasil, libp2p signaling (signaling only, never application
data) and QUIC itself; there is **no dedicated helper or relay server**. The same day, the
first public smoke (run 43629141158) showed a public libp2p bootstrap used as the signaling
relay accepting TCP while the Server never completed its reservation (3 connections about 13 s
apart, then the harness stopped it on the relay-connection budget); public Yggdrasil peers and
DHT bootstrap nodes worked. The owner decided that **DHT and Yggdrasil are the only helper
infrastructure**, which adds relay-optional composed startup as an explicit early leaf (L0).
Still-valid evidence and mechanisms of the earlier revision are kept below (§1; the QUIC
observed-address mechanism M2 becomes D3; the counter logic in §4 is unchanged).

Design section 1, the read of what the products did before the toolkit (the endpoint construction, why nothing reflexive was learned, publication, candidate dialing and its ordering defect, the rendezvous infrastructure, the then-mandatory relay, and the verdict on the cause), is a baseline of that time and not the present implementation. It is archived in [the P13 records](history/plan-records/p13.md#1-what-the-products-do-today-read).

### 2. Mechanisms without a helper server

D1 (the Mainline DHT as the reflexive-address source) and D2 (the QUIC socket's external port) are archived in [the P13 records](history/plan-records/p13.md#2-mechanisms-without-a-helper-server); D3 stays below.

**D3 — QUIC observed-address frames between the endpoints (kept from M2).** Pinned noq-proto
implements draft-seemann-quic-address-discovery end to end (`src/address_discovery.rs`;
transport parameters `src/transport_parameters.rs:118,148,198`; `TransportConfig` toggles
default-off, `src/config/transport.rs:369-385,590`), and iroh tolerates but discards the
events (`src/socket/remote_map/remote_state.rs:635`). Useful on true UDP paths to verify a
punch in band and refresh mappings; over the custom transport the observed source is the
minted `CustomAddr` (`bridge/mod.rs:178`), so a consumer must filter by transport kind. No
new infrastructure; a secondary refinement, not the reflexive source.

The owned-relay QAD (M1) and the own UDP reflector (M5) were superseded by the decision of 2026-11-14; their analysis is archived in [the P13 records](history/plan-records/p13.md#2-mechanisms-without-a-helper-server).

### 3. Recommended design (R1-R5)

The original recommendations R1 to R5 (dial ordering, relay-optional startup, DHT reflexive-IP exposure, the record-carried candidate and the punch coordination) are archived in [the P13 records](history/plan-records/p13.md#3-recommended-design-r1-r5). The security and resource bounds that follow are limits of the fixture and of that design, not a ban on later approved work.

Security and bounds: peer-claimed endpoints are dial/punch targets only for
already-authenticated allowlisted peers and are **never published** — the record is fed only
by the local endpoint watcher chain (`admission/mod.rs:267-269` → `maintain.rs:269`) and R4
adds only locally derived values; a spoofed DHT vote worst case publishes a wrong candidate
that cannot complete a handshake (cert bound to the Server key) and costs one bounded slice;
amplification is bounded to one ≤1500 B exchange per direction per attempt plus ≤4 Initial
bursts per candidate set; allowlist checks precede any target connection (G1/G2 evidence
unchanged); binding of exchange datagrams to the authenticated link reuses the carrier/bridge
admission gates; resource caps: ≤4 candidates per message and record (`resources/mod.rs:39`,
`address.rs:8`), existing queue bounds unchanged, no per-packet allocations on the data path.
When the toolkit has no information (no votes, no exchange), candidates are exactly today's
record addresses and behavior degrades to today's outcomes (A5 fail closed in signal, A6
standby fallback).

Non-goals: no symmetric-NAT punching claim (random mappings stay fail closed / standby); no
public STUN, no n0, no helper or relay server, no router configuration, no new dependencies;
no IPv6 NAT acceptance; no change to Yggdrasil standby semantics; no product behavior change
when the reflexive sources are unavailable.

### 4. Test plan against the existing namespace harness

The proposed test flips and the implementation worklist of this design are archived in [the P13 records](history/plan-records/p13.md#4-test-plan-against-the-existing-namespace-harness); what the counters prove and what the fixture control does not prove stays below.

How counters prove direct data without relay or Yggdrasil payload: `peer_recv` > 0 on both
routers is the only counter that grows when translated Native UDP actually reaches the other
router (the A5 failure had `native_out` 7/8 with `peer_recv` 0); a direct-path oracle asserts
`peer_sent`/`peer_recv` growth consistent with the APP transaction on both routers together
with exact APP bytes and target accepts 1, while `ygg_tcp` 0 excludes the Ygg path. Relay
payload exclusion: payload over the relay would show as continued `relay_tcp` growth with
`peer_recv` static; the flipped oracles require `peer_recv` growth consistent with the APP
transaction, matching the accepted `dht-drop-signal` oracle pattern that reads `relay_tcp` as
signaling traffic. The fixture punch control stays recorded and non-decisive (its
un-dispatched amendment still needs its own dispatch).

### 5. Leaves, effort, parallelism

The leaves L1 to L6, their effort, sequencing and consumed allowances are archived in [the P13 records](history/plan-records/p13.md#5-leaves-effort-parallelism); the caveats of L1 and L6 are there.

### 6. Honest limits and owner decisions

Not establishable without real devices: RFC 4787 mapping/filtering flavors beyond the two
conntrack mappings, port-overload and port-reuse behavior, hairpinning, CGNAT, mobile and
IPv6-only networks, real Mainline DHT vote reliability and latency (the fixture has one DHT
node — a single respondent, no majority), Windows/macOS behavior, and any 95th-percentile
timing claim (one dispatch run per case). The pinned vote pipeline has known softness: the
confirm-by-ping branch is dead (`core.rs:391-408`), tie breaking is nondeterministic, and
`firewalled()` must not be trusted; a wrong-but-consistent set of respondents can shift the
voted address, which the design bounds but does not eliminate.

The owner decisions of that date (R4 as a setting, the six further dispatches) are archived in [the P13 records](history/plan-records/p13.md). The items below that were open questions then are not decided by this move: they are answered in the decision log of [north star](north-star.md) or remain open.

Owner decisions still open (scope decisions are the owner's): (3) whether the
periodic self-lookup (L2) and the punch probe bursts fit the efficiency budget (bounded: one
lookup per refresh window, ≤4 candidates per attempt); (4) the exact ktav field shape for the
R4 flag, reviewed together with the L0 schema change that makes the signaling relay pair
optional; (5) confirm that a punched direct path always outranks standby Yggdrasil payload
(north-star step 4) once a punch exists.

### 7. L3b design note: encrypted published address (v4: two options, one key, implemented)

The pre-approval framing of this note (a two-step plan whose code step waited for the owner's approval of the threat model) is archived in [the P13 records](history/plan-records/p13.md).

**Who the mode hides the address from.** A party that knows the Server's public key (or finds it
in the DHT) and reads its mutable record: a passive DHT observer, a storage node, a crawler
enumerating keys. These parties read every published address today.

**What it does not hide.** The existence, size and sequence number of the record; the Yggdrasil
address derived from the key; the IP from the Server's configured Yggdrasil peers; the IP from
any peer that connects directly (QUIC reveals it by design); anything from a client that
holds a decryption right and leaks it. Forged DHT votes (a separate risk of the reflexive
source) are not addressed here.

The superseded candidate schemes, the recommendation among them, the primitives and the acceptance of the second step as first proposed are archived in [the P13 records](history/plan-records/p13.md#candidate-schemes); the implemented contract below is the live one.

**Owner direction of 2026-11-16, note v3 and the implemented form (note v4).** The owner approved
the leaf, the use of the locked primitives and then simplified the surface: there are exactly
**two publication options**, an open one and one encrypted with a key that the client must know.
Schemes (a) (an envelope per client key) and the three kinds of readers of note v2 are replaced
by one mechanism, because the audience is simply whoever is given the key. Note v3 proposed up to
eight keys per Server with a wrap per key. Reading the pinned `iroh-dns` showed that this does not
fit: it can publish only the `addr`, `relay` and `user-data` attributes at a chosen signed
timestamp (the lower-level TXT builder is crate-private and the prepared patch is not changed for
this leaf), and `user-data` holds at most 245 characters. The sealed list therefore travels in
`user-data` and the Server holds **exactly one key**; several audiences need several Servers, or
a reviewed patch of the prepared `iroh-dns`, which was not made and is a decision for the owner.

- **Configuration.** `publish_address` is `off` (the default: nothing published), `plain` (open,
  unchanged) or `encrypted`. With `encrypted` the Server also names `address_key_file` (required;
  rejected with `off` and `plain`). The Client names an optional `address_key_file` (only with the
  `network` object). The key file has the identity key format: exactly 32 raw bytes, owner-only,
  loaded by the same open-handle checks, never inline. An unreadable key stops the start before
  anything binds (`address key file could not be loaded`).
- **Record.** The list that `plain` would publish (the snapshot and the voted public address, at
  most four entries) is sealed per publication: the AEAD key is HKDF-SHA256 of the 32-byte secret
  with the Server key and a fresh random 16-byte salt as the HKDF salt, and the purpose label
  `shaar address seal v2` with the signed timestamp as the HKDF info; the cipher is ChaCha20-Poly1305 with a fixed zero nonce (safe, since the
  key is unique per publication); the associated data are a version label, the Server key and the
  signed timestamp in microseconds. The plaintext is a count and, per address, a family byte, the
  octets and the port. The value is `shaar2.` plus the base64url of `salt || ciphertext || tag`
  (at most 153 characters even for four IPv6 entries, within the 245 that `user-data` allows). The record carries no `addr` entry. The salt comes from the same OS entropy as identity
  generation, so no new dependency edge exists for randomness.
- **Reader.** A Client that holds the key opens the value after the signature check, validates the
  addresses with the same profile as plain ones (port, wildcard, multicast, IPv6 scope) and uses
  them as published. A Client without a key gets a typed `Sealed` outcome (no address, the other
  paths are used); a wrong key, a flipped byte, a changed Server key or a re-signed timestamp is
  `SealRejected`. A record that mixes plain `addr` entries with a sealed value is rejected as
  ambiguous. The mark `shaar2.` is reserved at the start of `user-data` for this purpose; the earlier
  `shaar1.` (no timestamp in the key derivation) is recognized and refused.
- **Dependencies.** `chacha20poly1305` (no default features, `alloc` only), `hkdf` and `sha2` from
  the locked set: direct edges of the `shaar` package, no new package and no version change. No
  home-made construction.
- **Rotation and revocation.** Rotating the key means writing a new file on the Server and giving
  it to the clients; records already published stay readable by their former holders until they
  expire (300 s, the signed-age limit).
The CI and namespace receipts of the implementation of this note are archived in [the P13 records](history/plan-records/p13.md).

## Shifted-port fixture leaf (owner-reviewed 2026-12-16; one dispatch authorized and executed)

Status: written as a proposal; the owner reviewed it and authorized ONE dispatch of the `shifted` group on the exact green
source SHA f3120e574d34998e4e031eac3a350007e0fa9f4d on 2026-12-16 (decision log of [north star](north-star.md)). That dispatch
(workflow run 49783297166) passed: the case `dnat-mapped-shifted-signal` (5.7 s) and the three cleanup controls. Nothing
else in this section requests or implies permission. The six earlier P13 dispatches of the remaining-row work are spent; running the new
`shifted` group requires a fresh `workflow_dispatch` on an exact reviewed 40-hex source SHA, given by the owner only
after ordinary (unprivileged) CI is green. No privileged workflow was invoked while writing this leaf.

**New case and dispatch group.** One product case `dnat-mapped-shifted-signal` joins the closed case inventory, and one
new closed dispatch group `shifted` joins `workflow_dispatch` choices (`base`, `nat`, `faults`, `punch`, `mapped`,
`shifted`, default `base`), routed through `phase.py --group` unchanged. The group is the same setup-failure, fixture
-failure and interruption controls plus the one product case; all 38 older cases, their groups and their oracles are
unchanged. The topology is the existing mapped-port (DIRECT-T) stateful cone pair: the same seven namespaces, the same
Router-B-parallel single Server-side PCP gateway and DNAT table of the controller, the same Client side, no serial NAT,
no relay configuration on the Client, no Client-owned relay or Ygg TCP path, and the stateful unsolicited-input drops
(`p13-stateful-in`) preserved.

**What is new in the shifted case.**

- The fixture gateway answers in a third mode `shifted`: the granted external port is the fixed `q=29999`
  (deliberately below the product's fixed PCP external range that starts at 30000, so `q != p` always); a request whose
  internal port equals `q` is refused; the DNAT rule translates `V:q -> 10.0.2.2:p` (V = `203.0.113.2`), so the Router-B
  interface and the DNAT destination match stay on V.
- The shifted PCP response REPORTS a fixture-only documentation-range address (`198.51.100.7`, not in the owned address
  plan, distinct from V and from the Router-B WAN address); the gateway stores that reported address separately in its
  receipt. Because the existing topology has V equal to the Router-B WAN address, the decoy reported-IP oracle remains
  synthetic: it is never claimed as a live observation of a non-preserving gateway.
- The PCP lifecycle sequence is an exact stdlib oracle: initial MAP internal p/suggested p, renewal internal p/suggested q,
  lifetime-zero delete internal p/suggested 0, same original nonce and internal p; only matching nonce and internal p release
  the mapping. The parser retains the suggested external port, internal/external ports are tracked separately, and the receipt
  contains both. The live namespace verdict requires one matching MAP and delete and allows zero or more matching renewals;
  it does not require a renewal within the case window. Cleanup leaves no active mapping. Legacy same-port grant/refusal stays unchanged.
- The Router-B static rules first drop every peer-to-Server UDP ingress and count it as `shifted_alt`. The one accepted MAP
  installs DNAT, then emits the nonce/PID-bound `SHAAR_NAT_MAP` event before replying to PCP. The controller validates that
  event and inserts the exact V:q-to-10.0.2.2:p accept at the head of the product `paths` chain, then keeps the fresh
  zero-accounting baseline and records the post-install rule inventory separately before it waits for publication or starts the Client. Thus only that exact original V:q and translated p flow
  can pass; every other peer-to-Server UDP remains behind the static drop.
- The Server's own DHT lookup and owned responder's observed endpoint supplies V (never hardcoded); the signed record
  capture/verification is unchanged. The shifted case waits, bounded, for a record that carries the exact tuple
  `V:q` as ONE `native_addresses` entry (a separate IP and port match is never accepted) before the Client starts; the
  legacy router-address wait stays for the existing mapped cases.

**Exact observable acceptance of `dnat-mapped-shifted-signal` (hand-derived, before any run).** The responder receives
p and returns q=29999; the signed record lists `203.0.113.2:29999` as one entry while the separate captured local entry
stays `10.0.2.2:p`; the DNAT rule is `203.0.113.2:29999 -> 10.0.2.2:p`; exactly one APP transaction with the exact
request/reply bytes at both the fixed target and the APP; gateway DNAT hits (packets and bytes) positive; the shifted
Router-B forwarding guard makes `V:q -> 10.0.2.2:p` the only possible Client-to-Server native ingress (`shifted_in` > 0)
with every alternate ingress counter zero (`shifted_alt` = 0); the record names no `V:p` entry even alongside the correct
tuple (replacement contract), no `reported_ip:q`, and no split IP/port match; a second grant of a q-prime for a different
internal port fails the tuple/grant binding, not merely a grant count; Client-side Ygg TCP zero; no relay configuration;
Native route line present; teardown removes the mapping (`active` empty). DNAT hit plus APP bytes alone do not prove the
APP used the mapping — the exact-flow guard is what closes that gap.

**Non-goals.** No new workflow, package, router, namespace, network or product interface; no product code change; no
serial NAT; no live non-preserving-gateway claim; no symmetric-NAT or CGNAT claim; no change to the seven-namespace
topology, the 20-minute phase, the 150-second case ceiling, the 16-child cap, the 64 MiB artifact cap or the 45-second
cleanup reserve.

**Resource allocation.** One shifted product case plus the existing setup-failure, fixture-failure and interruption
controls allocates 1\*2\*2 MiB + 2\*2\*2 MiB = **12 MiB** of forwarded traffic under the current per-router quota
formula, well under the 64 MiB phase maximum. The in-dispatch `nft --check` syntax precheck gains the four generated
rulesets of the new case (case x 2 routers x {product, fault}); this is acceptable and required, because it verifies the
new profile's product and fault rules on both routers before any case starts.

**Outstanding gate.** Ordinary CI (unprivileged syntax, ownership, bounds and oracle tests) must be green first; then
the owner must authorize one dispatch of the `shifted` group on the exact green source SHA. This gate was met on
2026-12-16 (ordinary CI run 49755011100 green, owner word, dispatch run 49783297166 passed); the owner then widened it (decision log
of [north star](north-star.md), 2026-12-16): further privileged dispatches on the disposable GitHub-hosted runner need no fresh
question, each on an exact green source SHA and inside this contract's bounds.

## Chain group, leaf D (owner-reviewed amendment; dispatched 2026-12-20, the four first cases passed in run 50650251470)

Status: written as a proposal on the owner decisions of 2026-12-08 point 4 (recursive port mapping is to be built or proven impossible, with the proof delivered in the controlled fixture either way) and 2026-12-16 points 2 and 3 (PORT-CHAIN reopened; the traceroute of the product itself is the next-gateway source; privileged dispatches of the disposable runner stand under the widened permission: no fresh question per dispatch, each on an exact green source SHA, owned namespaces only, 20-minute phase, at most 7 namespaces and at most 64 MiB of forwarded traffic) (decision log of [north star](north-star.md)). This document dispatches nothing. The gate: ordinary unprivileged CI must be green on the exact source SHA first, and the leaves C1 (chain grant client field), C2 (chain keeper) and C3 (publication wiring, including the documentation-range publication exception) must be merged before any dispatch of the `chain` group; the dispatch itself is a `workflow_dispatch` of the `chain` group on that exact SHA, inside the bounds above. No privileged workflow was invoked while writing this leaf.

**Topology and address plan.** The `chain` group introduces a Server-side serial chain of depth 2: Server S sits behind inner router R1, and R1 sits behind outer router R2, which alone faces the WAN segment. This layout REPLACES the first layout of this amendment, in which R1's WAN address `203.0.113.4/24` shared the WAN segment: there the Client's datagrams to R1's address never crossed R2, so R2 was not on the path and no serial NAT existed. The Client side is unchanged. Addresses: WAN `203.0.113.0/24` with the WAN host `.10`, Router A WAN `.1` and R2 WAN `.2` (all unchanged); R2 LAN `10.0.3.1/24` on a dedicated veth link whose other end is R1's WAN `10.0.3.2/24` (R1's default route points at `10.0.3.1`; the `10.0.3.0/24` subnet is the freed calibration slot's subnet, and the off-router calibration namespace is not instantiated in this group); R1 LAN `10.0.4.1/24`; Server S `10.0.4.2/24` with gateway `10.0.4.1` (one hop deeper than today's Server B); Router A and Client A unchanged. Five veth links in total: Client–Router A, Router A–WAN bridge, R2–WAN bridge, R2–R1, R1–Server S; six namespaces plus the WAN bridge role stay within the seven bound.

The client now maps through R1, and R1 maps through R2: R1's grant is a private external address, `10.0.3.2:p1`, which is what triggers the product's chain attempt; the product's outer step asks R2 (the next hop, `10.0.3.1`) to map `10.0.3.2:p1`. The chain orchestrator walks the bounded trace exactly once per granted episode, with no DHT vote, toward the root-name-server destination chosen by the episode's generation (K `193.0.14.129`, I `192.36.148.17`, F `192.5.5.241`, UDP port 53, rotation `index = (generation - 1) modulo 3` in the order K, I, F) (leaf TRACE-2, the owner decision of 2026-12-20). R2 holds the outer DNAT (`203.0.113.2:p2` to `10.0.3.2:p1`) and the masquerade of the inner side; R1 holds the inner DNAT (`10.0.3.2:p1` to the Server's listen tuple) and the masquerade of its LAN. A Client datagram to the published outer endpoint `203.0.113.2:p2` crosses R2 and then R1 before it reaches S, and the receipts count it at BOTH routers (`peer_recv` at R2 and at R1; R1 has no interface on the WAN bridge, so no bypass path exists). The outer endpoint is published only when the whole chain is mapped (every grant held); every partial outcome leaves the record without a chain entry. The published address `203.0.113.2` is documentation-range, so the publication policy passes it only through the documentation-range exception that leaf C3 adds to the publication wiring (the fixture already publishes TEST-NET addresses on the same basis).

An honest limit of the controlled fixture: the probe leaves the owned world only through the default routes, and the walk is bounded by what the fixture forwards. The probe at TTL 2 expires at outer router R2, which answers with a time-exceeded message from its LAN-side address `10.0.3.1`, so the walk keeps R2 as a private candidate hop. The probe at TTL 3 reaches the WAN host namespace, which has no default route (the chain plan routes only the hosts and inner router) and does not forward, so the walk ends there with no candidate beyond R2 (a silent or unreachable answer ends the walk: TTL 4 and 5 are never sent). The WAN segment is an internal veth bridge with no physical interface in the WAN host namespace, so no packet leaves the runner.

**Namespace accounting.** The seven-namespace bound holds: WAN host, Router A, Client A, R2, R1, Server S are six namespaces, plus the WAN bridge role, = 7. The off-router calibration namespace of the base address table is NOT instantiated in the `chain` group; its freed slot hosts inner router R1. This is a stated reading of the bound (per-group instantiation of roles, with the calibration namespace treated as a control of the `base` group's tables, not a per-case requirement) and is open to the owner's correction; if the owner requires the calibration control in every group, the serial chain does not fit the bound without dropping another role.

**Responder profiles and cases.** The fixture gateway gains per-router responder profiles: `pcp` (the existing behavior), `natpmp`, `upnp`, and `none` — true silence: a responder process runs but opens no socket and answers nothing, not a simulated refusal. The five product cases, oracles written before any run:

| Case | Profiles (R1 / R2) | Acceptance (all exact) |
| --- | --- | --- |
| `chain-full-signal` | NAT-PMP / PCP | Both grants held; exact APP, target accepts 1, Client exit 0; the signed record carries the outer tuple (address and port together as ONE `native_addresses` entry); both routers' DNAT receipts show hits; `peer_recv` > 0 at both Server-side routers; `ygg_tcp` 0; teardown leaves no active mapping on either router |
| `chain-hop2-natpmp-only` | PCP / NAT-PMP | Same verdict shape as `chain-full-signal` (protocol heterogeneity proof), with R2's receipt showing NAT-PMP grants |
| `chain-hop2-refused-signal` | PCP / refuse | Typed refusal surfaces; no outer candidate: the inner grant is released, the record carries no chain entry, Client fails closed (exit 1, 0 reply bytes, target accepts 0), R1's grant released, R2's DNAT matched nothing |
| `chain-hop2-silent-signal` | PCP / none | True silence at R2, typed silent-hop outcome; same fail-closed verdict as the refused case; the distinguishing evidence is the absence of any answer datagram at R2 (recorded, not asserted) and the typed outcome in the product's log |
| `chain-loss-refused-signal` | PCP / PCP, both gateways granting at most 60 s (`--max-lifetime 60`), epoch/mode signal, switched to refuse after the live publication and APP 1 | APP 1 exact (target accepts 1, Client exit 0); the live record carries the exact outer tuple; the Server logs `shaar: chain outcome=lost reason=refused` and withdraws the outer address within 45 s (newer sequence, no outer or inner chain address, local Server tuple kept); R2's receipt shows map, switch, refusal and delete with no active mapping; R1's receipt shows its delete |

The oracle rule is unchanged: an oracle changes only after a preserved failed run, never to force green. The publication of the outer address only under a fully mapped chain is itself part of every verdict. The chain verdict now also reads the Server's own typed outcome line for the case and rejects every other chain outcome token, so the reason a chain closed is proved by the product log.

Under the owner decision of 2026-12-21 ("Нужно проверить"), the privileged case `chain-loss-refused-signal` is now in the `chain` group. Both chain gateways are capped at a 60 s grant. After the live publication and APP 1, the controller sends SIGUSR1 to outer router R2, which turns to refuse mode for every non-delete request while still honouring the matching lifetime-0 delete of its active mapping; loss must surface within 45 s. The Server's typed line is `shaar: chain outcome=lost reason=refused`. The live record carries the outer tuple, and the newer withdrawal record has a strictly greater sequence, carries neither the outer `203.0.113.2` nor inner `10.0.3.2` chain address, and keeps the local Server tuple. R2's receipt shows the map, switch, refusal and delete with no active mapping; R1's receipt shows its delete; APP 1 is exact.

**Non-goals.** Chain depth 3 or deeper; UPnP SSDP floods on the WAN segment (an UPnP profile on R2 must bind SSDP to its LAN side only, or the quota arithmetic changes); the phone; any public peer; a second privileged dispatch without a new exact green source SHA.

**Observed no-n0 in the chain group (added 2026-12-20, after the audit of dispatch 2).** The Server's chain walk sends at most four TTL-limited UDP datagrams per walk to port 53 of a fixed far third-party address (leaf TRACE-2); they expire inside the owned world (R2 answers the datagram of TTL 2, the WAN host namespace does not forward), so no packet leaves the runner. The observation oracle therefore accepts, at the two Server-side routers only, forwarded traffic to an outside destination that is exactly UDP port 53 (`outside_fwd` equals `udp53`, at most 16 packets, no router-originated packet, no TCP 443), and it requires that the walk crossed R1 at least once; the Client-side router stays at zero, and a chain case whose walk never crossed R1 fails. Before every chain case all three observation tables are renewed after the last calibration probe, because a calibration probe of one pair crosses the routers of another.

**Resource allocation.** Five product cases, each with its own 2 MiB quota on each of the THREE routers of the chain topology, plus the two live cleanup controls (fixture-failure, interruption; the setup-failure control starts no traffic and takes no quota) on the two-router base topology: 5\*3\*2 MiB + 2\*2\*2 MiB = **38 MiB**, under the 64 MiB phase maximum. (The first text of this amendment counted two routers per chain case and three controls, 28 MiB; the count was corrected on 2026-12-20, and the 64 MiB bound was never at risk.) The in-dispatch `nft --check` precheck runs first and covers the new routers' generated rulesets. Cleanup and evidence follow the existing contract: nonce-bound resource deletion only, pre/post host-state comparison, zero-survivor reaping, the three cleanup controls, and the mandatory-evidence rules of this contract (see "Enforceable resource and lifetime bounds" and "Mandatory evidence and cleanup" above), unchanged.

**Open points for the owner.** (1) The calibration namespace: the `chain` group does not instantiate it and reuses its slot for inner router R1; correction wanted if the control must run in every group. (2) The follow-up status of `chain-loss`: resolved on 2026-12-21; the owner decided the privileged case must be proved and `chain-loss-refused-signal` is in the `chain` group. (3) True silence (`none`) instead of a fake refusal for the silent outer hop: the honest mechanism is chosen; confirmation wanted.

## Peer group (amendment, proposed and reviewed 2026-12-22; both cases passed)

Run 51088639906 on `e1dcf92c` (2026-12-22, fork, dispatched under the standing permission of 2026-12-16):
`peer-added-signal` and the three cleanup controls passed, inside the bounds below. It is the first punch of
an SDK `Peer` lane through two NATs of the fixture; it says nothing about a real network.
Run 51117632480 on `d0a5beb3` (same day, same permission): `peer-added-signal`, `peer-blocked-standby` and the
three cleanup controls passed: with UDP blocked the dial was served over the Yggdrasil standby, and after the
block was lifted a new dial was native. This section adds one dispatch group, `peer`, that proves the key-only lane of an SDK `Peer` through two NATs. North-star steps: 2 (the key only), 4 (punch with direct QUIC data), 5 (the Yggdrasil standby while UDP is blocked; case `peer-blocked-standby`) and 6 (allowlist). The same disposable runner, tools, cleanup controls, evidence rules and bounds apply, with no public peer.

**Exception to "normal binaries", this group only.** Both ends of each product case are `shaar-peer-probe` (`crates/shaar/probes/peer.rs`): a CI-built, non-test program on the public SDK only, behind the feature `peer-probe` of package `shaar`, built from the same source and lock, with `shaar-native-gate` OFF (checked on its own build) and recorded in the product manifest. It reads `DIAL`, `ALLOW` and `STOP` lines on stdin and prints one result line per `DIAL` and `ALLOW`, without keys, addresses or error text. The three cleanup controls stay on the normal Server and Client.

**Topology.** The base topology and the profile of the relay-less punch cases on both routers: cone masquerade, stateful input drop, Ygg transit TCP open, no relay; the owned DHT stamps BEP 42 votes. `peer-a` (identity `client.key`) runs on Client A, `peer-b` (identity `server.key`, so the unchanged WAN helper stores its record) and the fixed target on host B. Each is a Server with `publish_address: plain`; `fallback` is `signal` in `peer-added-signal`, so Yggdrasil carries negotiation only, and `standby` in `peer-blocked-standby`. At most six live processes and seven namespaces.

**Case `peer-added-signal`**, oracle written before any run (all exact). `peer-b` starts with an allowlist that holds only a spare key; `peer-a` allows `peer-b`. `peer-a` starts after the record of `peer-b` names `203.0.113.2`, because its lane looks the record up once.

1. `DIAL` of `peer-b` by key is refused by the open itself (a stream deadline, path-unavailable or access-denied error; a failed lookup does not count). At that point the fixed target has admitted no connection, `peer-b` has answered no punch offer and `peer_recv` is 0 on both routers.
2. `ALLOW` of the key of `peer-a` at run time succeeds.
3. The next `DIAL` is served on the `native` path with the exact reply; the fixed target saw exactly one exact exchange. The line that reports the admission also proves the detector of step 1 live.
4. `peer-b` printed `shaar: server punch offer ... answer=sent`; `peer-a` printed, after the refused dial was over, a `shaar: client punch candidates=` line with at least one candidate (its `outcome` is not asserted: the burst of `peer-b` can open the path after the round of `peer-a` expired, and the next candidate dial then wins); `peer_sent`, `peer_recv` and `ygg_tcp` are positive on both routers; both probes exit 0 on `STOP`; the observation counters for destinations outside the owned set are 0, and the live NAT probe shows the cone mapping.

**Case `peer-blocked-standby`**, oracle written before any run (all exact). Each allowlist holds the key of the other end from the start, and `peer-a` starts as above. The block is the runtime UDP table of the failover cases: on both routers every forwarded UDP datagram except those of the owned DHT socket is dropped. It is inserted before the first `DIAL`, so no punch can open a path while it stands. A dropped datagram is still charged to the router's quota.

1. `DIAL` of `peer-b` by key is served on the `ygg-standby` path with the exact reply.
2. Within 20 s, with the block still in place, `peer-a` has printed `shaar-client: route path=ygg-standby` and a `shaar: client punch candidates=` line with `outcome=fallback`, and `peer-b` has printed `shaar: server punch offer ... answer=sent` and the line of its probe burst, `shaar: server punch candidates=` with `outcome=fallback`. So both ends tried UDP under the block.
3. Read just before and at the removal of the block: its drop counter is positive on both routers; `peer_sent`, `peer_recv` and `native_out` are 0 on both routers; `peer-a` has printed no `shaar-client: route path=native` line; `ygg_tcp` has grown on both routers since the block was inserted. The path report alone is not the proof that UDP was blocked: these counters are.
4. The block is removed. `peer-a` prints `shaar-client: route path=native` within 45 s. After a further 7 s of settling (this is the first native link, which the path policy uses without its 5 s stable hold) a new `DIAL` is served on the `native` path with the exact reply.
5. The fixed target saw exactly two exact exchanges. `peer_sent`, `peer_recv` and `ygg_tcp` are positive on both routers: the counters that read 0 under the block do count once it is lifted, and the same topology reaches `native` without it, so neither a dead detector nor a case that does nothing can pass. The punch line of `peer-a` carries at least one candidate, both probes exit 0 on `STOP`, the observation counters for destinations outside the owned set are 0, and the live NAT probe shows the cone mapping.

An oracle changes only after a preserved failed run, never to force green. Unprivileged contracts (`.github/probes/nat-topology/checks/peer_tests.py`) break each clause of both cases in synthetic evidence and require the verdict to refuse it.

**Bounds.** Two product cases, each with 2 MiB on each of two routers, plus the two live cleanup controls on the normal products: 2\*2\*2 MiB + 2\*2\*2 MiB = **16 MiB**, under the 64 MiB maximum. Each case keeps 150 s with at most 90 s of active work; every wait is inside that window. The group at its ceilings (three controls of 60 s, two cases of 150 s) is 480 s of the 1200 s phase.

**Non-goals.** The messenger, more than two peers, symmetric NAT, IPv6, relay, birthday trial, port mapping, a block that starts in the middle of a session or of a stream, a block of TCP, both ends dialing at once, streams that survive a path change, the failover time (no bound of it is asserted here), performance.

## Amendment of 2026-12-27: evidence and two repaired cases

No case, bound or oracle changed.

1. **Packet capture.** Each router namespace of a case records UDP headers (time, side, direction, addresses, ports,
   length; never payload) with an owned Python worker: the first 16 and the last 16 datagrams, at most 8,000 bytes per
   router. Datagrams of the helper node and of router discovery are counted and not kept. What lies between the two
   halves is lost and only counted (`overflow`), so the absence of a datagram there proves nothing. The capture is
   diagnostic: its faults do not fail a case.
2. **`ipv6-*`.** The IPv4 block now really stays for the whole case; its drop counters are read and the table goes with
   the namespaces.
3. **`dnat-mapped-refused-signal`.** The Client again starts only on a record that names the router, like the granted
   cases, so the closed gateway is tried.
