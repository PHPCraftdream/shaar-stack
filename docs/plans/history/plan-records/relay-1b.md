# RELAY-1b: what the research found (recorded 2026-12-20, nothing was run)

This document records, in one place, everything that is known today about the
deferred leaf RELAY-1b: what the owner already approved, what code already
exists, what public facts were collected without touching the network, and the
few decisions that the owner still has to make before anything runs. It was
written without any run, build or network contact, from the project documents,
the recorded acceptance of the leaf, and the code on `main`. Statements about
code and documents are marked OBSERVED (read in a file, with the place) or
INFERRED / UNVERIFIED (a reading or expectation that no file or measurement
settles). Sections 1 and 7 are summaries and carry no per-statement marks:
their sources are the decision log of `docs/plans/north-star.md` (rows of
2026-11-25, 2026-11-26, 2026-12-08, 2026-12-10 and 2026-12-20), the acceptance
text and the notes of section 6; whatever those do not settle is called
unknown in the text.

**Note (2026-12-25):** the search code is now behind the cargo feature
`relay-search` of `shaar-p2p`, off by default, so no product contains it; a
relay pinned in the configuration does not need it. Build the example with
`cargo build -p shaar-p2p --features relay-search --example relay_measure`.
Library tests of `shaar-p2p` compile the search through `cfg(test)`; the SDK
tests enable the feature through a development dependency.

## 1. What RELAY-1b is and why

RELAY-1b is the research-and-measurement leaf for the second backup data path:
if neither the direct QUIC path nor the Yggdrasil standby works, the product
may carry its traffic through public libp2p relays that already exist on the
internet. The owner allowed this on 2026-11-26, always as a backup and never
the primary path, with no server of ours (north-star decision log, rows of
2026-11-25 and 2026-11-26). Two things never change: no machine of ours is a
relay, and the relay is only a carrier — the owner restated on 2026-12-10 that
the product never relies on a third party's encryption, so an overlay such as
a public relay carries our own end-to-end authenticated QUIC stream and sees
only ciphertext (north-star row of 2026-12-10). RELAY-0, the earlier
measurement leaf, showed that the three libp2p bootstrap hosts grant no
reservation, so before any relay can be used somebody must find the public
nodes that do speak the relay protocol — that discovery and measurement is
RELAY-1b. On 2026-12-20 the owner said the leaf may stay deferred, but the
research may be recorded in the documents; this file is that record.

## 2. What already exists on `main` (stage A)

Stage A is the first half of the leaf: it names candidate peers without ever
contacting them. Plainly: the code can ask one approved seed peer for the
names of other peers and remember at most two of the address tuples that come
back — but it never dials, reserves or connects to any of them, and it does
NOT check whether a referred peer speaks the relay (HOP) protocol. The HOP
claim is learned only from the Identify exchange of a peer that was actually
dialed, which is stage B work. OBSERVED: `collect_referrals` runs "one seed,
one query, at most two records", "Collection never dials a referred peer", and
returns only `(PeerId, SocketAddr)` tuples
(`crates/shaar-p2p/src/carrier/mod.rs:204-216`); the HOP protocol id is matched
in `crates/shaar-p2p/src/carrier/driver/runtime/protocols/mod.rs:75`, on the
protocol list an Identify exchange reports. A seed reply or a referral count
alone is therefore not discovery success (the acceptance says the same).
OBSERVED facts, read in this worktree:

- The stage A work reached `main` as the verified source `d5ecd70d`
  ("RELAY-1b stage A, the bounded referral collection of the libp2p discovery
  owner with its reviewed measurement example and the kad prepared-source
  transition", ordinary CI run 48333657688 in the fork, ubuntu 1961 and
  windows 1951 selected cases, 0 failed); `d5ecd70d` is an ancestor of the
  current `origin/main` (OBSERVED by an ancestry check on 2026-12-20).
- `crates/shaar-p2p/examples/relay_measure/main.rs` — the reviewed measurement
  example. OBSERVED at its head (lines 1–44): `#![forbid(unsafe_code)]`,
  fail-closed by construction (unknown, missing or changed arguments produce a
  typed error and no socket), public mode performs exactly one UDP DNS A query,
  pins the admitted answer numerically and calls `collect_referrals` once; the
  approved name `am6.bootstrap.libp2p.io.`, seed peer and TCP port 4001 are
  compile-time constants (lines 31–35); a 10 s discovery window and an absolute
  120 s stage deadline with a 20 s close reserve (lines 37–41). Its companions
  are `budget.rs` (the in-process budget) and `budget_tests.rs`.
- The referral collection itself lives in
  `crates/shaar-p2p/src/discovery/mod.rs`,
  `crates/shaar-p2p/src/discovery/roles/infrastructure/referrals.rs` and
  `crates/shaar-p2p/src/carrier/driver/runtime/protocols/owner.rs`; the
  loopback tests are
  `crates/shaar-p2p/src/carrier/driver/runtime/infrastructure_tests/discovery.rs`
  and `discovery_public.rs` (all OBSERVED to exist; the review of 2026-12-09,
  `.rush/stdin/relay-1b-a-review-2026-12-09.txt`, documents their design and
  the five test failures that were repaired before the merge).

What stage A does NOT do: it does not dial any referral, does not make a
reservation, does not open a circuit (that is stage B, not written), and its
receipt counts logical operations, not wire packets — the review observed that
the receipt "counts one zero-byte logical dial and one zero-byte logical query,
not TCP, Noise, Kademlia or retransmission traffic" and is therefore not proof
of the owner's 256-packet / 64-KiB wire ceiling (review, section D row on
`main.rs:317–330`).

Was any of it ever run against the public network? No recorded evidence says
so. OBSERVED: no project document records a live run of `relay_measure`; the
acceptance keeps the public stages behind the owner's exact word, and the
stage-A lane was forbidden to run anything. What CI saw is the ordinary
offline test selection (run 48333657688, recorded in the merge). UNVERIFIED:
that no unrecorded manual run happened; a recorded receipt or checkpoint would
settle it.

## 3. What is already approved, word for word

The owner approved the leaf on 2026-12-08 within exact bounds. The north-star
decision log, row of 2026-12-08, point 3, records the bounds as: "one lookup
of the seed name, one query to the seed, at most two exact peers, one
non-renewing reservation and one 32-byte echo, 256 packets and 64 KiB per
direction, 120 s". The same row approves the internal abstract adapter API for
overlay transports, so several such networks can be plugged in. The acceptance
report of the same day (recorded in `.rush/stdin/relay-1b-acceptance-2026-12-08.out`
and quoted in full in the stage-A lane prompt) turns those bounds into the
approval table: row A1 (the seed address lookup), row A2 (the one Amino seed),
rows B1/B2 (the at most two exact peers, to be filled privately after stage A),
row B3 (one owned circuit with one 32-byte challenge and one 32-byte echo), a
whole-stage traffic ceiling (per stage at most 256 IPv4 packets and 65,536 IP
bytes in each direction, 131,072 bytes combined) and a whole-leaf ceiling
(at most 512 packets and 131,072 bytes per direction across both stages,
at most 4 public TCP dial attempts, 120 s absolute per process and per stage).

Standing conditions that apply to every live attempt (north-star rows of
2026-11-30, 2026-11-27 and 2026-11-26): the exact public targets are named
before the run, at most 120 s per process, no brute force, "ipv6 не трогаем"
(IPv6 is not touched), and no server of ours. The acceptance of the leaf adds
that no live stage runs before its own approval and its offline CI evidence.
A general approval is not public-network permission; each target needs its own
yes.

## 4. What is still missing before any live run

Plainly: the code that would actually contact a relay and measure a circuit
does not exist yet, and the exact public destinations have never been named to
the owner for approval.

- Stage B, the measurement path, is not written. The building blocks exist on
  `main` (OBSERVED: `discover_relays`, `reserve_discovered_relay` and
  `connect_via` in `crates/shaar-p2p/src/carrier/mod.rs`, and
  `carrier/relay/controller.rs`), but what the acceptance asks for does not:
  the one non-renewing RESERVE, the one owned circuit with the 32-byte
  challenge and echo, the typed outcome of every refusal, and their offline CI
  proof (acceptance section 7, "1b-B, offline first"). The prepared dependency
  work for a no-renew option and the wider receipt (`receipt.rs`) are part of
  it.
- The wire-level boundary is not proven: the owner's ceiling counts packets
  and bytes on the wire, but the current receipt counts logical operations
  only (review, section D). Something that fails closed at the socket boundary
  must exist before a live stage.
- The adapter API for overlay transports (north-star row of 2026-12-08,
  point 3) already exists on `main` as the `OverlayAdapter` trait and its
  registry (OBSERVED: `crates/shaar/src/path/owner/adapter.rs:185`); no
  carrier uses it yet, and the measurement does not need it. Nothing in stage A
  installs a found relay anywhere, and a later leaf would have to connect a
  relay carrier to that API.
- The open rows below: the owner has never yet named the exact resolver, the
  exact seed is approved only as a row that still needs its yes at run time,
  and rows B1/B2 are empty until stage A produces real tuples.

## 5. The open rows the owner has to name

The acceptance report's approval table (quoted in the stage-A prompt, section
3) is the source for the rows. Four open items remain for the owner, and this
matches the summary that led to this document: the resolver (table row A1),
the seed (A2), the at most two exact referral tuples (B1 and B2, still empty,
"not approved yet"), and the independently enforced packet/byte boundary,
which the acceptance states as a condition of the whole-stage traffic row and
not as a numbered row. The table's row B3 (one owned circuit with one 32-byte
echo) is derived: it runs only against a row that the owner approved and that
granted a reservation, so the owner names the items below and B3 follows.

Row 1 — the resolver (A1).
- What it means: to find the seed host, the program must turn the name
  `am6.bootstrap.libp2p.io.` into an IP address with one ordinary DNS question.
- Why it is needed: the approved bound is "one lookup of the seed name";
  without an approved resolver address nothing can even begin. The proposal
  fixes it to one UDP A question to `1.1.1.1:53`, no system resolver, no
  AAAA, no retry, 2 s.
- Proposal and reasons: the acceptance proposes exactly that: one numeric
  address for one named seed is all stage A needs, and one bounded UDP
  question to a well-known public resolver is the smallest possible footprint
  (an A question only; the `_dnsaddr` TXT records through which the
  maintainers publish the bootstrap names are NOT used by this stage). The
  engineer's notes record the four public bootstrap names (sv15, am6, ny5, sg1)
  as DHT entry points, not as relays.
- Risk: the answer can be truncated, changed or absent — the rule is to stop,
  never to fall back silently.
- The owner answers in one line: yes / no / another resolver address.

Row 2 — the seed (A2).
- What it means: one TCP dial to the seed host that DNS named, one
  authentication and identity exchange, one query that asks the seed for
  closer peers; up to two referral tuples are remembered and nothing is
  dialed.
- Why it is needed: the seed is the only approved source of candidate relay
  peers; without this query the list stays empty.
- Proposal and reasons: the acceptance proposes `am6.bootstrap.libp2p.io` on
  TCP 4001 with its well-known public peer id, for its advertised purpose
  only, in a 10 s window. The notes record that these four hosts are DHT
  entry points run by the libp2p and IPFS maintainers — they are NOT
  described anywhere as dedicated relay servers, and what peers their DHT
  tables will refer is unknown. RELAY-0 already showed that `am6` itself
  grants no reservation, but A2 does not reserve; it only asks for names.
- Risk: contacting a third-party host exposes our throwaway public peer id
  and our IP, as any standard libp2p handshake does; and the walk may return
  zero usable public referrals — a negative sample, honestly recorded.
- The owner answers in one line: yes / no / another seed from the public list.

Rows 3a and 3b — at most two exact referral tuples (B1, B2).
- What it means: after stage A, the two candidates it remembered are reported
  privately as exact literal addresses (IP, port, peer id, each with its
  provenance). The owner approves zero, one or two of them individually.
- Why it is needed: "A referral alone is not permission" (acceptance,
  section 3). Nothing may be contacted that the owner has not named.
- Proposal and reasons: the acceptance proposes filling each row with the
  literal `/ip4/.../tcp/.../p2p/...` tuple returned by stage A, no DNS or
  alternate address, at most one reservation attempt per approved candidate,
  stop at the first grant, later rows recorded as "not tried". The notes
  explain why rows must be approved one by one: there is NO canonical public
  list of relay v2 nodes, some projects discover hop-capable peers through
  the public DHT, and nothing is known about how many such peers are
  reachable from our networks or how long their reservations last (both
  explicitly unverified in the notes).
- Risk: the candidates are run by unknown operators; a referral can be stale
  (the peer may be gone or changed); a candidate may speak the DHT protocol
  only and not the relay HOP protocol (stage A cannot tell: it does not dial); operators can correlate peer
  ids, addresses, timing and volume.
- The owner answers in one line per row: approve this exact tuple / refuse it.

Row 4 — the independent packet counter or boundary.
- What it means: the owner's ceiling (256 packets, 64 KiB per direction, per
  stage) must be enforced by something that counts real wire traffic and
  fails closed — not by the program's own story about what it sent.
- Why it is needed: the review observed that today's receipt counts logical
  dials and queries, not packets; a bug could exceed the ceiling silently,
  which is exactly what the standing bounds exist to prevent.
- Proposal and reasons: the acceptance requires an "independently checked,
  fail-closed packet/byte boundary for both processes, with headroom for
  close", charged before every send, and says explicitly: if the required
  boundary cannot be provided without new privileges, do not run. A remote
  sender's arrivals at a physical network card cannot be capped by our
  reader, so the boundary distinguishes admitted traffic from interface
  observations and reports any overrun as a violation.
- Risk: without it, no live stage may start at all; with an imperfect one, an
  overrun is possible — hence the stop rule.
- The owner answers in one line: accept the proposed socket-boundary counter /
  require an additional OS-level observation / postpone stage B until a
  stronger boundary exists.

## 6. Protocol facts of circuit relay v2 that matter to us

Plainly: the relay protocol lets us ask a public node to hold a temporary
slot and forward our encrypted traffic, but everything about how much and how
long is decided by each relay and may be missing or tiny. Source: the
engineer's notes from the public specification, read on 2026-12-20
(`.rush/downloads/relay-1b-research-sources/notes.md`; upstream link
https://github.com/libp2p/specs/blob/master/relay/circuit-v2.md). All points
below are OBSERVED in those notes, which are themselves a summary of the
specification and were not re-checked against upstream in this session. The
notes file and the lane reports named in this record live in the local
scratch store of the work tree and are not part of the repository: the
upstream link is the durable source, and the facts that matter are copied
into this section.

- Protocol ids: hop `/libp2p/circuit/relay/0.2.0/hop` (the relay role) and
  stop `/libp2p/circuit/relay/0.2.0/stop` (the target role). The code matches
  exactly the hop id on the protocol list of a dialed peer (stage B work);
  stage A does not dial.
- Reservation: a peer connects to the relay and sends a RESERVE request; the
  relay answers with a status carrying the reservation (expiry, relay
  addresses, voucher) and optionally limits. The client must refresh before
  expiry, and the reservation is valid only while the connection to the relay
  stays open. The voucher is a signed envelope, "advisory for now".
- Limits: the specification defines NO default numbers. `duration` (seconds)
  caps one relayed connection and `data` caps bytes in EACH direction; 0 or
  an omitted field means no limit; on excess the relay resets both streams.
  Relays are meant to support hole punching, so limited duration and data are
  by design; each relay chooses its own.
- Status codes: OK 100, RESERVATION_REFUSED 200 (for example too many
  reservations), RESOURCE_LIMIT_EXCEEDED 201, PERMISSION_DENIED 202,
  CONNECTION_FAILED 203, NO_RESERVATION 204, MALFORMED_MESSAGE 400,
  UNEXPECTED_MESSAGE 401. Typed refusals are exactly what stage B should
  record.
- Discovery is NOT part of the specification: circuit addresses come "out of
  band, using some peer discovery service (eg. the DHT or a rendezvous
  point)". Relay service is meant to be enabled on public hosts only after
  AutoNAT has shown reachability. This is the gap RELAY-1b fills.
- Not stated by the specification: whether the caps count the security and
  multiplexer handshakes (unverified; a live measurement would settle it).

## 7. Risks and unknowns

Plainly: the honest summary is that we do not yet know whether any public
relay will serve us at all, and even a working one will be slow, capped and
disposable.

- Public relays may refuse (status 200/202), cap duration and bytes, or
  disappear; nothing binds an operator to keep a relay running.
- RELAY-0 could not tell refusal from "no relay protocol": all three
  bootstrap hosts ended in the same `relay reservation failed at startup`
  after 53 to 55 s, and the trace does not separate a refusal, a missing hop
  protocol, a closed port or a failed handshake (v1-focus item 28). Typed
  stage-B outcomes are the fix.
- The recorded "2 minutes and 128 KiB per direction" is a historical default
  estimate of common implementations, from the engineer's memory and marked
  unverified in the notes; it is not a measurement of any candidate.
- There is no canonical public list of relay v2 nodes, and the four public
  bootstrap names are DHT entry points, not advertised relays; whether the
  public DHT refers hop-capable peers at all is unknown.
- Whatever a relay carries must remain a carrier only: the end-to-end
  authenticated QUIC stream of our own layer, never any third-party
  encryption, per the owner's word of 2026-12-10. A relayed path that would
  need the relay to understand anything is out of scope.
- A positive result closes nothing by itself: the acceptance's value rule
  keeps a relay on the short emergency-exchange shortlist only after an
  actual grant, usable reported limits and an exact circuit exchange, and a
  negative sample closes this bounded attempt, not the possibility of relays
  elsewhere.

## 8. Decision table for the owner

Plainly: five yes/no questions, each answerable in one line; the
recommendations follow from the acceptance and the notes. Nothing here is
urgent: the leaf stays deferred until the owner says go.

| # | Question, in one sentence | Options | Recommendation |
|---|---|---|---|
| 1a | May stage A use the resolver `1.1.1.1:53` for one A question about `am6.bootstrap.libp2p.io.`? | yes / no / another resolver | Yes — one bounded question, no system resolver, no fallback. |
| 1b | May stage A dial the seed `am6.bootstrap.libp2p.io` (TCP 4001, one handshake, one query, 10 s window) once the answer is pinned? | yes / no / another seed from the public list | Yes — it is the smallest step that can produce the two referral tuples, inside the already approved bounds. |
| 2 | Do you approve the rule that each of the at most two referral tuples is approved or refused individually after stage A reports them privately? | yes / no / pre-approve none | Yes — the acceptance forbids contacting any referred peer without your exact word, and the public relay landscape is unknown, so per-row approval is the safe reading. |
| 3 | Is the fail-closed socket-boundary packet and byte counter an acceptable enforcement of the 256-packet / 64-KiB ceiling, with "do not run" as the rule when it cannot be provided? | yes / require an OS-level observation too / postpone | Yes with the stop rule — the review shows the current receipt cannot prove the ceiling, and the acceptance already says not to run without the boundary. |
| 4 | When stage B code exists and ordinary CI is green, do you want one live row at a time (A once, then B against at most one approved tuple, then the second if needed)? | one at a time / both at once / not now | One at a time — the bounds are per stage, and a negative first row should not spend the second. |

## 9. The recommended order of work when the owner says go

Plainly: finish the offline proof first, then spend each live permission one
row at a time, and stop at measurement.

1. Stage B offline: write the reservation, non-renewing RESERVE, circuit and
   echo code with its loopback CI proof (the seams the acceptance names:
   relay controller and driver events, the receipt, the prepared-dependency
   no-renew gate), plus the wire-boundary counter of row 4. CI proof:
   ordinary targeted CI green on the exact SHA, offline only.
2. Live row A1+A2 (owner rows 1 and 2): one run of the measurement example,
   120 s cap, the receipt printed. CI green first; no product startup; no
   router mapping, no record publication — the isolation rules of the
   acceptance apply.
3. Report the at most two referral tuples privately; the owner fills rows
   B1/B2 (one line each).
4. Live row B1 (if approved): one reservation attempt, stop at first grant,
   then one circuit with the 32-byte echo through the granted relay. Read the
   announced limits; never provoke a reset.
5. Live row B2 only if B1 did not grant and the owner approves it.
6. Record the result in the decision log and stop: no configuration of any
   relay, no path-policy change, no candidate auto-installation — a later,
   separately accepted leaf would add an explicit, default-empty,
   operator-pinned candidate list and a payload path behind native and
   Yggdrasil standby.

Non-goals of this record: no code change, no change of the acceptance, no
run, no network access, no change of the CI selection policy, and no other
document.
