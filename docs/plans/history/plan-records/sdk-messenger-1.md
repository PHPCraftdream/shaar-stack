# SDK-MESSENGER-1 design record (2026-12-20)

Status: design record; the work it designs is delivered, under other names in places (item 142 of
[v1 focus](../../v1-focus.md)). It was written by a read-only lane from the code of `main` at `e7475ce6`
(no command was run, no test was executed). The observations and the names under section 4 are those of that date and
are not a description of the current code; see `docs/guide/sdk-api.md`.
Scenario step advanced: 6 of the end-to-end scenario (an embedded Server hands the stream to one in-process handler),
for a program that is also a Client toward several peers by key alone. Owner words: row of 2026-12-14, point 3,
of the [decision log](../../north-star.md). The engineer spot-checked the central claims against the code:
`PeerError::ComposedUnsupported` (`server/peer.rs:57,194`), `MAX_PEERS = 16` (`:50`), `LANE_QUEUE = 8` (`:349`);
the rest is as reported by the lane and is unproven until its leaf is built.

## 1. The current consumer path, OBSERVED

Everything below is read from the code; line numbers are repo-relative.

**(a) Hold one identity key.** `Identity::generate()` / `Identity::load(path)` / `Identity::load_or_create(path)`; portable secret text via `Identity::export_text` / `from_text` (documented in `docs/guide/sdk-api.md:278-289`). Its public key is `PeerKey::of(&Identity)`; `PeerKey` is the address of a Server and the name of a Client (`docs/guide/sdk-api.md:89`).

**(b) Start a Server with an in-process handler** (exact shape used by `docs/guide/sdk-example.rs:23-36`):
- `Server::builder(identity)` — `crates/shaar/src/startup/facade/server/builder.rs:233`; options `.allow(AllowList)` (`builder.rs:64`), `.bind(addr)` (`builder.rs:115`), `.handler(impl Handler)` (`builder.rs:75`), plus `network`, `fallback`, `publish_address`/`address_key`, `budget(handle, weight)`, `program_totals`, `slow`.
- `Handler` is `Fn(PeerKey, ServiceStream) -> Fut` — the handler **does** see WHICH client key sent the stream, called once per admitted stream, ≤16 per client session (`docs/guide/sdk-api.md:95`).
- `.build()?` then `.start().await?` — `Server::start` at `crates/shaar/src/startup/facade/server/mod.rs:157` returns `RunningServer` with `address()` (`mod.rs:426`), `local_addr()` (`mod.rs:431`), `request_stop()` (`mod.rs:446`), `wait()` (`mod.rs:453`), `shutdown().await` (consumes the handle).

**(c) Start a Client toward one server key** (`sdk-example.rs:39-49`): `Client::builder(identity, server_key)` at `crates/shaar/src/startup/facade/client.rs:171`; `.server_address(addr)` is **required for `Network::Direct`**; `.network(Network::Public)` gives the composed shape where the client needs the key only (it opens the sealed address record / DHT; `docs/guide/sdk-api.md:103`). `Client::start` at `client.rs:246` → `RunningClient::connect()` (`client.rs:551`) and `connect_with_path()` (`client.rs:524`, returns `OpenedStream` with `path()` — Native or YggdrasilStandby).

**(d) Close both.** Preferred: `request_stop()` (sync, idempotent) then `wait()` (resumable); `shutdown().await` consumes the handle (`docs/guide/sdk-api.md:94,102`). For a full messenger there is `Peer::request_stop` (`server/peer.rs:233`) and `Peer::wait` (`server/peer.rs:260`), which joins Server plus every destination Client.

**Configured in code vs ktav.** Builder path: everything in code. File path: `Server::from_config_file` / `Client::from_config_file`, ktav 0.9 (`program_streams`, `program_threads`, `weight`, `soft_streams`, `slow_bytes_per_second` for Server; `server`, `server_address`, `listen`, `network` for Client).

**A program that does both (the messenger, already partially built — `Peer`).** `Peer::start(server)` (`server/peer.rs:151`) starts the caller's built Server and keeps a clone of its identity; `Peer::connect(PeerTarget)` (`server/peer.rs:192`) lazily builds **one Direct Client per distinct destination key** with that same identity clone (`start_client`, `server/peer.rs:336-343`), opens via `connect_with_path` (so an open proves admission), and one stop joins everything. Bound: `MAX_PEERS = 16` destinations (`server/peer.rs:50`), refusal typed as `SdkError::Peer(PeerError::LimitReached)`; a composed Server is refused `PeerError::ComposedUnsupported` (`server/peer.rs:193-195`).

**Budgets, weights, shared Client class — all OBSERVED in code:**
- `ProgramBudget::install(ProgramTotals)` at `crates/shaar/src/startup/facade/budget/mod.rs:247`; `install_with_client_weight(totals, weight)` at `budget/mod.rs:271` — the Client-class weight is installable (INFERRED from name/doc: sets the shared Client-class account's weight).
- Each Server identity registers a weight; a **keyed Client shares the live same-key Server's account, else falls to the shared Client-class account** (`budget/work/runtime/admission.rs:4-27`, `migrate.rs:2-30`). So a Peer's outbound Clients (same key as its Server) already share the Server's account — the owner's "simple variant" is implemented for the Direct shape.

## 2. The messenger scenario (7 observable steps)

Two programs, Alice and Bob; each holds one Ed25519 key, publishes under it (composed shape), and dials several peers **by key alone**.

1. **Boot.** Alice's program builds one Server with a handler and starts it as a Peer under her key; the outbound allowlist of her Server contains exactly the keys she intends to accept (Bob's, Carol's). OBSERVED shape (`sdk-example.rs:64-72`).
2. **Dial by key.** Bob, knowing only Alice's key, opens a stream to Alice; the message "hello" reaches Alice's handler; Alice's handler sees `Bob_key` on the stream and answers "hi Bob". Both directions work (a second stream or full-duplex use).
3. **Several peers.** Bob holds lanes to Alice and to Carol concurrently, ≤16 destinations, each its own Client and bounded queue (LANE_QUEUE 8, `server/peer.rs:349`).
4. **Peer away and back.** Carol's program stops; Bob's open to Carol fails with a stream/EOF error. Carol restarts under the same key; Bob dials again and the open succeeds.
5. **Disallowed peer refused.** Eve, not on Alice's allowlist, dials Alice; the Server refuses her before her bytes ever reach the handler (`docs/guide/sdk-api.md`, allowlist denies everyone not listed).
6. **Key-only discovery.** Neither side stores a numeric address: the composed Client finds each peer through the Mainline record / sealed address record; direct QUIC first, Yggdrasil standby when direct is blocked.
7. **Clean shutdown.** Alice's program: one stop request; Server and all destination Clients join; the other ends' streams see EOF.

## 3. The gap (OBSERVED / INFERRED per item)

| Item | Status | Evidence |
|---|---|---|
| Same key as Server and Client in one process | **Supported, OBSERVED** — `Peer` keeps a clone of the Server identity and builds Clients with it (`server/peer.rs:153,336-337`); budget routing is built for it (`admission.rs:4-27`). The composed multi-instance fixture shows two keyed Servers, distinct keys, one process (`docs/guide/sdk-api.md:352`). One key, Server+Clients, is the same mechanism. |
| One Client per peer vs pool | **OBSERVED** — one lazily started Client per destination, reused (`server/peer.rs:181-191`); good. |
| Dial **by key alone** | **THE GAP, OBSERVED** — `PeerTarget` requires a numeric `SocketAddr` (`server/peer.rs:85-105`); a composed Server is refused `ComposedUnsupported` (`server/peer.rs:193-195`). A direct-only Peer cannot do the owner's scenario (key-only dialing, discovery, Yggdrasil standby). |
| Reconnect | **INFERRED gap** — `run_lane` (`server/peer.rs:394-414`) keeps one Client per lane; nothing restarts a Client whose session died, and there is no retry policy. Whether `connect_with_path` on a degraded Client redials itself is UNVERIFIED. |
| Per-peer allowlist and discovery by key | **PARTIAL gap** — the allowlist is fixed at Server start (read once at startup, `docs/guide/sdk-api.md:91`); a messenger that meets a *new* peer at runtime must have listed it beforehand, or rebuild the Server. `AllowList::text_with/text_without` (`facade/peers.rs:104-131`) only edit text files; there is no live admission API. INFERRED: dynamic allowlist addition is a separate decision (security-sensitive). |
| Handler sees WHICH peer key sent a stream | **OK, OBSERVED** — `Handler(PeerKey, ServiceStream)`; only allowlisted keys ever get a handler call (Endpoint::accept returns only allowlisted peers, `docs/guide/sdk-api.md:323`). |
| Message framing | **Application's job, OBSERVED** — streams are raw bidirectional bytes; the guide states "frame your messages when truncation matters" (`docs/guide/sdk-api.md:212`). No framing helper exists. For a messenger this is the second-biggest ergonomics gap. |
| Backpressure per peer | **Bounded, OBSERVED** — 256 KiB/stream and 1 MiB/connection QUIC windows, 16 streams per client session, lane queue of 8, `MAX_PEERS` 16, program budget status-3 refusal. No per-peer byte-rate control except the optional slowdown pair. |
| Limits per program | **OBSERVED** — `ProgramBudget`/`ProgramTotals`, weights per Server key, shared Client class (section 1). |

## 4. The minimal SDK surface (all PROPOSALS — nothing in the code today shows these names)

**P1 — key-only destinations: allow composed Peers.**
Extend `PeerTarget` with `PeerTarget::published(key: PeerKey)` (key-only; the Client resolves the sealed record/DHT). `Peer::connect` keeps `ComposedUnsupported` only for *Direct Peer dialing a composed target* mismatch; instead the Peer's Server config determines the Client network: a composed Peer builds composed destination Clients (`Network` copied from the Server's config, plus `address_key` plumbed through the builders already in `ClientBuilder` — `client.rs:99`). No new mode, no new config file field. Layers: facade builds the Client; the existing composed Client role owns discovery/path policy; nothing below the facade changes.

**P2 — reconnect the lane, not the program.**
Give the lane a single behavior change (PROPOSAL): when a lane Client has ended (joined/failed), the next `connect` for that key rebuilds it instead of returning `Closed`; add `PeerError::PeerDown` (or reuse the open's own error) so the app can distinguish "peer away" from "limit reached". Deliberately NO automatic background retry: the app decides when to redial (step 4 stays explicit and testable).

**P3 — optional outbound allowlist growth.**
`AllowList` already builds from any key set before `build()`; keep that as the only admission path in this slice. A `Server::admit(key)` live API is NOT added (section 6 risk). The scenario's "disallowed peer refused" works with the fixed list.

**P4 — a thin framing helper (optional leaf).**
A `mesg` module: one length-prefixed message type over `ServiceStream` (`send(&[u8])` / `recv() -> Vec<u8>` with a max-message bound). PROPOSAL only; it removes the per-application framing bug class. If the owner prefers zero new API, framing stays with the consumer (documented).

**Unchanged:** `Server`, `Client`, `Handler`, `ServiceStream`, budgets and weights, `Peer`'s start/connect/stop/wait lifecycle shape, all ktav schemas, the wire protocol `shaar/tcp/2`.

## 5. Acceptance (each runs in ordinary CI on loopback or existing in-process fixtures; no live network)

1. **Boot:** build+start a composed Peer fixture (loopback bootstrap like `facade/tests/composed/instances.rs`); expected: `Peer::address()` returns the Server key, `local_addr()` is `Some`. Hand-derived: `Peer::start` stores `server.address()` (`server/peer.rs:152`).
2. **Dial by key:** Bob-Peer `connect(PeerTarget::published(alice_key))`, send `hello`, assert Alice's handler reply contains `hello <bob_key>`. Hand-derived: handler gets `(PeerKey, ServiceStream)`; echo shape of `sdk-example.rs:26-33`.
3. **Several peers:** connect to two in-process peer Servers; assert two distinct lanes (`destination_count` oracle exists, `server/peer.rs:319`), a 17th returns `PeerError::LimitReached { limit: 16 }`.
4. **Away and back:** stop the Carol fixture, assert the open fails with the peer-down error (expected value: typed error, not `LimitReached`), restart it, assert the next `connect` succeeds and the lane Client was rebuilt (Client count back to one).
5. **Refused peer:** Eve key not in allowlist; expected: `connect_with_path` fails (admission refused), Alice's handler is never invoked (handler-call counter stays 0).
6. **Key-only discovery:** the composed client resolves the in-process record; assert `OpenedStream::path() == StreamPath::Native` on loopback (only possible path in the fixture, mirroring `SDK_CONSUMER_COMPOSED_PATH=native`).
7. **Shutdown:** `request_stop()` + `wait()`; assert the Server outcome returns and every lane join resolves; peers of a stopped program observe EOF on their open streams.
NOT claimed: real NAT traversal, public DHT discovery, Yggdrasil standby in the fixture (a standby path assert needs a controlled-network fixture or live run — outside ordinary CI).

## 6. Non-goals and risks

- **Breaks v1 non-goals if added:** multiple published services behind one key; a new protocol; GUI; automatic background reconnect (changes failure semantics); live allowlist mutation (a security surface: admission is currently decided once, reviewed at start).
- **Security invariant (binds every leaf):** the handler sees a stream only from a key in the allowlist — hold this in the composed lane exactly as the Direct Endpoint does; a key-only dial must not weaken inbound admission. Outbound targets never enter the inbound allowlist (already the rule, `server/peer.rs:12-14`).
- **Resource bounds:** per-peer (16 streams/session, 256 KiB window, lane queue 8) and per-program (`MAX_PEERS`, `ProgramBudget`) all carry over unchanged; the composed lane must inherit the same gate so a fleet of peers cannot bypass status-3 refusal.
- **Key reuse as Server and Client, one identity:** no observed cryptographic risk — the same key is already used for outbound Direct Clients under `Peer`; QUIC/TLS keys are derived per session. INFERRED risk to check in the composed case: the Yggdrasil "key already in use by a live transport" guard (`docs/guide/sdk-api.md:352`) — if the Server and a same-key outbound transport both bring up Yggdrasil under one key, start may collide. This needs a fixture test before merging P1. UNVERIFIED.

## 7. Leaf plan (order; each ≤700 lines/file, ≤7 items/dir)

1. **MES-1 (P1): composed PeerTarget.** Files: `crates/shaar/src/startup/facade/server/peer.rs` (near limit — split lane logic into a sibling file), `server/builder.rs`; tests in `facade/tests/composed/`. Non-goals: no reconnect, no new config. Tests: acceptance 1, 2, 3, 5, 6, 7. **Blocks everything.**
2. **MES-2 (P2): lane rebuild on peer return** + typed peer-down error. Files: `server/peer.rs` (or its new split), `PeerError`. Tests: acceptance 4; regression test for the Yggdrasil key-reuse collision (section 6). Can run **in parallel with MES-1** only after MES-1's API lands; otherwise sequential.
3. **MES-3 (P4, optional): message framing helper.** New small module (new file, new tests dir — mind the 7-item cap in `facade/`). Parallel lane, independent of MES-2.
4. **MES-4: guide update** (`docs/guide/sdk-api.md`, `sdk-example.rs` messenger function extended to the composed shape; guide tests run the example verbatim). After MES-1/2.

## 8. Questions for the owner

1. **Should a messenger dial by key only, using the normal composed path (DHT discovery, Yggdrasil standby)?** Context: today the ready-made `Peer` works only with a direct address; key-only needs the composed shape. Options: (a) extend `Peer` to composed (my recommendation — smallest, reuses everything), (b) leave `Peer` direct and let apps compose `Server` + `Client` themselves (works today, but the app writes ~30 lines of glue per peer).
2. **When a peer goes away and comes back, should the program redial itself, or should the SDK retry in the background?** Context: a failed stream is already a typed error. Options: (a) app redials by calling `connect` again (my recommendation — simple, predictable), (b) SDK retries with a fixed policy (convenient but hides failures and needs timeout settings).
3. **Can a program accept a brand-new peer key while it is running, or must all peer keys be known at start?** Context: today the allowlist is read once at startup. Options: (a) keys known at start (my recommendation for now — safest), (b) add a safe "admit this key while running" call later as its own leaf.
4. **Should the SDK provide message framing (send/receive whole messages) so every messenger doesn't write its own?** Context: streams today are raw bytes; truncation bugs are likely. Options: (a) add one small helper (my recommendation), (b) leave it to apps, documented in the guide.
5. **Is 16 peers per program the right limit for messengers?** Context: today's hard bound is 16 destinations per `Peer` and 16 streams per peer session. Options: (a) keep 16 (my recommendation — a program can run more Peers/keys if needed), (b) raise the bound (touches limits and tests).

## 9. What I could not verify

- Whether a degraded (not stopped) `RunningClient`'s `connect_with_path` re-establishes a dead session by itself — code not traced into the composed role's dial loop; MES-2's design depends on it.
- The Yggdrasil same-key collision risk (section 6) — no fixture or test observed covering Server + same-key outbound transport in the composed shape.
- Exact `shutdown()` definition lines on `RunningServer`/`RunningClient` (grep pattern missed the definition; its behavior is documented and exercised in tests at `facade/tests/direct/lifecycle.rs:98-119`, so I take existence as OBSERVED via tests and docs, exact line INFERRED).
- CI run receipts for any of the acceptance tests in section 5 — none exist yet; all expected values are hand-derived from code, not from executed runs.
## 10. Design update after two further read lanes (2026-12-20)

OBSERVED by the two lanes (read-only, nothing executed; the engineer has not re-read every line):

1. **The guard.** A process-wide registry of Yggdrasil transport keys (`shaar-ygg-core/src/registry.rs`, `transport.rs`) allows one transport per key ("one key is one address"). Both composed roles run the same `run_startup` (`startup/resources/start.rs`), so a composed Client under key A cannot start while the composed Server under key A is live, and two same-key composed Clients cannot coexist either (`KeyInUse`, observable in `startup/facade/tests/composed/instances.rs`). Section 4, proposal P1 ("a composed Peer builds composed destination Clients with the Server's identity") is therefore NOT buildable as written.
2. **The seam.** Relaxing the registry is rejected: it protects the one-key-one-address invariant, and a second same-key Mainline node would publish the record twice. The accepted direction is an attached Client role that dials through the live Server's own stack. Decisive fact: a live Server has already taken the native endpoint and the Yggdrasil payload out of the shared slot, so the attach needs a read-only handle created in the Server role, and the Server's shutdown must wait until every attached clone is gone (the close path unwraps the owning `Arc`). `Peer::request_stop` and `Peer::wait` already stop and join every lane before the Server.
3. **Open design points** (to settle in the code leaves, not here): how the shared generation drives non-`Send` role futures; how the Yggdrasil standby dial is shared (the Server's accept side needs `&mut`, the Client dials through `Arc`): forward dial requests through a bounded channel served inside the Server task, or ship the first attached slice without standby; the attached Client's streams are charged to the same-key Server's account (the budget already routes a keyed Client there).

Leaf plan after the update (ordered): **MES-0** (a composed `Peer` accepts Direct targets, and `Peer::resolve(key)` looks the record up through the Server's own composition; loses key-directed punching, relay and standby on the dialed leg; it serves peers that are directly reachable), **MES-1a** (the handle and the close gating, no behavior change), **MES-1b** (the attached Client role), **MES-1c** (`Peer` wiring and a key-only target, eight loopback tests), then **MES-2** (lane rebuild when a peer returns), **MES-3** (optional framing helper), **MES-4** (the guide). The acceptance sentence of MES-1c: one process running one composed Server under key A can, through the `Peer` surface, dial another composed Server by key alone and exchange handler streams over a direct path, with the Server's handler, allowlist, budget and publication untouched. Not claimed by any of these leaves in ordinary CI: punching, standby fallback and real DHT latency (loopback uses direct candidates).

## 11. Design update after the third read lane, MES-1E (2026-12-20)

OBSERVED by the lane (read-only; nothing executed):

1. **Hosting.** One process-wide generation owns one host thread with one `LocalSet`; every role future (not `Send`) lives there and only `Send` handles cross threads (`Running<T>`, oneshots). An attached Client role can be admitted as a SIBLING role through the same `spawn_with_role`, with a `Send` handle (a bounded `mpsc` of open requests), so the hosting needs no change. Serving the dial inside the Server's own `select!` is rejected: an awaited dial (10 s handshake bound) would stall the accept loop.
2. **Yggdrasil standby cannot be shared for a destination outside the Server's allowlist.** The Server's payload endpoint dials only keys on its inbound allowlist, its carrier is bound to exactly those keys, and the bridge answers only them; a messenger's destination (Bob) is not on Alice's inbound allowlist. A split of the `&mut` accept side would not help. Real standby needs one payload endpoint per destination or dynamic carrier bindings in our own crate `shaar-ygg`: larger, deferred. The first attached slice is therefore **native-only**: key-only resolve, direct QUIC and the NAT punch, no relay phase, no Yggdrasil standby (the code path exists: `MissingYggDialer`). The library sources prepared by the backend recipe are not touched by any option.
3. **Native endpoint.** The Server's serving side holds `SignaledEndpoint` by value, not behind an `Arc`, so it cannot be shared; the inner `iroh::Endpoint` is cloneable and a `ProbeHandle` already dials through it while the accept loop runs. The attached role gets a dial handle of that kind (never an `Arc<SignaledEndpoint>`, so no new exclusive-close orphan). Risks: outbound sessions take permits from the Server's shared admission pool (32 sessions per program, inbound plus outbound); a punch registration is refused when the destination is already on the Server's allowlist (the punch then silently disables); the attached role must not start a second router-mapping keeper or a relay reservation.
4. **Close.** An attach gate (an atomic count with a notification) is created with the live Server parts; every attached role holds a guard; the Server's close awaits zero (bounded, 2 s) before its owners are restored and the shared resources shut down. `Peer::request_stop` and `Peer::wait` order the lanes, but the Server closes on its own stop signal concurrently, so the gate is the real serializer.

Revised leaves (strictly ordered, no safe parallel code pair): **MES-1a** (the attach gate and the native dial handle, no behavior change: a loopback role test sees the gate count 0, 1, 0 and the Server close returns only after the guard drops; several files are at the 700-line cap, so the handle goes in through a same-size extraction), **MES-1b** (the attached Client role, native and punch only: one loopback stream to a destination Server, reply `64 hex of A | payload`, path native), **MES-1c** (`Peer` wiring and `PeerTarget::by_key`: `destination_count` 1, `opened.path()` native, the destination handler hit once, the 16-destination bound unchanged), **MES-1d** (the guide). Defaults taken without the owner (reported to him): the first attached release has no Yggdrasil fallback on the dialed leg, and outbound sessions share the Server's 32-session pool. Ranked alternatives if the attached slice is rejected: MES-0 only as a documented limitation (a derived second transport key and a two-key recipe are rejected: the destinations' allowlists name the Server key).

## 12. Delivered (2026-12-20 and 2026-12-21)

The leaves of this record are delivered and merged into `main` (`a2e187f7`, CI run 50691852786; `02f59ddd`, CI run 50691881051; ordinary targeted CI green on ubuntu and windows on each exact SHA). MES-0: a composed Peer accepts Direct targets and `Peer::resolve`. MES-1a: the attach handle and the gated close of the Server. MES-1b: the attached Client role. MES-1c: `PeerTarget::by_key` — one record lookup through the Peer's own Server composition, then a native candidate walk, with the bounds of 30 s for the lookup, 20 s for the total walk and 10 s for the handshake per candidate; native only, with no key-directed punching, relay or standby on the dialed leg. MES-2: `PeerError::PeerDown` for a Direct destination that went away, and the Direct lane is rebuilt by the next `connect`; no timer and no retry loop; a Direct denial stays a typed denial; the attached role keeps its lazy re-dial and its `SdkError::Forward(..)` errors; the lane machinery moved to `facade/server/lane.rs`. MES-3: the optional `Framed` message helper. MES-4 and MES-5: the guide `docs/guide/sdk-api.md` (the by-key section, reciprocity of allowlists, publication default, wait and drop behavior, causes of `Closed`, the queue bound of 8); MES-5 also fixed a consumer-visible hazard: a failed first build of a destination now frees its slot, so failed dials to momentarily down peers no longer exhaust `MAX_PEERS = 16`. Each leaf passed an independent read-only review before its push; the reviews found and fixed, among others, a denial turned into `PeerDown`, an unjoined lane task and a slot leak. Not claimed by these leaves in ordinary CI: punching, standby fallback and real DHT latency (loopback uses direct candidates), and any live run on a network. A consumer review that wrote the shortest program from the guide alone found the MES-5 hazard; the remaining items were guide sentences, now written.

Open: none of the leaves of this record; the live proof of a punched or relayed dialed leg is outside this record.
