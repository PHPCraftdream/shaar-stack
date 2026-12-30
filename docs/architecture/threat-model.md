# Sha'ar Stack v1 Threat Model

Status (2026-12-24, reference tree `b3fdd58d`): the SDK, the Server, the Client, the native
QUIC path, Mainline publication and lookup, libp2p signaling, the Yggdrasil adapter and
the messenger example exist. Ordinary CI builds and tests them. There has been no release.
[Limits and evidence](../guide/limits-and-evidence.md) records what ran and what did not.

This document states requirements, controls and remaining risk. It is not a complete
audit. Each invariant in §6 has its own status. A status of "shown" means that the named
test or CI step checks the stated oracle. The reference full run is CI 51632257884
(Linux and Windows) on the tree of `b3fdd58d`. Tests marked `#[ignore]` run only where a
CI step runs them explicitly.

The Yggdrasil backend is a native Rust core: the pinned Yggdrasil-ng revision
`c9a54f1587bb133a06072596484c972a336db0d2`, patched for lifecycle, behind
`shaar-ygg-core` ([source record](../verification/rust-ygg.md)). The former yggdrasil-go
c-archive FFI model is superseded and is not part of the product.

## 1. Scope

The model covers Sha'ar Stack v1: the SDK crate `shaar`, the transports `shaar-ygg` and
`shaar-ygg-core`, `shaar-p2p` (libp2p signaling), `shaar-platform` (operating system
calls), `shaar-server`, `shaar-client`, the messenger example
(`crates/shaar/examples/messenger`), the Mainline DHT, optional pkarr relays and ktav 0.9.*
configuration. Out of scope: physical security of the host, security of the OS
environment, and exploitation of vulnerabilities in upstream libraries (counted only as a
supply-chain risk).

Topology: a node has a single Ed25519 seed that gives the iroh EndpointId, the Mainline
record key, the Yggdrasil `200:…` address and the libp2p PeerId. A program may hold several
such seeds. The Client listens on loopback TCP, or the program calls the SDK. The Server
checks the Client key against its allowlist and accepts an authenticated QUIC stream
(QUIC is Client to Server). It then opens a TCP connection to one fixed loopback target,
or hands the stream to one in-process handler of the embedding application. n0
infrastructure (DNS, iroh relay) is disabled. Data path priority: direct QUIC, then
Yggdrasil standby.

libp2p relay, two states. Today a libp2p relay never carries application data; it is used
for signaling only. Without a configured relay (the default) a node runs no libp2p
carrier and opens no signaling TCP listener. The owner's decision of 2026-11-26 allows a public relay as a backup
data path, never as the primary one. No such adapter exists. It may ship only with its
own oracle (see I5).

## 2. Assets

- **A1. Ed25519 seed** — full compromise: the attacker becomes the identity in all four
  networks (EndpointId, pkarr key, Ygg address, PeerId), can impersonate the node
  and sign pkarr records.
- **A2. Target service** — an internal TCP service on 127.0.0.1 behind the server; access
  to it = access to the protected backend. For an embedded Server the asset is the
  in-process handler and what it can do.
- **A3. Authenticated session** — the established client↔server channel; spoofing or
  joining it exposes/corrupts application traffic.
- **A4. Addresses and IP privacy** — the node's real addresses/topology; disclosure via
  pkarr records, the signaling exchange, relay/Ygg metadata.
- **A5. Availability** — the node's ability to accept/establish connections; not protected
  against volumetric attacks (see §3), protected against exhaustion of internal resources
  (queues, threads, descriptors).
- **A6. Messenger data** — the set of own private keys, the contacts' public keys and the
  message history.
- **A7. Other secrets** — the address key of the encrypted publication, passwords, and
  passwords inside Yggdrasil peer URIs.
- **A8. The user's network** — the home router's port mappings, and the reputation of the
  user's public address.

## 3. Trust boundaries

**Trusted:**
- the Rust runtime, the operating system;
- the pinned backends and their cryptographic dependencies, as integrated. Source
  pinning alone does not establish their suitability. The Yggdrasil core is used with the
  registry `salsa20` crate, not with the upstream SIMD fork;
- upstream cryptography: QUIC/TLS of iroh (authenticated encryption on endpoint keys),
  Ed25519, the libp2p noise protocol, pkarr signatures, Argon2id and ChaCha20-Poly1305;
- the local user who owns the key file.

**NOT trusted:**
- Mainline DHT nodes — arbitrary responses, poisoning, replay;
- public Amino DHT relays — metadata observation, drops, delays;
- home routers and other devices on the local network, DNS resolvers, pkarr relays and
  the routers that answer a trace (see §3.1 to §3.4);
- callers of the own node and the own relay, before their key is proven (see §3.9);
- Yggdrasil peers — delays, drops, metadata, replay of records;
- any DHT record **before** verification of signature, freshness, and size limits (the
  budget is a contract to be confirmed by P01; see I6);
- addresses obtained from the DHT, before the peer key is verified;
- a remote peer before its key is verified (client — the known server key; server — the
  allowlist);
- an admitted peer, for everything except its identity: it may send malformed, excessive
  or misleading data.

**Explicitly NOT defended (out of scope):**
- compromise of the OS or of the legitimate client, including reading the key from
  process memory;
- a global observer correlating traffic across all networks;
- guaranteed NAT traversal — connectivity is best-effort;
- volumetric DDoS on public addresses (only bounded internal resources are defended).
  A small amount of traffic that exhausts an internal bound is in scope;
- anonymity of any kind.

Paths below are relative to `crates/`. "Messenger" means `shaar/examples/messenger`.

### 3.1. Router mapping and router answers

- **Assets:** A4, A8.
- **Threats:** a router or another local device gives a false or malformed answer; a mapping
  stays open after the program ends; a mapping exposes the QUIC port.
- **Controls:** `shaar/src/network/signaling/ports/`. Requests go to the system's gateway.
  Answers are bounded in size and time; PCP answers must echo a nonce; the UPnP control
  address must be the gateway. The program tries to release its mappings on joined
  shutdown. Composed CLI roles ask by default and `SHAAR_ROUTER_MAPPING=off` disables it.
  The library, SDK builders and direct-only roles default to no mapping.
- **Remaining risk:** these protocols do not authenticate the router. A false answer can
  put a wrong address into the record, which costs a peer a failed dial. A router may
  ignore the lease or the release, so a mapping can stay.

### 3.2. Birthday trial

- **Assets:** A5, A8.
- **Threats:** a burst of sockets and small datagrams exhausts ports or descriptors of this
  host; a dishonest contact directs the datagrams at another party.
- **Controls:** `shaar/src/network/signaling/spray/`, `shaar/src/startup/role/server_close/`.
  The trial runs only after ordinary punch rounds fail and the NAT measurements qualify.
  Only a peer on the authenticated signaling link can offer or answer it: a pinned Server
  or an allowed key. Caps of one trial: 4096 sockets, 256 probes, 64-byte datagrams, 1 MiB
  sent, 20 s (defaults 3000 sockets and 200 probes). One trial per peer in 10 minutes,
  and one hard side (the side that opens the sockets) at a time in the whole program.
  Loopback, link-local, multicast and broadcast destinations are refused.
- **Remaining risk:** probes go to the address that the contact names. The product cannot
  check that the address belongs to the contact.

### 3.3. Name resolution of bootstrap hosts

- **Assets:** A4, A5.
- **Threats:** a false DNS answer sends the node to other bootstrap nodes; a resolver
  learns which names are asked; the step down to the system resolver loses encryption; the
  stored answers are read or changed by another local program.
- **Controls:** `shaar/src/startup/preflight/`. Encrypted resolvers (DoT, DoH) first, with
  two independent witnesses of one address. `network.bootstrap_dns` is `auto` by default,
  `verified` (no step down) or `system`. Records are signature-checked whatever node
  delivers them (I6).
- **Remaining risk:** in `auto` the step down to the system resolver is reported only by one
  log line for each name it answered. A user who reads no log does not notice it. Agreed
  answers are kept on disk for one week in plain text; anyone who can write that file can
  choose bootstrap addresses.

### 3.4. pkarr relays and the trace toward root name servers

- **Assets:** A4.
- **Threats:** a relay sees the caller's IP address and the key it asks for, withholds a
  record or serves an old one; the trace reveals to the path that the program runs; a
  false ICMP answer names a false next router.
- **Controls:** pkarr relays are off unless `network.mainline.pkarr_relays` names them
  (`shaar/src/native_discovery/runtime/publisher/relay/`): HTTPS except on loopback, no
  redirects, bounded body and request rate, the same record checks as for the DHT. The
  trace (`shaar/src/network/signaling/ports/trace/`, `shaar-platform/src/trace/`) belongs
  to router mapping: at most four probes toward one of three root name server addresses,
  at most four walks in one process.
- **Remaining risk:** the metadata above is visible to the relay and the path. ICMP answers
  are not authenticated.

### 3.5. Password-protected files

- **Assets:** A1, A6, A7.
- **Threats:** guessing the password offline on a copy of the file; an old plain copy
  survives; the password is seen on the command line.
- **Controls:** `shaar/src/identity/store/seal.rs` (Argon2id, default 64 MiB and 3 passes,
  bounded cost, authenticated header), `shaar/src/identity/provision/password.rs`,
  messenger `src/store/vault.rs` and keys backup `src/runtime/owner/share/backup.rs`. The
  messenger window delays each wrong password, up to 30 s. A password longer than 1024 bytes
  is refused from every source of the command line. A contact that an import adds to an
  address already held waits for an accept. A rewritten configuration file, which can hold a
  peer password, is never more open than the original.
- **Remaining risk:** offline guessing is limited only by the cost of Argon2id and the
  strength of the password; the window delay does not apply to a copy. `key encrypt` does
  not erase old blocks, snapshots or backups. `--password` is visible in process lists.

### 3.6. Key rotation

- **Assets:** A1, A3.
- **Threats:** a proof used for another contact or later; a contact loses the new address;
  a contact names a key that it does not own.
- **Controls:** `shaar/src/startup/facade/server/flex/rotation/`, messenger
  `src/core/rotation/`. The proof is signed, bound to one audience and a time window; an
  offered key is not admitted until the move is accepted or the new key greets.
- **Remaining risk (known limit, [design record](../plans/history/plan-records/flex-messenger.md)
  section 6):** an accepted contact can still name a key whose owner also admits us. A
  countersignature by the target key is a later protocol change. A rotation does not
  revoke a stolen seed for those who did not move.

### 3.7. Messenger window and its bridge

- **Assets:** A1, A6.
- **Threats:** text from a contact runs as script; the page is replaced; a password crosses
  into the web view.
- **Controls:** messenger `src/window/` and `assets/`. One embedded page under a strict
  content policy; navigation and new windows are refused; messages are checked for source,
  size and prefix, and password messages do not reach the command parser. In every build
  the messenger refuses environment names that begin with `WEBVIEW2_`.
- **Remaining risk:** the password passes through the web view, whose copies cannot be
  wiped. The web view runtime is trusted. Registry policy for the web view runtime,
  including user and machine scope, is also trusted and is not checked. The window is
  verified only by the smoke test and tests of the parts that need no window.

### 3.8. Several addresses of one device

- **Assets:** A4.
- **Threats:** contacts, or anyone who knows two keys, find that two addresses are one
  device.
- **Controls:** each address has its own key.
- **Remaining risk:** separate keys do not hide the network. All addresses of one device
  lead to the same public IP address, and an unsealed record lists the same addresses.
  Contacts can compare them.

### 3.9. What a Client discloses in the DHT

- **Assets:** A4.
- **Threats:** anyone who knows a Client's public key, such as a Server operator or a reader
  of an allowlist, looks up where the Client is.
- **Controls:** a plain Client publishes no record, composed or direct-only, so there is
  nothing to look up (`shaar/src/startup/preflight/`).
- **Remaining risk:** a `Peer`, or any program that also serves, publishes its record, sealed
  only with an address key. A composed Client still queries the DHT: the nodes it asks see
  its IP address, the key it looks up and, from its address vote, its own key's target.

### 3.10. Bounds before authentication

- **Assets:** A5.
- **Threats:** unauthenticated packets, possibly with forged sources, hold every pending
  handshake; oversize or malformed input stops an endpoint.
- **Controls:** `shaar/src/network/admission/`: pending handshakes are capped at the session
  limit (at most 32) for each endpoint, with a 10 s handshake deadline and a 5 s idle
  timeout; they take no live session place. From half of the places upward an unproven source
  address must prove itself first (QUIC Retry), and one proven source holds only a part of
  them. A datagram too large for the receiver is dropped and the endpoint stays open.
  Parsers check lengths before they allocate.
- **Remaining risk:** an attacker with many real addresses can still hold the pending places
  until their deadline.

### 3.9. Own node: the Yggdrasil listener and the relay of a Server

Both are off unless the configuration or the program asks for them. Each opens a TCP port
that anyone can reach.

- **Assets:** A4, A5.
- **Threats:** a stranger uses the node or the relay; a party that recorded the opening
  message of a device shows it as its own; silent connections take the places of the
  owner's devices; a removed contact goes on using a link that is up; the operator or a
  peer of the node learns who talks to whom.
- **Controls:** the recipe `.github/probes/ygg/patches/`, `shaar-ygg-core/src/transport.rs`,
  `shaar-p2p/src/carrier/relay/server/`, `shaar/src/startup/resources/start/ygg_start.rs`.
  Only named keys,
  by default the living contact list of the Server; an empty list admits nobody. A
  Yggdrasil link counts as a device, and gets traffic for its key, only after it has signed
  a fresh number on that link within 6 s; this holds for dialed peers too. The relay learns
  the key from the Noise handshake. 32 incoming connections for all listeners and 32 for the
  relay; the handshakes of one IPv4 address or IPv6 /64 hold at most 8 of them. One link per
  key and direction. A key that is removed or refused is refused at once and loses its link;
  a session that its removal kept keeps the link to the node until it ends. The relay bounds
  reservations, circuits, their time and their bytes. Both carry ciphertext between other
  peers.
- **Remaining risk:** a party that stands between two ends and passes everything on in both
  directions is on the path and is not told apart. A flood from many addresses, or from
  behind the address of the owner's device, can keep new devices out while it lasts; links
  that are up stay. The node and the relay see keys, addresses, times and volume. A node that
  also dials public peers forwards for the public mesh. An allowed device can use its whole
  link budget.

## 4. Separation of responsibilities

**Upstream provides (requirement: cryptographic primitives are standard crates, and `_tls`
validation is not disabled):**
- QUIC/TLS authenticated encryption on iroh endpoint keys;
- libp2p noise encryption and identification;
- pkarr record signing/verification;
- Yggdrasil encryption of the `200:…` channel.

**The application owns** formats and protocols built from those primitives: the key file
and its sealed form, the sealed address record, the messenger vault, keys file and journal
frames, and the rotation proof. No primitive is written in this repository, but these
formats need their own review.

**The application must provide:**
- allowlist check of the client **before** any connection to the target or call of the
  handler (I1);
- path policy: libp2p carries no application data; Yggdrasil in `signal` mode is
  signaling-only (I5);
- resource limits and bounded admissions (I8);
- key storage: atomic creation, permissions, absence from logs (I3, I4);
- validation of the ktav config before any network action (I2);
- handling of untrusted DHT records: signature, size, freshness, replay (I6);
- adapter-boundary safety over the native core (I9). Unsafe code exists only in
  `shaar-platform`: the Windows key-file ACL, the file dialog and the trace;
- supply-chain and CI hygiene (I10).

## 5. Semantics of a single seed across multiple protocols

- **Exact linkability.** Public identifiers in all four networks are derived from one seed
  in a mathematically deterministic way. Given a known public key (or given available
  joint observations), the identifiers are linkable to a single identity;
  deterministic addressing is not necessarily reversible — *all* identifiers cannot be
  recovered from one observed address (e.g. only the Ygg address). Compromising the seed
  compromises all networks. **No anonymity is claimed or provided.**
- **Known-key authentication.** The client must verify *the specific* public key of the
  server (pinned/allowlisted), not "any valid TLS certificate". The server must
  verify the client key against the allowlist before connecting to the target. Otherwise
  a MITM with a valid self-signed certificate succeeds.
- **Key rotation.** A Server can move a chosen contact to a new key with a signed proof
  (§3.6). The signature algorithm does not change.
- **Publicity of a pkarr record ≠ privacy of the system.** A record (size limits are a
  contract to be confirmed by P01; applied according to the actual budget of the
  structure/field and record overhead) may
  publish relay addresses or IPs; publishing an address into the DHT reveals the existence
  and address of the node to the entire DHT — this is an accepted decision, not a
  vulnerability, but it does not waive the requirements of I4/I6.
- Consequence for the threat model: compromise of the pkarr key = compromise of A1 (same
  seed).

<a id="invariants-ii10"></a>

## 6. Invariants (I1…I10)

Each invariant: statement, threat reality, oracle (the observable verification point),
status. Test names are functions under `crates/shaar/` unless a path says otherwise. The
controls SEC-* are defined with their own status in
[the verification plan](../verification/security.md).

### I1. Allowlist before target
- **Statement:** the server opens no TCP connection to the target, and calls no
  in-process handler, until the remote party's key matches an allowlist entry.
- **Threat:** anyone on the network who can reach the server's QUIC port gains arbitrary
  access to the internal service (A2).
- **Oracle:** a TCP connection counter on a test target and a call counter on the handler;
  zero of both for an unauthorized client.
- **Status: shown.** `a_key_outside_the_allowlist_reaches_neither_the_handler_nor_the_target`
  (`src/startup/facade/tests/direct/targets.rs`);
  `a_denied_outbound_never_reaches_the_destination_handler`
  (`src/startup/facade/tests/composed/messenger.rs`).

### I2. Config validation before network; errors without secrets
- **Statement:** any invalid ktav 0.9 configs and CLI arguments are rejected before the
  first network action; error messages contain no seed, private keys,
  or tokens.
- **Threat:** starting with an unsafe configuration (an externally open listen, the
  allowlist disabled); a secret leaking through error text.
- **Oracle:** the process exits with failure before any socket is opened; diff of the
  error output to confirm absence of the secret.
- **Status: partly shown.** Validation and redaction are tested
  (`tests/config.rs`, `redaction_sentinels_in_malformed_and_unknown_input`,
  `src/config/**` tests). The "no socket opened" part of the oracle is not shown.

### I3. Atomic key creation; distinction between create_new and loading existing
- **Statement:** the *create_new* operation is performed exclusively via O_EXCL (Unix) /
  CREATE_NEW (Windows): if the file exists, creating over it fails; concurrent creation
  by two processes yields exactly one success, and under no path is an overwrite.
  *Normal loading of an existing key* is a separate path: an existing valid key is
  **read** and not overwritten; a normal re-run with an existing key is not rejected.
- **Threat:** an attempt to create over an existing key or a race between two creating
  processes wipes the key → a new identity, data unavailability, DoS.
- **Oracle:** on create_new over an existing file — failure and unchanged file (inode/
  contents); on concurrent creation — one success; on a normal run with an existing
  valid key — successful load, file unchanged.
- **Status: shown.** `create_new_never_overwrites`,
  `concurrent_create_new_exactly_one_winner` (`tests/identity/storage.rs`),
  `two_process_create_new_race_same_fresh_key` (`tests/identity/process.rs`).

### I4. Key file permissions at creation; secrets out of Debug/logs/errors/configs
- **Statement:** access-restricting permissions are set **at creation time, before the
  first seed byte is written** — without a create→write→chmod window: on Unix the
  portable path is creation with O_EXCL and mode 0600 in one call (or by setting umask),
  with verification that no window existed; on Windows, an ACL restricting access to the
  owner is set at creation. Additionally: a controlled attempt by another unprivileged
  principal to read the file in the pause between open and the first write (in a test
  build) and after the write must not succeed. Seeds/private keys are not implemented in
  Debug/Display and do not reach logs, errors, or serialized configs. **This document
  does not promise protection from root/admin or OS compromise** (§3, out of scope).
- **Threat:** a local user on the same machine or CI artifacts read the key (A1);
  the window between creation and permission tightening exposes the seed to any local
  reader.
- **Oracle:** permission check immediately after creation; a negative read attempt by
  another principal in the controlled pause (test-only) and after the write; grep checks
  of logs/dumps/artifacts for byte and hex representations of the secret.
- **Status: shown** for identity key files. CI step "SEC-KEY-02 unprivileged reader probe"
  (Ubuntu); `private_dacl_is_installed_before_first_byte`
  (`crates/shaar-platform`, Windows); `debug_output_never_contains_seed_hex`
  (`tests/identity/security.rs`); test logs pass `scan_identity_output.py`. Not shown: a
  second principal's read attempt on Windows. Rewritten configuration files keep their mode
  (Unix): `an_owner_only_file_stays_owner_only`
  (`src/identity/provision/admin_tests/replace.rs`).

### I5. Signaling-only in all phases
- **Statement:** application STREAM data is never carried over the libp2p relay — before
  the direct path is established, when it fails, and after reconnect; in `signal` mode
  Yggdrasil likewise carries only signaling (Ygg is the standby for *data*; the relay is
  never a data fallback today). The decision of 2026-11-26 allows a relay as a backup data
  path. An adapter for it changes this invariant for that path only, and may ship only with
  its own oracle: the relay carries nothing but end-to-end authenticated traffic, only as a
  backup, and only when the direct path is unavailable. A violation of the rule with
  QUIC/TLS intact is **not** automatic decryption but a routing violation: metadata
  disclosure and dependence on an untrusted intermediary path, its limits and cost.
- **Threat:** the Amino DHT relay and public Ygg peers are untrusted (§3): metadata,
  limits/cost of someone else's path, active interference by an untrusted relay.
- **Oracle:** observing encrypted packets and routes **does not** distinguish STREAM from
  CRYPTO/ACK/handshake — such an oracle alone is insufficient. The required oracle is a
  *decoded-frames oracle*: QUIC frames with unambiguous binding to the actual egress
  path/transport. Sensitivity calibration is mandatory: a positive control — an
  intentionally permitted STREAM over the custom path **must** be flagged as a violation.
- **Runs:** all three phases (before direct, at direct failure, after reconnect) and both
  modes (signal/standby).
- **Status: partly shown.** `signaling_paths_carry_zero_application_frames_during_native_promotion`
  (`src/network/admission/tests/negotiation.rs`),
  `pinned_relay_negotiation_carries_native_payload_with_zero_relay_payload`
  (`src/startup/tests/role_tests/location_cases.rs`), with calibration
  `role_frame_oracle_rejects_relay_stream_tx`. Not shown: the frame oracle after a direct
  failure and after reconnect.

### I6. Untrusted Mainline/pkarr records
- **Statement:** an address from the DHT is not used until pkarr signature verification
  succeeds and the size limits and freshness requirements are met. The size limits are a
  contract (a budget on the corresponding structure/field and the full record overhead)
  confirmed by P01; the limit is applied according to the actual budget, not as an
  unconditional constant of this document. Replay of an old record must not accept a stale
  address as fresh.
- **Threat:** DHT poisoning directs the client to an attacker's endpoint; exhaustion by
  giant records.
- **Oracle:** a counter of rejected records; no outgoing connections to unsigned/stale
  addresses. The stage and the concrete size budgets follow from P01's results.
- **Status: shown** in owned fixtures. CI mainline steps
  (`verifier_rejects_mutated_key_signature_timestamp_dns_and_truncation`);
  `stale_replicas_next_to_a_fresh_record_are_dropped_and_the_fresh_one_wins`,
  `a_batch_of_only_stale_replicas_is_too_old_and_keeps_the_winner`
  (`src/native_discovery/tests/state.rs`); `replayed_records_never_renew_a_cached_entry`.
  An old replica that does not decode does not fail the lookup:
  `an_old_sealed_replica_does_not_fail_the_lookup_of_a_fresh_record`. After a backward step of
  the system clock a new owner publishes again:
  `each_clock_fault_gets_a_new_owner_that_publishes_the_same_list`.

### I7. Untrusted relay and Ygg peers for availability/metadata
- **Statement:** failure or manipulation by a relay/Ygg peer degrades the path, but causes
  no panic, no unbounded retry, and no fall of data through a signaling-only path.
- **Threat:** an untrusted relay as an active adversary (§3) — drops, delays, replay of
  signaling messages.
- **Oracle:** finite bounded retry with backoff; system state after the failure (no hung
  tasks, no memory growth).
- **Status: partly shown.** `exhausted_native_budget_keeps_ygg_usable_then_total_outage_is_unavailable`
  (`src/network/admission/ygg/standby_tests/outage.rs`), `a_relay_that_never_answers_ends_by_the_bound`
  (pkarr relay). Not shown: resource counters after injected relay drops, delays and replay.

### I8. Bounded admissions and absolute deadlines
- **Statement:** all external inputs pass through bounded quotas: connections, streams,
  queues, packet sizes, caches, retries — each bounded; handshake and connection to the
  target have absolute stage deadlines; correct cancellation, backpressure,
  shutdown/half-close; no descriptor/memory/task leaks on any error paths.
- **Threat:** a slow or malicious client/peer exhausts memory/threads/fds (A5).
- **Oracle:** resource metrics (task, descriptor, RSS counters) before/after negative
  runs; no unclosed tasks after shutdown.
- **Status: partly shown.** `the_verdict_follows_the_places_and_the_proof_of_the_source` (total cap verdict),
  `inbound_handshake_deadline_returns_slot_without_a_completed_peer`,
  `one_key_holds_at_most_its_session_cap_and_every_release_frees_one_place`,
  `setup_deadline_resets_stream_and_returns_client_slot`,
  `tcp_request_eof_preserves_response_direction_and_exact_bytes`.
  The endpoint test `silent_initials_hold_half_of_the_places_and_an_allowed_client_connects`
  shows silent handshakes hold half the pending capacity while no session slots are taken
  and an allowed client still connects (§3.10). An oversize
  datagram leaves the endpoint open:
  `oversize_datagrams_of_one_peer_do_not_end_the_endpoint_for_another`. Not shown: memory and
  descriptor counters under load.

### I9. Adapter-boundary safety over the native core
- **Statement:** in all crates a root `#![forbid(unsafe_code)]` — `shaar-ygg` has no FFI of
  its own; the only expected unsafe is the the only expected unsafe is the isolated native OS FFI boundary in
  `shaar-platform` (Windows key ACL, file dialog, trace), which is `#![deny(unsafe_code)]` with a local allow restricted to that
  boundary and SAFETY comments. Adapter obligations toward the pinned Yggdrasil-ng core:
  bounded buffers respecting the core's `read_from` payload-range semantics (max payload =
  buffer length − 1, MTU cap 65535), validation of all inputs before core calls,
  cancellation/close without leaked tasks, no panics escaping task boundaries into the SDK,
  and a correct start/shutdown lifecycle (`Core::new` / `start` / `close`). *The boundary
  requirements are only formulated here; the pinned core's runtime guarantees (datagram
delivery,
  MTU behavior, close/cancel semantics, wire interoperability) are verified by the P07/CI
  experiments — this document asserts nothing about the properties of the external library.*
- **Threat:** UB at the unsafe boundary — memory corruption, executor deadlocks, panic
  propagation into the SDK runtime.
- **Oracle and verification levels (each with explicit limitations):**
  1) static SAFETY/ownership review of the unsafe allow sites — not executed, covers only
  the read code; 2) Miri — only where it runs without executing foreign code (limitation:
  the foreign part does not execute); 3) real sanitizer checks in CI
  (ASan/UBSan/valgrind — where applicable; platform/tool limitations are recorded).
  Stable resource counters, debug assertions, and stress runs **do not** prove the
  absence of UB.
- **Status: partly shown.** The `forbid(unsafe_code)` roots and the structural guard;
  adapter lifecycle and bounds tests in `crates/shaar-ygg/`
  (`close_joins_the_task_releases_waiters_and_is_idempotent`). Not shown: Miri and
  sanitizer runs (CI has none); an oversize inbound datagram.

### I10. Supply chain and CI
- **Statement:** dependencies are pinned (lock + pin), sources (crate/go module) are
  reviewed; pin ≠ security proof — pinning narrows the surface and does not replace
  verification of provenance. GitHub Actions has minimal permissions (top-level
  `permissions: { contents: read }`, write only where necessary), actions without
  excessive rights, an explicit ban on passing secret env into build/cache-producing
  steps, and accounting of fork PR trust boundaries. Fuzz/property testing is executable
  **trusted** test code in CI; untrusted inputs under test are data only and must not be
  executed.
- **Threat:** compromise through a dependency or the CI pipeline; a secret leaking from a
  runner.
- **Oracle:** inspection of workflow files (YAML checks of permissions, secret env in
  cache-producing steps); independent verification of lock/sources/licenses; fork PR
  boundaries.
- **Status: partly shown.** CI builds with `--locked`; the advisory and licence actions
  run (`.github/actions/`, `.github/deny.toml`); workflows declare
  `contents: read` and pin actions by commit. Not shown: one automatic check of permissions
  and secret use over every workflow file; a provenance review of every dependency.

## 7. Post-quantum watch

What the hybrid key exchange does and does not claim:

- X25519MLKEM768 is the only key-exchange group offered to and accepted from the peer
  QUIC builders. It protects the ESTABLISHMENT of the session keys against an adversary
  who records handshake traffic today and tries to decrypt it later.
- It does NOT make Ed25519 peer authentication, signed pkarr records, or identity-derived
  addresses post-quantum. Signatures stay classical.
- There is NO migration of the identity signature algorithm in this design: changing it,
  the allowlist semantics or the record format for it returns to the OWNER first (owner
  decision of 2026-12-13). Key rotation (§3.6) moves to a new Ed25519 key and is a
  different thing.
- The ClientHello of a peer spans at least two UDP datagrams: the hybrid key share alone
  is 1,216 bytes, larger than a 1,200-byte Initial datagram.
- Standing watch, not a completed audit: track credible cryptanalysis of Ed25519, ML-KEM
  and X25519, implementation advisories for the pinned AWS-LC and rustls stack, and
  interoperable post-quantum signature support there, before any signature or identity
  format is reconsidered.

## 8. Open review items

- **Separation of signatures across the four networks: NOT reviewed.** Whether signatures
  made with the one device key in the four networks are separated from each other has not
  been reviewed. It waits for a human cryptography reviewer.
