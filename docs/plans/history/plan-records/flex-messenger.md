# FLEX and messenger design record (2026-12-21)

Status: the designs were written by read-only lanes (no command was run by them, no test was executed). Since then the
SDK leaves of section 6 are delivered and their cases ran in ordinary CI (runs 51078813595, 51090330484 and
51108188583); the messenger application is built as a library without a window. Sections 2 to 5 keep the wording of the
design: where the code or `docs/guide/sdk-api.md` differs, they are right. Scenario step
advanced: 6 of the end-to-end scenario (an embedded Server hands the stream to one in-process handler), for a messenger
that holds several addresses. Owner words: the rows of 2026-12-21 of the [decision log](../../north-star.md).
Claims marked OBSERVED were read from the code of `main` by the lane; designs and leaf sizes are INFERRED and unproven.

## 1. The case

A messenger application (the reference consumer of the SDK, the only GUI allowed by the decision of 2026-12-21):

1. It holds several addresses (keys), shares each as the string `shaar-{base58}` and as a QR code, imports a code from a
   camera, an image or a string, starts a server that waits for connections, and connects to another user's server.
2. It runs SEVERAL servers in parallel, keeps them open, and stops any one of them.
3. After a direct session it rotates the key of an address WITH ITS CLIENTS, for CHOSEN contacts only: the chosen subset
   moves to a new key and the other contacts keep the old one; one option gives every chosen contact its own key, one
   option gives any set of contacts one shared new key.
4. A client tells its own key on connect, so it can become a server too (an identity card the application accepts or
   declines; nothing is trusted implicitly).

## 2. Model (OBSERVED gaps, PROPOSED shape)

OBSERVED at the time of the design: `Identity` had no public sign or verify; allow lists and admission were immutable
once a Server started;
stopping a Server is terminal and couples admission, publication and live sessions; two composed Servers can run
side by side, but the same key twice is refused only by the Yggdrasil key claim, and there is no registry.

PROPOSED:

- An `Address` of the application is a stable id, one identity, one live Server or Peer, its contacts and its DHT record.
- An `AddressRegistry` in the SDK starts, pauses, resumes, stops and removes addresses independently, enforces one live
  Server per key with a lease taken before binding (typed `KeyInUse`), and charges each address to the program budget by
  weight. Pause closes admission and withdraws the record but keeps live sessions; stop drains and releases everything.
- A `ServerControl` handle (state watch, events, `pause`, `resume`, start paused) is the basis of the registry.
- The SDK owns identities and leases, server lifecycle, the admission table, live sessions, proof issue and check, the
  control channel and the budgets. The application owns the contact list and groups, what to rotate, trust policy,
  outbound routing, the key store, the journal and every retire or stop decision.

## 3. Selective rotation

Input: a source address, a non-empty chosen subset of its active contacts, a grouping (`OneNewKey`, `PerContact` or an
explicit partition) and a target per group (a fresh key; merging into an existing address is explicit and OFF in the
first version). A pure planner validates (every chosen contact is active on the source, groups are disjoint and cover the
subset exactly, targets are distinct and never the source, bounds hold) and returns a plan; an executor drives it.

- End state: each chosen contact moves to exactly one target key, unchosen contacts are untouched, targets are serving
  and published BEFORE any contact is offered, and outbound routing switches as each acceptance arrives.
- An offer does not cut the contact off. Per-contact state on the old address is only `Offered` (data sessions on the
  old key go on and proofs are issued on demand; the contact keeps working on the old key) and `Moved` (after the
  signed acceptance: new data sessions on the old key are refused, while live data sessions on the old key may finish).
- A hard cut is only the existing explicit calls: `set_access(key, KeyAccess::Refused)` or `remove_key(key,
  SessionClose::CloseLive)`; they are not part of offering or accepting a rotation.
- A declined or ignored offer leaves the contact working on the old key. A lost acceptance stays `Offered` and is
  retried; the re-send of an acceptance is idempotent for the current rotation id and target, and stale for a
  superseded one; only the contact's TLS key can send a verifying acceptance.
- A Server with no free data slot offers the control ALPN alone, so a data client is refused inside its handshake
  and never takes a refusal for a lost session (found by CI on 2026-12-22; it dialed again without end).
- A bounded control ALPN `shaar/control/1`, separate from the data ALPN, authenticated by the peer key, never reaching
  the application handler or its session slots (request at most 128 bytes, answer at most 4096 bytes, 5 s read bound,
  at most 4 control connections per Server and one per contact key). Answer statuses are only 0 NoRotation, 1 Proof,
  2 Accepted, 3 Stale, 4 Refused and 5 WindowClosed.
- The proof is issued ON DEMAND for the authenticated contact (audience-bound: a proof for contact A never verifies for
  B), so a contact that was offline longer than the proof validity gets a fresh proof when it returns, while the old
  address still holds its identity. The client checks the old key it knows, its own audience, the rotation id, the
  target and the time window, then dials the target and sends a signed acceptance; the old address moves the contact to
  `Moved` idempotently. A window that expires stops issuing proofs for an offer that is not accepted and moves
  nothing. A `Moved` contact is given a proof at any time, with the normal validity from then (engineer's decision of
  2026-12-22 after the review of L4c): otherwise a lost answer followed by a restart and the end of the window would
  lock the contact out, with data refused and the target never named again.

## 4. Privacy and failure

- A contact learns the old key (already known), the target key of its group, the rotation id and its own proof. Contacts
  of one group see the same target key and may correlate; the server knows the grouping. A distinct key per contact
  removes key-based correlation between contacts; timing correlation remains. It does not hide the device:
  all addresses of one device publish the same IP addresses unsealed, so contacts can see that they lead to the same
  device or network. The DHT shows the old record (still
  present for unchosen contacts) and each target record signed by its own key; no public cryptographic link old to new
  is published. The interface must warn about shared keys and that the old key stays valid until it is explicitly removed or refused.
- The signed Hello card binds the sender’s address key to the recipient’s key. It is
  lasting, transferable proof of that relationship, not proof of current access. Whether
  to drop the signature is the owner’s decision.
- The application owns a durable journal (atomic write, schema version, public keys and key-store labels only, never a
  seed). Per contact: `Planned`, `TargetReady`, `Offered`, `Moved`, `Failed`, plus an explicit hard-cut record; the
  journal is written BEFORE each effect and every SDK call is idempotent, so a crash at any boundary resumes from the
  journal. Concurrent rotations of one source are allowed only for disjoint contact sets (`ContactBusy` otherwise).
  Stopping a source with pending offers leaves those contacts reachable and working on the old key (they were never cut
  off); the interface warns that they are not yet moved. A rejected or declined offer leaves the contact on the old key.
- The contact's application cannot rely on the SDK to know whose key a target is: it refuses, or asks its user about, a
  target that is another contact's key or an own address. It records the target before it accepts and tries it if the
  old address later refuses data, because the answer can be lost after the move was recorded.

## 5. Bounds (default / hard, all validated before any I/O, errors name the field and never print key material)

Live addresses 8/32; total sessions 256/1024; one weight per address in the program budget (default 1); one published
record per live address; redirecting contacts per address 64/256; contacts per rotation 64/256; groups per rotation
32/32; redirect window 7 days/30 days; proof validity 5 minutes/1 hour; keys per contact 8/16.

## 6. Leaves (each at most 700 lines per file and 7 items per directory; the only new directory is `facade/server/flex`)

- P0, DELIVERED: the share code `shaar-{base58}` (SHARE-1); `Identity::sign`, `PeerKey::verify` with domains, and the
  192-byte audience-bound `KeyRotationProof` verified as `verify(now, trusted_old, me)` (FLEX-1).
- L0, DELIVERED in part (FLEX-0): four no-behavior code moves; two more moves (`resources/mod.rs`,
  `resources/maintain/mod.rs`) are done before L2 needs the room.
- L1, DELIVERED: the `ServerControl` skeleton (state watch, bounded events, stop request).
- L2, DELIVERED as L2-ROOM (no-behavior move of `resources` and `maintain`), L2a (crate-private admission gate,
  publication control and withheld start) and L2b (public `pause`, `resume`, `start_paused` and typed control errors):
  pause closes admission of new sessions and withdraws the local record while live sessions continue; resume reopens
  admission and republishes a fresh record; stop stays terminal. A paused Server looks to a client like an unknown or
  removed key (the same access-denied close code, no new wire message, ALPN or close code). Withdraw cancels in-flight
  PUTs, stops the refresh and hides the local generation, but does not delete records already replicated in the DHT
  (they expire by their TTL). It is complete on the Direct and the composed Server (native, Yggdrasil standby and hit
  paths share the single gated ingress).
- L3, DELIVERED as L3-ROOM (the room of the flex tree under `facade/server`), L3a (the live allowed-key table: one
  `RwLock` table shared by every inbound check, with crate-private mutations and typed refusals) and L3b (the
  live-session registry under the same lock and the public `ServerControl` access API):
  `allow_key(key)`, `remove_key(key, SessionClose::KeepLive | CloseLive)` and
  `set_access(key, KeyAccess::Active | Refused)` with
  `AccessError { Closed, KeyLimit { limit }, OwnKey, Reserved, UnknownKey }`. A `CloseLive` removal closes every live
  session of that key at once with the same access-denied close code and empty reason an unknown key gets (no new wire
  message, ALPN or close code) and refuses the key on every path for new sessions; `KeepLive` and `Refused` leave live
  sessions running; registration happens only at the single ingress under the same lock as removal, so whoever takes
  the lock second decides and a parked or resumed hit session of a removed key never comes back. All three calls work
  while `Paused` and return `Closed` after `Stopping` or `Stopped`. L3b alone left two limits on a Server with a
  network (a key added at run time had native QUIC only until a restart; a removed key kept its start-time punch worker
  and Yggdrasil binding); L3c-2 (the punch links follow the live table on a relay-less Server) and L3c-4 (the Yggdrasil
  bindings follow it) lift them, and a pinned relay still builds its carrier once [security review].
  L3c-1a lifts the composed limit from 16 to 256 allowed keys and gives punch, Yggdrasil and the
  relay carrier to 16 fallback places; a key without a place has native QUIC and the control channel only, and a punch
  or Yggdrasil dial of it times out without a typed refusal. A host that prepares a new address should therefore put
  its contacts into the Server's start list and name them.
  L3c-1b: a removed or refused key gets no punch Answer, new burst or Pong once the call has
  returned (since L3c-2 a relay-less Server also aborts the key's running trial); `ServerBuilder::fallback_priority` names the holders of the places; the
  live table publishes a change counter for the leaves that follow it.
- L4 control ALPN, on-demand proof, idempotent confirmation [security review]. L4a (transport and wire) is delivered.
  L4b (server side: `Offered` and `Moved`, the proof on demand, the durable confirmation hook, restore before start)
  and L4c (client side: `Peer::ask_rotation` and `Peer::accept_rotation`, the proof checks, the
  target admission probe over the control ALPN before the acceptance) are delivered; `RunningClient` has
  neither call; one `Peer` runs at most four rotation requests at once. The server takes a first acceptance only before
  the window end; a resent one of a moved contact is answered `Accepted`, and a moved contact is given a proof, also
  later. L6 contacts, multi-key dialing, identity card (built in the messenger example);
  L7 pure planner (delivered); L8 executor, journal and loopback integration; L9 bounds as settings, guide and example.
  L8 is split. L8a (the pure journal), L8b (the journal file and its single owner) and L8c (the driver: the
  `Rotator` with its `RotationHost`, the publish gate, the view, a lost answer marked moved on the live Server,
  the Direct loopback case) are delivered. L8c also adds to the journal the key a plan named for a
  group, and makes a repeated `resume` answer `Ok` only for a published record. After the review of L8c: a cut concerns the old key
  only, so a contact cut after it moved stays one of its target's; the publish gate is bounded above the
  publisher's own bound; a `resume` with no address to publish fails. L8d (the publish gate of a
  composed target on a DHT fixture, `rotation/driver/tests/composed.rs`) is delivered.
  L9 is split (2026-12-22). L9a (`Peer` and its companions at the crate root, `AllowList::MAX_ENTRIES`, the live
  limits in the planner), L9b (`Peer::start_with_limit`, 1 to 32 destinations, 16 by default), L9c (the example
  `crates/shaar/examples/contacts.rs`: keys, contacts, a rotation of one contact, a restart) and L9d (the SDK guide
  walkthrough and one table of bounds) are delivered. With them a Direct lane whose session was closed
  as denied ends, answers the denial and is rebuilt by the next open. L9e (a registry that hands out dialing
  addresses) is dropped (2026-12-22): one `Peer` per address covers it, and it advances no scenario step.
- Messenger key change (2026-12-22), written with both sides: the changing side and the contact that follows.
  Changes from the first design, each found by review: the offered key is a saved pending target, not admitted or
  attributed, until the move is accepted or the new key greets (admitting it first let a contact name another
  person's key); only the old key's own word drops a saved offer; the earlier keys of a contact go after the first
  success by the new one; a contact that is let back gets its open offer again, since the SDK drops the offer of a
  removed key; there is no let back for a contact that has moved. Remaining: an accepted contact can still name a
  key whose owner also admits us (a countersignature of the target is a later protocol change). The SDK calls for the
  two gaps the reviews found, `Rotator::lift_cut` and `Rotator::reapply`, are delivered; a contact that was
  cut after it had moved stays final.
- L5 was split (2026-12-22) into L5a, DELIVERED: the process-wide key lease (one live facade Server per key in the
  process, `AddressError::KeyInUse` refused before any bind, generation claim or budget side effect, released by the role
  task tail before `wait()`/`shutdown()` return, also on failed/dropped/panicked starts) and L5b: the thin
  `AddressRegistry` (start, list, stop, bulk shutdown, live limit 8 of at most 32, weights, typed refusals before the
  build); pause and resume stay on `ServerControl`; no merged event stream [security review].
- Deferred and not on this path: the knock channel for unknown keys, address change of a live session and a global
  control stream; each is an independent opt-in feature.
- Timing tests use loopback and a paused tokio clock with `advance` where the fixture runs on the test runtime; the facade
  Server runs on the shared generation runtime, whose clock the test cannot advance, so facade tests use a bounded real-time
  quiet window of 500 ms and the long refresh window is proven at the maintenance level.

## 7. Application stack (revised 2026-12-21 after the library research; open to the owner's correction)

The first choice, `eframe` 0.38.0, is withdrawn: egui has no right-to-left text layout (egui issues 1016 and 8576 are
open) and its native clipboard needs `clipboard-win` and `error-code` (BSL-1.0, not in our allow list); `iced` 0.14.0 needs
the same two crates unconditionally; Slint's licences are not allowed; `tauri` 2 pulls five MPL-2.0 crates (`cssparser`,
`cssparser-macros`, `dtoa-short`, `selectors`, `option-ext`).

Proposed; the window is not built yet. The messenger package declares both crates for Windows only (2026-12-23): the system web view driven directly by `wry` 0.58.2 (2026-11-26) with `tao` 0.38.0 (2026-11-24), without a
framework. Locked on 2026-12-23: 0.58.2 of 2026-11-26 and 0.38.0 of 2026-11-24 add 93 packages, none yanked, the newest of 2026-12-16; `dom_query` is held at 0.30.0 and `field-offset` at 0.3.6 by the 7-day quarantine. The full list with dates is in the commit that changed the lock. An approximate walk of the crates.io dependency data for Windows x86_64 found 78 crates, every licence inside the
allow list and every version older than 7 days; the exact locked graph, notices and advisories are proved by the first
application leaf in CI. The same interface may serve Android through its system web view. NOT verified: presence of the
WebView2 runtime on every Windows 10 machine, camera permission in the web view, Hebrew editing in practice.

Rules for a web view: application assets are embedded and served through a custom protocol with a content policy that starts
from `default-src 'none'`; no remote content and no navigation; text of a peer is shown only as text nodes; a narrow typed
bridge; private keys and seeds never cross it. The web view renders in a separate process on the same device, so message
text leaves the Rust process but not the device.

QR and images: `qrcodegen` 1.8.0, `quircs` 0.10.3 (needs its own tests with malformed images) and `png` 0.18.1, default
features off. The application lives at `crates/shaar/examples/messenger/` as a root workspace member (the root, `crates/`
and `docs/guide/` are full at 7 items and get no new entry). No licence exception is requested.

## 8. Open owner decisions

1. History at rest: an encrypted snapshot (about 32 MiB), no recovery after a lost password.
2. Rotation defaults: a distinct key per contact preselected, no merge into an existing address in the first version, a
   7-day absolute redirect window.
3. A knock channel (an opt-in, single-use, 24-hour invitation for an unknown key) is an amendment to north-star step 6.

## 9. What was not verified

The window of section 7 is not built. Withdraw followed by republish and the refusal of a second same-key Server of one
process, both open at the time of the design, are now covered by CI cases over fixtures. Line counts of the design
lanes are the last line the file reader showed, not `wc`. Resource use and fairness of many live addresses, real DHT behavior
and Windows scheduling were not observed.

## Defaults in force (engineer's choices, open to the owner's correction; recorded on 2026-12-23)

Until 2026-12-23 this list lived only in the session's task list. A later word of the owner replaces any line.

1. Storage: the history on disk is encrypted; a password by default, a start without one only as an explicit choice with a
   warning; no recovery after a lost password, a forgotten one offers "start over" with a typed confirmation and sets the old
   files aside; a password change does not replace the internal key and the interface says so; a damaged journal is refused
   and left untouched; copying the folder is the way to another device for now.
2. Key rotation: a distinct new key per chosen contact is preselected, with a 7-day window; nobody is invited until every new
   address is up; the old key of a contact is removed after the first success by the new one; an answering older key does not
   become the main one; a ninth key asks the user and then drops the oldest that is not the main one; a confirmed move has no
   undo; a target key that belongs to another known contact is refused by the messenger (a countersignature of the target is
   a later protocol change); a removed contact that had already moved stays final (`MovedCut`).
3. Contacts: the identity card announces no further keys; there is no knock channel in the first version.
4. Limits: up to 32 addresses only after their resource use was measured, 8 until then; 16 contacts of an address get hole
   punching and Yggdrasil, at most 8 live sessions per contact; those places go to the most recently active contacts (time of
   the newest message), a contact without messages ranks last and gets a place at the start after its first message.
5. Network: when the direct path returns, a conversation reopens silently if nothing is in flight; refresh lookups rest 20 s
   across the Peer, and priority for a freshly lost link comes only if the wait proves real; the opt-in mapping call of the
   SDK also traces toward a second router through the three root name servers when the home router answers a private address,
   as the command line does (owner's row of 2026-12-20).
6. Interface: Hebrew stays. The first window keeps everything in memory; an unlock screen comes next.


## Incoming contact requests (#963, 2026-12-27)

A share code is public, not a token. After the unchanged denial, the SDK may offer the authenticated unknown data peer key to a bounded nonblocking observer. No control-only attempts, mismatches or explicit refusals. No change to wire timing or admission.

Requests default on for every address, including imports. Off retains existing rows. Keep 32 distinct keys per address with first local time only; no payload, refresh or eviction. Report full and overflow locally. A contact elsewhere is an ordinary request here, never automatically admitted. Exclude local contacts, blocks, cuts, spent and rotating keys, and ambiguous keys when the rotation journal is unavailable.

No staged overlay: an acceptance is one ordinary atomic journal frame — the contact row is added and the request row removed in the same save, persisted and durable like a manual contact addition, and the live model is mutated immediately. Immediate mutation is what makes the ordinary flows sound: a rotation planned afterwards sees the contact active so a later publication cannot be invalidated by the earlier accept; a completing rotation sees the capacity the contact now holds; removing a source sees the moved contacts it must keep. Admission therefore follows the manual-contact path with no extra state; only key export differs, refusing with an acceptance-specific typed error. On save failure the writer is fatal and reports honestly, with no rollback: a failed sync MAY recover either state, so an unconfirmed frame may land after all or the acceptance may vanish with the request row still present. That uncertainty is the point of the original warning: the recipient API returns the live inbox with `may_be_accepted_on_restart` naming the affected key, also on subsequent reads, and an inbox response alone is not success. The export refusal is a typed retry, not a generic busy: while ANY acceptance lacks confirmed durability — one still waiting for its save or one whose save was never confirmed — key export answers `AcceptancePending` again, and the user may retry the export as soon as every acceptance is durable. The fence covers every accept, a contact added or accepted by hand included.

Two limits, both deliberate. The inbox keeps its first 32 keys and evicts none, so a stranger with 32 keys can fill it until the recipient makes room. Refusing a request dismisses it and blocks nothing: the same key may ask again; it gets no admission by asking.

There is no reservation of IDs, no deferred rotation and no held edits anywhere in this design; interleavings ride the ordinary write path (concurrent edits serialize through the single journal owner). Held refusals and re-enable apply only to retiring hosts: a retiring Server's last refusals and overflow are drained before retirement completes (stop, unexpected end or shutdown).

After the SDK peer joins, rows use the normal switch, exclusions, limits and journal budget. Loss counters are live only; shutdown waits for queued writes but does not persist counters.

Regression targets: a maximum model with delayed storage under fresh-key flooding, and concurrent export during delayed acceptance followed by journal failure. Load and refusal timing measurements belong to #963.9.
