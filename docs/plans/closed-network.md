# Closed network with an authority, relays and signed files (design note, proposal v2 of 2026-11-18)

**Status: proposal for the owner's approval.** The status covers the sections from "1. What the owner asked for" on; "A node of our own" below is a separate decision and is built. No protocol, cryptographic or network code of the closed network starts before the owner approves this note (the rule used for L3b). Written 2026-11-17 from the owner's decisions recorded in the [north-star decision log](north-star.md). Nothing of the closed network is implemented, compiled or run; items marked *verify* are assumptions about pinned dependencies that the first leaf must check against the prepared sources.

## A node of our own (design, 2026-12-28)

**Decision of the owner (2026-12-28):** a user can run a server of their own, and it may become a node of
the networks the product uses, for the keys of its owner. Off by default; strangers are not served; the
product works as today without a node and when a node is down. A real server on the internet needs a
separate word of the owner. This section does not approve the closed network proposal below.

**State (2026-12-30).** Built and in the product: the Yggdrasil listener with its record, router port and
limits, the outer address told by a peer, and the relay of a Server (see "Leaves"). Not built: a Mainline
node. The finding and the table that follow are the reading of 2026-12-28, before that work.

**Finding: most of it exists.** The Yggdrasil standby carries payload today, and a Client can already name
its own Yggdrasil peers (`NetworkSpec::ygg_peers`, `network.ygg.peers`). The adapter can listen and takes a
list of allowed keys (`crates/shaar-ygg-core/src/transport.rs`, `YggConfig`), and the core applies that list
to incoming links only (`links.rs`, `is_key_allowed`), so dialled public peers are not affected. The product
passes an empty `listen` and an empty key list (`crates/shaar/src/startup/resources/start/ygg_start.rs`). The node is
therefore an option of the existing Server, with its one identity and its one Yggdrasil instance: a second
instance with the same key is refused (`KeyClaim`) and is not needed.

| Part of the node | What it gives | Exists | Missing | Order |
|---|---|---|---|---|
| Yggdrasil listener | A path for payload that depends on no public peer; the owner's devices also reach each other through it | adapter, core, Client side | the option in the product, a start that survives a busy port | first |
| Finding the node | A device learns the node from an invitation, not by hand | share code, address record | the peer address in both, a router mapping for the port | second |
| Limits | A node on a small server cannot be exhausted | limits of the data streams | limits of links and bytes of transit, inside the core | with real use |
| Outer address help | One trustworthy answer to "which address do others see" | votes of the DHT, hints of Yggdrasil | a request on an authenticated connection | third |
| libp2p relay | A second way for negotiation; payload only after new work | Client side with one pinned relay | the serving side, permission per key, byte limits | fourth |
| Mainline node | Little: a DHT node cannot tell keys apart, and one node changes nothing in a public network | client only by contract | a new contract | not planned |

**Who is served.** Only keys that the owner names; the default list is the allowlist of the Server, and an
empty list with a listener is refused, because the core reads an empty list as "everyone". A node that also
dials public peers is an ordinary member of the public mesh and forwards for it, as every Yggdrasil node
does; a node that dials none serves the owner's devices alone. The operator of the node sees keys,
addresses, times and volume, never the content. The default list is the living one: a key added later is
admitted at once, a removed one is refused at once and loses its link (after the last session that its
removal kept); a list named for the listener stays as given until the Server stops.
A link counts as a device only after the device has signed a fresh number on that link (at most 6 s);
until then nothing is routed over it and it does not take the place of the key. Stated limit: a party that
stands between the two ends and passes everything on in both directions is on the path anyway and is not
told apart by this.

**A node that is down.** A listener that cannot bind is reported once and retried only at the next start;
it never stops a Server or a Client. An own peer that does not answer is reported and retried; public peers
stay in the list beside the own node.

**Where it runs.** Behind a home router the port must be forwarded, and behind a carrier NAT it cannot be
reached; a small virtual server with a public address is the natural place.

**Leaves.** Each has tests on loopback in the ordinary CI.

1. **OWN-LISTEN-1.** `network.ygg.listen` and `network.ygg.listen_keys` of the Server and the same in
   `NetworkSpec`. Accepted when a Client whose only Yggdrasil peer is the Server exchanges payload over the
   standby, two devices reach each other through a third one that only listens, a stranger is refused, and
   a busy port leaves the Server serving. Non-goals: a Client that listens, limits of transit, mapping.
2. **OWN-ADVERTISE-2.** `network.ygg.advertise` and `NetworkSpec.ygg_advertise` let a Server advertise 0 to 2 numeric public TCP/TLS listener URIs, and only when `listen` is configured. Advertisement is in the same signed record: `plain` makes the endpoint readable by anyone looking up the record, while `encrypted` reveals it only to openers; omission of the corresponding publication omits it from the record. A pinned Client using standby reconciles advertised peers alongside configured peers. No share-code changes, router mapping or persistence are included.
3. **OWN-MAP-3.** Request TCP mapping only for the first successfully bound non-loopback IPv4 `tcp` or `tls` listener, in configuration order. If granted, its external address may be published through the existing refresh path, subject to configured first-two-address selection and duplicate suppression; `publish_address: off` excludes it.
4. **OWN-LIMITS-4.** Links per key, links in all and bytes per second inside the core; needs a change of
   the pinned core, so its hooks are read first.
5. **OWN-ADDRESS-5.** After a direct link to a public address a composed device asks its peer, over the
   existing control channel, which address of its QUIC socket the peer sees: at most once a minute per key.
   The answer adds one punch candidate, and only when the DHT vote or hint names the same IP, so a false
   answer can name another port of the device's own address and nothing else. It is never published.
6. **OWN-RELAY-6.** A composed Server may run a libp2p relay for named keys: `network.own_relay` in its
   file, `ServerBuilder::relay` in the SDK. The relay has an identity of its own, serves the allowlist of
   the start or an explicit list, opens after the Server and closes before it; a busy port is reported once
   and the Server serves without it. It is not published and asks no router.

**Node limits (OWN-LIMITS-4).** Allow at most one incoming link per key; refuse a duplicate. Share a limit
of 32 incoming links across all listeners, counting handshakes. The handshakes of one IPv4 address or
IPv6 /64 hold at most 8 of them at once, so silent sockets of one source leave places to a new device
(a flood from many addresses, or from behind the address of the device itself, still can fill them). A key
that is not allowed is refused without a ban of its address, which other devices may share. The relay has
the same share for one source. Use separate 6-second transport and
6-second metadata deadlines. After handshake, each incoming link (including local, transit and control
traffic) has a 16 MiB fixed one-second window. Apply backpressure rather than disconnecting; bursts may
cross a window boundary. Do not change outbound links or add route accounting; its cost is not justified.

**Memory inventory.** Fixed: announcement data and refresh time. Variable: cached roots/paths by depth,
per-peer sent-key sets and ancestry vectors. One allowed device can still consume CPU, routing memory and
bandwidth up to its link budget.

**Question for the owner, before a real run:** where should the first node stand? Recommendation: a small
virtual server with a public address; a computer at home works only if its router forwards the port.

## 1. What the owner asked for

Quotes are in the decision log. In short: one main Server is the authority of a closed network and has its own signature. Every other participant connects to it and registers as a relay; the authority registers the relay and gives its address to others. A registered participant may then (a) relay connections to the authority and (b) distribute files signed by the authority. The network is a real private Kademlia DHT, a new mode next to the public Mainline/Yggdrasil one; a relay sees ciphertext only; file distribution is the leaf right after relaying.

Scenario steps advanced (north-star): step 3 (reach the Server), step 5 (a path when direct QUIC is blocked, here through registered relays), step 6 (allowlist unchanged). The closed network is an additional scenario; the public one is untouched.

## 2. Roles and trust

| Role | Holds | Trusted for |
|---|---|---|
| Authority | the Server's Ed25519 identity key; the allowlists | signing relay certificates, the relay index and file manifests |
| Relay | its own identity key plus an authority certificate | forwarding opaque bytes; serving authority-signed files |
| Client | its own identity key; the authority public key (pinned in its configuration) | nothing beyond its own allowlist entry |

The trust root is the authority public key in the configuration of every participant. Anything not signed by it, or by a node holding its unexpired certificate, is ignored. There is no authority rotation in the first version: a compromised authority key means a new network (stated risk).

## 3. Private DHT (CN-1)

Recommendation: `libp2p-kad` (already prepared in the pinned set, same Ed25519 identity, TCP so that the Android emulator can reach a host through `10.0.2.2` and `adb forward`) with a private protocol name derived from the authority key, so a node can never join another network nor the public IPFS DHT. Alternative: `n0-mainline` in server mode over UDP; it needs the native Mainline contract changed from client-only ([native-mainline-contract](../architecture/native-mainline-contract.md), resource row "client-only") and a new review of the responding side; not recommended for the first version.

- Authority and relays run in Kademlia server mode; clients in client mode.
- A custom record store accepts only records that verify: relay index shards and file manifests signed by the authority; node self-records signed by the node key with an unexpired authority certificate attached. Everything else is rejected before storage.
- Bounds (to be fixed in the leaf acceptance): record at most 2 KiB, at most 1024 stored records, at most 8 per publishing key, lifetime at most 1 h with refresh, at most 64 routing-table peers per bucket slice. *verify*: the prepared `libp2p-kad` 0.49 exposes the record-store trait and the protocol-name setting needed for this.
- The DHT carries records only. It never carries application data (libp2p rule unchanged).

## 4. Registration and certificates (CN-2)

1. A node dials the authority (libp2p request-response over the existing carrier, Noise-authenticated, so the authority knows the node key).
2. Admission. Recommendation: the authority admits only keys on its relay allowlist (`shaar-server allow relay add KEY`), because open registration lets anyone become a relay and observe traffic metadata. Alternative: a shared join token. Owner answer of 2026-11-18 (question 1): any client that has already connected to the Server may register itself as a relay, and the Server then gives its addresses to other clients; registration stays closed to strangers, and there is no join token.
3. The authority returns a certificate: its signature over a domain-separated message with the node key, `not_before`, `not_after` (at most 24 h) and the capability set (`relay`, `files`). The node renews it by registering again before expiry; expiry is the only revocation.
4. The authority publishes the relay index in the DHT as signed shards (a record holds about a dozen entries because of the 2 KiB bound; shards are numbered) and answers a direct "list relays" request with the same signed data. Clients verify the signature and expiry and pin nothing else.

## 5. Relay data path (CN-3)

The client wants the authority's service. With a direct path blocked, it picks a certified relay from the index and reaches the authority through it. The end-to-end QUIC (or an inner Noise layer, see below) is between the client key and the authority key, so the relay sees ciphertext, the two keys, timing and volume; it cannot read, alter or inject.

- Owner answer of 2026-11-18 (question 2): the relay is a plain proxy. The client connects to the relay as it would to the Server (the Server key is known to both), the relay forwards to the Server, and the encryption stays between client and Server, so the relay sees nothing inside the traffic. Whatever the mechanism, it keeps this contract.
- Mechanism *verify* in a spike before the leaf is accepted: reuse the custom-transport path that the Yggdrasil standby uses in the iroh endpoint (the relay forwards QUIC datagrams addressed to the authority key). Fallback if that path cannot carry a third-party hop: the relay splices a byte stream and the client and authority run an inner end-to-end Noise session over it.
- The relay forwards only toward the authority (and servers the authority lists); it is not an open proxy. The authority still applies its client allowlist; a disallowed client reaches no target, as in step 6.
- Relay limits (to be fixed in the leaf): concurrent splices, bytes per second per client key, idle timeout, total memory. Backpressure is mandatory; a relay never buffers beyond a fixed window.
- Path policy: the relay path is one more candidate below direct QUIC and above nothing else in this mode; direct keeps data priority.

## 6. Signed files (CN-4, the leaf right after CN-3)

The authority signs a manifest: name, size, chunk size, BLAKE3 root of a chunk-hash list, version, sequence, expiry. Relays holding the file serve chunks; every receiver verifies each chunk against the signed hashes, so a malicious relay can withhold but not poison. A node serves only files whose manifest verifies against the authority key. Bounds: file size, chunk size, concurrent transfers and storage per relay are fixed in the leaf. Not included: discovery of files by arbitrary names, deletion, partial-update formats, any file that the authority did not sign.

## 6a. Keys, trust levels and the ledger (CN-K, owner requirement of 2026-11-18)

- The authority key is the root and stays out of daily work: it signs the ledger and the countersignatures of files. Day-to-day signing uses delegated *trusted keys* that the authority creates. A relay is registered (section 4) but is never a trusted key.
- Every trusted key has a level, a non-negative integer. Level 0 manages all keys above 0, level 1 cannot manage level 0, the authority key manages all keys. Engineer's reading, to be confirmed: a key may add, revoke or re-level only keys whose level number is greater than its own.
- The ledger is the authority's database of these facts: an append-only, hash-chained log of signed entries (add a trusted key with its level, re-level, revoke). Each entry is signed by a key that the state built from the earlier entries allows to make it. There is no mining and no consensus: the authority is the single head. The owner's word is "blockchain"; this reading (a signed hash chain) is to be confirmed.
- Distribution: on connect the authority sends the head, the trusted keys with their levels and the relay index; a client that lacks the ledger, or has an older head, receives the missing entries and verifies the chain from the authority key. A relay forwards the same data.
- Files (replaces the plain rule of section 6): a manifest signed by a trusted key is *pending*. Relays and clients do not distribute a pending manifest. The authority countersigns it, on its own only after 24 hours (if the signing key is still trusted by then) or earlier by an operator command; only countersigned manifests are distributed. A manifest signed by the authority itself is distributed at once.
- Compromise: a stolen trusted key is revoked by a higher key through a ledger entry, and its pending files never get a countersignature; a stolen authority key is the end of the network (new network, accepted in the first version).

## 7. Configuration (ktav 0.9)

A `network` object gains the closed form for Server, Client and relays: `network: { closed: { authority: <64 hex>, bootstrap: [host:port] } }` next to the existing public form; the two forms are mutually exclusive in one file. Relay and file settings (`relay: { max_splices, ... }`, `files: { dir, max_bytes }`) are separate top-level objects validated by the same schema rules, errors naming the field and never a secret. Role packaging (owner answer of 2026-11-18): a relay is any client that enabled the option "I want to help" (a launch option and a configuration setting, not a separate program, no third binary). Key handling for every role: an API and commands to generate, import and export a client key (so a user can continue after a change of device), and an encrypted-start option: the key file lies on disk encrypted and the Server (and a client that has the option set) asks for a password to decrypt it at start; a plain key file keeps working.

## 8. Threat model (first version)

| Threat | Handling |
|---|---|
| Fake node registers or publishes records | Only certified keys' records are stored; certificates expire within 24 h |
| Sybil or eclipse of the routing table | The authority index is signed and fetched directly from the authority first; the DHT is a second source |
| Relay reads or tampers with traffic | End-to-end encryption between client and authority; tamper means the stream fails |
| Relay as an open proxy | Forwards only toward the authority and its listed servers |
| Replay of an old index or manifest | Sequence numbers and expiry checked against the last seen value |
| Authority key compromise | Not handled in v1: new network (accepted by the owner) |
| Trusted key stolen | Revocation entry in the ledger by a higher key; its files stay pending (24 h) and are never countersigned after revocation |
| Key file stolen from a disk | Optional passphrase-encrypted key file; the password is asked at start |
| Flood of registrations or records | Registration allowlist, per-key and total bounds, rate limits |
| Traffic analysis by a relay | Accepted: keys, timing and volume are visible to it |

## 9. Leaves, acceptance and non-goals

| Leaf | Observable acceptance | Non-goals |
|---|---|---|
| AND-1 | A debuggable minimal APK runs `shaar-server` and `shaar-client` on the local x86_64 emulator and an exact payload crosses client, QUIC, server and an echo target | Store packaging, real devices, UI beyond one activity, CI execution |
| CN-1 | In-process nodes form a private DHT from one bootstrap; a record signed by a non-certified key is rejected; bounds hold under a flood; no contact with the public DHT | Public DHT interop, NAT traversal inside the DHT |
| CN-2 | A client that has connected to the Server before and enabled the relay option registers and obtains a certificate; a stranger is refused; an expired certificate is ignored; the signed index lists the relay | Authority rotation |
| CN-K | The ledger accepts an entry only from a key that the level rule allows; a tampered, reordered, forked or unsigned chain is rejected; a client without the ledger receives it on connect and ends with the same head; a revoked key's pending file is never countersigned | Consensus, mining, several heads |
| KEY-1 | A client key exported on one device imports on another with the same public key; a malformed or wrongly protected export is refused; no secret appears in logs or errors | UI, cloud backup |
| KEY-2 | A key file stored encrypted: the Server refuses to start without the password, starts with the right one and refuses a wrong one; a plain key file still starts | Hardware tokens, OS key stores |
| CN-3 | With direct QUIC blocked in the controlled fixture, a client reaches the authority's service through one relay with exact bytes; a disallowed client reaches no target; the relay never sees plaintext; limits and backpressure tested | Multi-hop, relay incentives, UDP forwarding |
| CN-4 | A relay serves a file whose manifest is signed by the authority or by a trusted key and countersigned; a pending manifest is not served; a poisoned chunk and an unsigned manifest are rejected | Arbitrary-name search, deletion, large-scale swarming |
| CN-5 | The Android app joins the closed network as a relay and as a client on the owner's phone (owner, 2026-11-18: do everything on the phone for now) | Emulator, other devices, store packaging |

Verification stays as in the project rules: unit and loopback integration tests and the namespace matrix run in CI; the Android cases run on the owner's phone and are reported as local evidence only. No public network is contacted.

## 10. Open questions for the owner

1. **Admission.** *Answered 2026-11-18:* any client that has already connected to the Server may register as a relay; the Server hands its addresses to other clients. (Was: allowlist or open with a join token.)
2. **Relay mechanism.** *Answered 2026-11-18:* a plain proxy with end-to-end encryption between client and Server; the relay sees nothing inside. (Was: spike-first plan.)
3. **Packaging.** A relay is `shaar-client relay` (recommended) or a third binary?
4. **No rotation.** Accept that a compromised authority key means a new network in the first version?
5. **Scope of CN-4.** *Answered 2026-11-18:* a relay forwards traffic or distributes files that the Server signed, and only those. (Was: delegated publishers or not.)

3. **Packaging.** *Answered 2026-11-18:* a relay is any client with the option "I want to help"; no third binary; plus key generate/import/export API.
4. **No rotation.** *Answered 2026-11-18:* accepted, with an encrypted-start option (key encrypted on disk, password at start).

Open clarifications after the new requirements (asked to the owner in simple words): (a) the ledger as a signed hash chain without mining; (b) the level rule: a key manages only keys with a higher level number; (c) the 24 h countersignature delay, the authority signing on its own or earlier by command; (d) the encrypted key file for clients and trusted keys as well as for the Server; (e) a password-hashing crate (Argon2id) is a new dependency and needs approval; (f) the approval of the note.
