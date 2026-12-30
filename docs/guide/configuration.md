# Configuration reference (ktav 0.9)

Both binaries read one ktav 0.9 file. Syntax notes that matter here:

- `key: value` is a plain scalar; `key:: value` is a literal string (needed when the value starts with `[`, for example an IPv6 socket address such as `bind:: [::1]:0`). The examples use `::` for file paths.
- `## text` starts a comment line. Objects use `{ ... }`, lists use `[ ... ]` with one entry per line.
- Unknown fields are rejected everywhere (`deny_unknown_fields`), also inside `network`. A file larger than 1 MiB (`MAX_CONFIG_BYTES`) is rejected before parsing.
- Relative `key_file`, `allowlist_path` and `address_key_file` values are resolved against the **process working directory**, not against the directory of the config file.

Every example below is a separate file in [`examples/`](examples/). The test module `crates/shaar/src/config/network/guide_examples_tests.rs` loads these five ktav examples verbatim and checks the field values and the validation messages quoted on this page. Written and executed are separate facts: see [limits-and-evidence.md](limits-and-evidence.md) for the CI run.

## Two shapes of file

| Shape | Selected by | Examples |
|---|---|---|
| Direct-only (legacy) | no `network` object | [`server-direct.ktav`](examples/server-direct.ktav), [`client-direct.ktav`](examples/client-direct.ktav) |
| Composed (DHT, optional signaling relay, Yggdrasil) | a `network` object | [`server-composed.ktav`](examples/server-composed.ktav), [`client-composed.ktav`](examples/client-composed.ktav), [`server-composed-norelay.ktav`](examples/server-composed-norelay.ktav) |

Without `network` the binaries run direct-only and print that the configured `fallback` is not active. With `network` they run the composed startup. There is no silent switch between the two.

## Server fields

| Field | Required | Default | Rules |
|---|---|---|---|
| `target` | yes | none | Numeric loopback socket address, nonzero port. The only place the server ever connects to. DNS names are not accepted. |
| `bind` | no | `0.0.0.0:0` | Socket address of the direct QUIC endpoint (direct-only shape). With `0.0.0.0:0`, the endpoint tries 100 key-ordered ports (`shaar::network::ports`) and requests an OS-selected port only if none binds; an explicit port is used as given. **Rejected in the composed shape** (a valid explicit top-level `bind` with `network` fails validation with ``invalid configuration value for field `bind` (NotApplicable)``; a malformed one is `InvalidAddress` first): the composed startup binds the native socket itself, IPv4 `0.0.0.0:0` (a port of the key-ordered set, as above) plus an optional IPv6 `[::]:0`, and prints the chosen port (see [operations.md](operations.md)). The nested `network.mainline.bind` and `network.signaling.bind` are separate fields. |
| `key_file` | no | `shaar.key` | Non-empty path of the seed file (32 raw bytes, or the 94-byte encrypted form written by `key encrypt`, see [operations.md](operations.md)). |
| `allowlist_path` | no | `allowed.txt` | Non-empty path of the allowlist (see [operations.md](operations.md)): at most 256 entries; with `network`, punch and Yggdrasil fallback serve at most 16 of the keys (see [operations.md](operations.md#allowlist-server)). |
| `fallback` | no | `standby` | `signal` or `standby`. See [operations.md](operations.md#path-modes). |
| `publish_address` | no | `off` | `off`, `plain` or `encrypted` (case sensitive); it takes effect only in the composed shape (direct startup publishes nothing, although the parser accepts a valid `publish_address`/`address_key_file` pair in a direct-mode file). `off` omits the DHT-voted extra address and all Yggdrasil listener advertisements. The Server can still publish its direct endpoint snapshot, which is not filtered to private addresses. `plain` adds ONE entry to the DHT record: the public IP that the DHT nodes observed for this Server (a majority vote of BEP 42 observations) with the local QUIC port — replaced by the granted external port of a live router mapping of this Server itself when that granted port differs — so a Client behind a different NAT can try it directly. **`plain` makes the Server's public IP readable by anyone who looks up its key.** This vote is untrusted and is not authenticated: a wrong address costs a Client at most one bounded dial attempt, and voted addresses that are loopback or otherwise special (including link-local, multicast, broadcast, or wildcard destinations) are never added. Separately, record validation permits loopback endpoint-snapshot addresses; it rejects wildcard, multicast, broadcast, the synthetic prefix, unsupported transports, and IPv6 addresses with nonzero scope ID or flow info. This policy does not filter every numeric address in Yggdrasil's range. The record keeps its limit of 4 addresses in every mode. A host with more keeps the public address, then the IPv4 address by which it reaches its router (found from its own routing table, nothing is sent), then other public addresses, then the rest in ascending order. With no observation yet, the record is unchanged; a changed observation updates the record through the normal refresh. `encrypted` publishes the same list (the endpoint addresses and the voted public address) sealed: the record carries no plain address, only a ChaCha20-Poly1305 value under a key derived (HKDF-SHA256) from `address_key_file` and bound to the Server key and the signed timestamp. Only a Client that holds the same key file (`address_key_file` in its own config) learns the addresses; anyone else sees that a record exists, its size and its sequence number. A Client without the key, or with a wrong one, gets no address from the record and keeps the rendezvous and Yggdrasil paths. A Server holds exactly one key (the sealed value travels in the 245-character `user-data` attribute): the audience is whoever is given that file. |
| `address_key_file` | with `publish_address: encrypted` | none | Non-empty path of a raw 32-byte key file, in the identity key format and with the same owner-only permission checks (create it with the keygen example of [operations.md](operations.md#keys) and keep it out of version control). Required with `encrypted` and rejected with `off` or `plain`. A key-file failure precedes product endpoint binding, but bootstrap hostname resolution can already have occurred; an unreadable file stops the start with `address key file could not be loaded`. |
| `network` | no | absent | Composed settings, see below. |
| `program_streams` | no | none (inherit) | Positive integer (1 to 4294967295): the process-wide cap on concurrent admitted service streams for the whole binary process, shared by every Server of the process according to each Server's `weight` (below). Omission inherits the total installed in the process so far (by this file, an earlier `from_config*` load, or an SDK `ProgramBudget::install`); with neither an explicit value nor an installed budget the Server runs uncapped. An explicit value agrees with an already-installed equal total (both share one process account) and conflicts with a different installed total: the start fails with the SDK budget error ``program_streams conflicts with the installed program budget totals``. Validated before the role starts; the value is never echoed in diagnostics. |
| `program_threads` | no | none (inherit) | Positive integer (1 to 4294967295; a total below four is refused: ``program_threads must be at least four``, or in the direct CLI shape ``field `program_threads` is out of range``). In the CLI, direct and composed (`network` present) Servers alike then serve on a dedicated multi-thread runtime on its own thread, sized by the SDK facade layout function: `W = min(P, ceil((T-2)/2))` workers and `B = min(512, T-2-W)` blocking slots (`P` is available parallelism and `T` is the configured total). The current-thread bootstrap reads the configuration, key and allowlist, then waits for the serving thread. Without the setting the CLI Server serves on one thread; set it when one core limits the Server, for example with several busy sessions. The Client configuration has no such setting, and `shaar client` runs on one thread. These are source-described code paths, not measured runtime results. The value is never echoed in diagnostics. CI acceptance remains intended, not verified here; see [limits-and-evidence.md](limits-and-evidence.md). |
| `weight` | no | `1` | Positive integer: this Server's share of the process-wide stream budget relative to the weights of the other active Server identities. A weight that conflicts with the same identity's already-live registration fails naming the field (``budget weight conflicts with the identity's live registration``); registration happens once per built Server — do not attach the same identity again. Without any process budget the weight has no effect. Naming `weight` (any positive value, including 1) together with `program_threads` activates the weighted work gate for that Server's shared-generation start, while an omitted `weight` keeps the Server ungated even with a thread total installed. |
| `soft_streams` | no (paired with `slow_bytes_per_second`) | none | Positive integer (1 to 4294967295): the soft unpaced share of this Server's running streams; a stream admitted below it runs at full rate. **Paired field: `soft_streams` and `slow_bytes_per_second` must be set together or not at all**; exactly one present fails validation naming the missing field. Absent, every admitted stream runs unpaced (the legacy behavior). |
| `slow_bytes_per_second` | no (paired with `soft_streams`) | none | Positive integer (1 to 18446744073709551615): unlike the other integer fields this one takes the full positive `u64` range. This is an independent byte-rate limiter for each paced stream, shared by that stream's two directions (not an aggregate across streams). Each paced stream's token bucket starts with, and holds at most, `min(rate, 8192)` bytes of credit. Every stream admitted while the key already holds at least `min(soft_streams, floor share)` running streams is paced, including every stream taken from the shared pool above the floor share; a stream that the pool or the program total does not admit is refused as before. The fields only shape the Server's own gate: they need a stream budget account, so with neither an installed nor a declared `program_streams` total the start fails naming `slow_bytes_per_second`. Values are never echoed in diagnostics. |

These budget fields are edited in the ktav file, not with `config set`; `config check` validates
a budget but does not attach it to a runtime. Each active identity receives a hard floor share
`floor(total × weight / active weight sum)` of the total, recomputed on every activation,
reweight and deactivation. The unreserved remainder — `total` minus the sum of the floor shares,
zero whenever the split is exact — is a shared pool with no per-key reservation: a stream is
admitted from the floor whenever the key sits below its floor and the program total has room,
and otherwise from the pool only while a pool slot is free and the OPENing key holds the
minimum scheduling pass among itself and the identities with a fresh demand record (ties by
ascending key bytes). Every pool grant advances the winner's pass by `2^64 / weight`, so the
pool is taken in weighted turns by the identities that keep asking; a newly activated identity
joins at the current minimum pass (it neither jumps ahead nor starves), reweighting changes the
stride only, and a released pool slot is immediately free — nothing reserves it; only a
subsequent OPEN takes it. Above-floor streams are admitted from the shared pool when the
pool has a free slot and the OPENing key holds the lowest scheduling pass among the fresh
demanders (ties by ascending key bytes); refusal occurs when the pool is full or the pass
comparison is lost (each records one bounded demand entry per identity, stamped at the
refusal time) or when the program total is reached (alone, it records nothing). Demand expires at 1 second (the
demand horizon): an older entry is ignored and removed lazily by the next admission. The
demand timestamps and that age bound determine freshness only, never rank. Progress
requires releases and retries within the horizon: a key whose demand went quiet stops
contending one second after its last refused open, and a freed slot is taken by the
lowest-pass successful OPEN among candidates and fresh demanders. There is no refused-stream queue,
no timers, and an OPEN costs one keyed lookup; only one above its floor that finds a free
pool slot also iterates over the recorded demand entries — never a scan of all active identities. Membership and weight changes never revoke
already-running streams: existing above-floor charges stay counted and the pool counter is
recomputed on the rebalance, so nonrevocable survivors can temporarily push the counter above
the recomputed pool until those streams end, while new admissions always require a free pool
slot and the program total (including stale-generation guards) is always enforced.

## Client fields

| Field | Required | Default | Rules |
|---|---|---|---|
| `server` | yes | none | Server public key, hex (64 characters) or base32, validated as an Ed25519 public key. This is the only locator in the composed shape. |
| `server_address` | direct-only: yes at runtime; composed: no | none | Numeric socket address: not wildcard, not multicast, not broadcast, port nonzero, and not Sha'ar's synthetic transport prefix (`fd15:070a:510b::/48`). This prefix check is not a blanket filter on every numeric address in Yggdrasil's range. In the composed shape it is an optional direct-address hint. After a loss, even while standby is active, each background attempt retries the hint once if its wait for a record yields no usable address. A pending lookup continues. |
| `listen` | no | `127.0.0.1:2222` | Loopback socket address of the local TCP listener. Port 0 is accepted by the parser; both shapes print the chosen address as `listening=<ip:port>` on stdout. |
| `key_file` | no | `shaar.key` | As for the server. |
| `fallback` | no | `standby` | As for the server. |
| `address_key_file` | no | none | Raw 32-byte key file that opens the Server's `encrypted` record and seals this Client's own endpoint snapshot (the same file the Server was given). Composed shape only: with no `network` object it is rejected (``NotApplicable``). Without it an encrypted record yields no address and the other paths are used. |
| `network` | no | absent | Composed settings, see below. |

## Connection settings (both roles)

An optional top-level `connection` object applies to either role. In ktav, use an object with unquoted field names and positive decimal integer scalars (not `::` string scalars). Omitted members keep the current defaults. To reduce periodic checks and save traffic, both communicating ends must set a slower `check_interval_ms`; each end sends checks on its own schedule, so a default end keeps sending faster checks. `check_interval_ms` is limited to 500..=5000; iroh ignores higher check intervals. `path_idle_ms` must be greater than twice `check_interval_ms` and at most 15000; iroh clamps higher path-idle values. `idle_ms` must be greater than `path_idle_ms` and at most 60000. Longer idle or loss-grace settings, and slower checks, can mean a longer interruption before a dead direct path is detected. The nominal 8500 limit applies only to payload standby (`fallback: standby` in the composed shape): a nominal `idle_ms + check_interval_ms + loss_grace_ms` above 8500 requires `slow_failover: true`. For both ends to accept the longer interruption, use compatible values and opt in at both ends. Direct-only roles have no payload standby and are not subject to this budget check.

| Member | Default | Constraint |
|---|---:|---|
| `check_interval_ms` | 1500 | 500..=5000; iroh ignores higher values |
| `path_idle_ms` | 4000 | Greater than twice `check_interval_ms`, at most 15000; iroh clamps higher values |
| `idle_ms` | 5000 | Greater than `path_idle_ms`, at most 60000 |
| `loss_grace_ms` | 2000 | 100..=10000 |
| `retry_base_ms` | 500 | 100..=300000 |
| `retry_cap_ms` | 4000 | 100..=300000 and at least `retry_base_ms` |
| `maintenance_cap_ms` | 60000 | 100..=300000 and at least `retry_cap_ms` |
| `max_attempts` | 6 | 1..=32 |
| `slow_failover` | false | Boolean opt-in for a nominal payload-standby budget above 8500 |

A Client without `network` dials one address, and the retry values have defaults of their own there: `max_attempts` 3, `retry_base_ms` 250 and `retry_cap_ms` 500 (or the base, if that is longer). Each attempt has 12 s, and each pause is twice the one before it, up to the cap. `loss_grace_ms` and `maintenance_cap_ms` cannot act there and are refused by name. A Server dials nobody, so its retry values have an effect only when it runs as a `Peer` of the SDK.

See the complete direct-server ktav example, [`server-direct.ktav`](examples/server-direct.ktav). Existing files that omit `connection` retain current defaults.

## The `network` object (both roles)

If `network` is present, **all three sections are required** and are checked in this order: `mainline`, `signaling`, `ygg`.

| Field | Required | Default | Rules |
|---|---|---|---|
| `network.mainline.bind` | no | `0.0.0.0:0` | IPv4 socket address for the Mainline DHT UDP socket. |
| `network.bootstrap_dns` | no | `auto` | Resolution mode for bootstrap names; see prose below. |
| `network.mainline.bootstrap` | yes | none | 1 to 4 numeric or DNS entries; see prose below. |
| `network.mainline.pkarr_relays` | no | none | 0 to 4 raw entries (duplicates count toward the limit, though a repeated entry is used once), each a public pkarr relay base URL, `https://` with a domain name and nothing after it (no user, path, query or fragment), or `http://` to a loopback IPv4 address for a local test relay. The Server additionally mirrors the latest packet to each of them over HTTPS, subject to per-relay pacing: a relay that answers `429` pauses its traffic; requests coalesce during a send-gap wait, so only the newest packet is sent, while offers skipped during a rate-limit pause are not automatically replayed and need a later offer or refresh. This is on top of its own DHT publication and never delays it; a relay does the DHT put from a well-connected host and reports how many nodes stored it, or `?` when that count is unknown, which matters for a Server on a mobile link. The Client reads from them: a record lookup races the eligible relays' reads against the DHT lookup (each reader keeps per-relay fixed windows, so a relay can be skipped or temporarily silenced); the first record that verifies (signature, key, freshness, address key) is used at once, and anything else from a relay (no record, an error, a bad or old packet) is ignored, so a relay can withhold a record but never forge one; it sees the Client's IP address and the key being asked for. Nothing is contacted unless entries are listed: examples are `https://pkarr.pubky.app`, `https://pkarr.pubky.org` and `https://relay.pkarr.org` (third-party services; the relays of n0 are not used). The relay sees the signed record, which is encrypted when `publish_address: encrypted` is set. A plain composed Client publishes no record of its own, so it sends nothing to a relay but these reads; its `address_key_file`, when set, only opens the Server's sealed record. A `Peer` or a Server that also dials keeps its publication and mirrors it. |
| `network.signaling.bind` | no | `0.0.0.0:0` | Socket address of the libp2p signaling TCP listener, opened only with a relay. Without the relay pair the field is still accepted and validated but has no effect: no libp2p carrier runs and nothing listens. |
| `network.signaling.relay` | no (together with `relay_address`) | none | libp2p PeerId (base58, usually starting `12D3KooW`) of the pinned relay node. The pair is optional: **both fields together or neither**; exactly one present fails validation naming the missing field. |
| `network.signaling.relay_address` | no (together with `relay`) | none | Numeric socket address of that relay (same rules as `server_address`). |
| `network.own_relay.key_file` | required when `network.own_relay` is present | none | Server-only raw 32-byte identity seed, owner-only, distinct from the Server identity; encrypted key files are refused. |
| `network.own_relay.listen` | required when `network.own_relay` is present | none | Numeric concrete unicast socket address with a nonzero port. |
| `network.own_relay.keys` | no | Server allowlist | Optional nonempty list of public keys admitted by the relay; if set, it replaces the allowlist and stays as written until the Server stops. Without it the relay follows the contact list that a program changes through the SDK; the command line reads its allowlist file only at the start. |
| `network.own_relay.max_reservations` | no | relay backend default | Optional reservation limit, validated against the relay backend's bounds. |
| `network.ygg.peers` | no when `network.ygg.listen` is non-empty; otherwise yes | none | 0 to 4 Yggdrasil peer URIs when listening, otherwise 1 to 4. Empty/omitted peers are valid only when listening is configured. Peer URIs use scheme `tcp` or `tls`, non-empty host and an explicit nonzero port. Query options such as `key`, `priority`, `password`, `maxbackoff`, `sni` are checked structurally. A URI that names no `maxbackoff` is dialled with `maxbackoff=60`, so a peer that was unreachable is tried again within about a minute. Never echoed in diagnostics; they may carry secrets. When a Server listens and also dials, it forwards for the public mesh. |
| `network.ygg.listen` | no | none | Server-only; 0 to 4 Yggdrasil listener bind URIs checked with the peer URI rules plus a numeric IP host. Empty means no listener. A listener with no effective allowed keys is rejected. It takes a snapshot of allowed keys at start: changes, including removing a key, take effect only after restart; an existing link for a removed key stays open until restart. If a bind fails, the failure is reported once and the listener is not retried until restart. Outbound peer retries are unchanged. For the first actually bound, non-loopback IPv4 `tcp` or `tls` listener, the Server may request a TCP router mapping; only a granted public IPv4 address is eligible for optional publication through the existing refresh path. Configured entries remain first, with the mapped entry subject to the configured first-two-address limit and duplicate suppression. `publish_address: off` excludes this mapped address; UDP mapping remains tied to the native Server endpoint. |
| `network.ygg.listen_keys` | no | Server allowlist (effective by default) | Server-only; public-key texts forming an inbound listener allowlist, with no separate configuration cap. If present, exactly these keys are admitted until the Server stops. Without it the listener follows the contact list that a program changes through the SDK; the command line reads its allowlist file only at the start, so an edit of the file takes effect after a restart. Keys accept uppercase or lowercase hex. Key text is never echoed in diagnostics or Debug output. |
| `network.ygg.advertise` | no | none | Server-only; 0 to 2 numeric public TCP/TLS listener URIs, accepted only with `network.ygg.listen`. They share the signed address record: `plain` exposes them to anyone reading it; `encrypted` reveals them only to openers. With `publish_address: off` (the default), listening still works locally, but no listener entry leaves the Server, even in a sealed record or relay copy. A pinned Client on standby reconciles them beside configured peers; no share-code changes, mapping or persistence. |

Bootstrap name resolution (`network.bootstrap_dns`): `auto`, the default, resolves each host name
through the compiler-emitted catalog of encrypted resolvers (DoT/DoH), requiring two independent
witnesses to agree on one IPv4 address, with the selector's own bounds retained (1.5 s per attempt,
3.5 s per batch) under its shared 5 s encrypted-stage deadline; every name WITHOUT a verified
agreement is retried alone through the system resolver, at once and under its own separate 5 s budget, so
the total lookup windows stay at most 10 s (the cold 1 s cache load and the awaited cache flush are
outside this bound). An agreed answer is never replaced and never retried, and a system fallback
answer never enters the resolver's cache. Only a system-fallback lookup that ANSWERED emits
telemetry:
exactly one redacted line per downgraded name, when the mode is `auto` (the only mode with a
fallback); an unanswered system lookup emits no line. The line goes to the installed `LogSink`.
Without a sink, CLI and file-configured roles use stderr; SDK builder telemetry is silent.

The start does not wait for the slowest name. Beside a configured numeric address the names have
1.5 s from the start: the number is not proven to work, so an ordinary lookup may still join it, but
silent names do not hold the start (a dead number with a name slower than that needs a restart, or
names alone). Otherwise, 500 ms after the first usable address the role goes on
with what it has: enough for the usual spread of parallel lookups, small against the 3 s first-byte
criterion. In `auto` a system answer alone never cuts off a name whose encrypted lookup is still
running: the 500 ms start at the first agreed answer, or once no encrypted lookup is pending. A name
still pending then is dropped: its late answer is neither used nor cached, and a name dropped in the
encrypted stage is not sent to the system resolver. Each dropped name emits one line (a name dropped
in the system stage keeps its downgrade marker, unanswered):

`shaar: bootstrap-dns-given-up stage=<encrypted|system> role=<role>`

The DHT may therefore begin with a single bootstrap node. The direct socket and Yggdrasil do not
wait for the resolution: they start while the names are pending. The DHT starts when it ends, and the
role is ready only after that, so no dial or publication happens earlier. A failed resolution closes
what was started before the start returns its error.

When no name resolves and there is no numeric entry, `auto` and `system` start the DHT from up to
four nodes of the warm cache (`dht-warm-v1.ktav` in the data directory: public addresses verified
within the last 7 days) and emit `shaar: bootstrap-warm-start nodes=<N> role=<role>`. With no such
node, and always in `verified`, the start fails with the typed error below.

`shaar: bootstrap-dns-downgrade method=system
reason=<no-agreement|deadline|no-resolver> role=<role>`

The line names no host, address, key or path. `verified` is the strict encrypted-only mode with no
fallback; `system` is the only mode that calls the system resolver exclusively. A rejected spelling
fails with ``invalid configuration value for field `network.bootstrap_dns` (InvalidEnum)`` naming
the field only.

Each `network.mainline.bootstrap` entry is a numeric IPv4 `address:port` (not wildcard, multicast
or broadcast) or a DNS `host:port` (letters, digits and inner hyphens, at most 63 bytes per label
and 253 in all; the final label cannot be all digits); the port is nonzero. Host names are resolved
concurrently at composed startup (at most four names at once) under the mode's lookup windows
(`network.bootstrap_dns` above); each successful resolution contributes its first usable IPv4
address with the configured port, numeric entries kept first in configured order, resolved host
answers in their configured source order, duplicates dropped. Failed names are skipped while usable
independent endpoints remain; the typed startup failure depends on the mode — see the
resolution-failure paragraph below. The parser itself builds in no bootstrap node; files written by
`init` carry public ones (below).

Bootstrap resolution failures are typed per mode and name no host, address or upstream text. In the
strict `verified` mode a name that fails is skipped while another usable independent endpoint
remains; startup fails with `StartupError::BootstrapDns` when NO usable endpoint remains (numeric
entries aside) or when the verified resolver cannot start at all (for example a rejected catalog;
that failure is raised before any endpoint is checked), rendering only the
encrypted-stage class (`verified bootstrap DNS: <class>`). In the default `auto` mode every unagreed
name is retried once alone through the system resolver under a separate 5 s budget, so the lookup
windows total at most 10 s; the cold 1 s catalog load and the awaited cache flush run outside that
bound. When BOTH stages leave no usable endpoint (and there is no warm node), startup fails with
`StartupError::BootstrapDnsLastResort { verified, system }`, naming each stage's redacted class
(`verified bootstrap DNS: <class>`; `system bootstrap DNS: <class>`). In the explicit `system`
mode startup fails with ``no bootstrap host of `network.mainline.bootstrap` could be resolved``
when no usable endpoint remains and there is no warm node.
The command-line Client and Server do not exit on such a failure: they wait and start again
(see *Start without internet* in [operations.md](operations.md)); a library caller receives the error.

The configuration parser provides no default relay, bootstrap node or Yggdrasil peer and
contacts nothing. Files written by `init` (SDK: `identity::provision_with` with
`NetworkChoice::Public`) carry the public bootstrap hosts `dht.libtorrent.org:25401` and
`router.bittorrent.com:6881` and the public Yggdrasil peers `tcp://ygg-pa.incognet.io:8883` and
`tcp://mo.us.ygg.triplebit.org:9000`, never a relay; `--private` (`NetworkChoice::Private`) and the
legacy first run write direct-only files. Bootstrap hostnames in production are resolved through the
encrypted catalog in the default `auto` mode (`network.bootstrap_dns` above), where every name
without a verified agreement is retried once through the system resolver as the last resort; the
explicit `verified` mode is the strict encrypted-only mode with no fallback, and only the explicit
`system` mode calls the system resolver exclusively. Without the relay pair the composed startup
runs no libp2p carrier and opens no signaling listener (separately configured pkarr HTTPS traffic can still
occur): the Server publishes its record and serves through the DHT and Yggdrasil paths. Native is
preferred when usable; in standby, Yggdrasil may dial concurrently and become usable first. A
Client's one live-session slot is per endpoint, so Native and standby sessions can coexist; it is
not a process-wide Client cap. Punch coordination uses mutually exclusive channels: without a pinned
signaling relay, it runs over the Yggdrasil bridge control channel when available; with a pinned
signaling relay, it uses the authenticated carrier channel instead. The Server answers authenticated
punch offers and fires bounded probe bursts over the selected channel; each side prints one stderr
line per punch attempt (exact grammar in [operations.md](operations.md)). Neither channel enables
relay payload. A configured relay is a libp2p relay node that you must supply: this repository ships no
separate relay program, but a composed Server can run one for named keys (`network.own_relay`).

## Validation order and error messages

Validation runs before the role starts; in the composed shape bootstrap hostname resolution can already have occurred before the key files are loaded and the endpoints are bound. Syntax and unknown-field errors come first, then field by field: the Server checks the `publish_address`/`address_key_file` pair before `target`, and the Client checks `listen` before `server_address`; parsing a server `bind` is not dial-destination validation (`fallback` and `publish_address` are checked together with the merge). Messages never contain the rejected value, key material or unknown field names:

| Message | Meaning |
|---|---|
| ``invalid configuration value for field `target` (MissingRequired)`` | A required field is absent. |
| ``invalid configuration value for field `target` (NotLoopback)`` | `target` or `listen` is not a loopback address. |
| ``invalid configuration value for field `target` (InvalidPort)`` | `target` has port 0 (also bootstrap entries). |
| ``invalid configuration value for field `bind` (InvalidAddress)`` | Not a numeric socket address, or unusable (wildcard/multicast/broadcast/port 0 where forbidden); an invalid explicit composed top-level `bind` is reported this way before applicability is checked. |
| ``invalid configuration value for field `bind` (NotApplicable)`` | A valid explicit top-level `bind` is present together with a `network` object (composed server). Remove it. |
| ``invalid configuration value for field `server` (InvalidKey)`` | Not a valid hex/base32 Ed25519 public key; also an invalid relay PeerId (`network.signaling.relay`). |
| ``invalid configuration value for field `fallback` (InvalidEnum)`` | Not exactly `signal` or `standby` (case sensitive). |
| ``invalid configuration value for field `key_file` (EmptyPath)`` | Present but empty path (also `allowlist_path` and `address_key_file`). |
| ``invalid configuration value for field `publish_address` (InvalidEnum)`` | Not exactly `off`, `plain` or `encrypted` (case sensitive). |
| ``invalid configuration value for field `address_key_file` (MissingRequired)`` | `publish_address: encrypted` without a key file. |
| ``invalid configuration value for field `address_key_file` (NotApplicable)`` | A server key file with `off` or `plain`, or a client key file without a `network` object. |
| ``invalid configuration value for field `network.ygg.peers` (InvalidUri)`` | Unsupported scheme, missing host or port, port 0, malformed query. |
| ``invalid configuration value for field `network.mainline.bootstrap` (TooFew)`` / `(TooMany)` | List is empty / has more than 4 entries (also `network.ygg.peers`). |
| ``invalid configuration value for field `network.mainline.pkarr_relays` (InvalidUri)`` / `(TooMany)` | An entry is not an `https://` relay base URL as above / the list has more than 4 entries. |
| ``invalid configuration value for field `program_streams` (InvalidInteger)`` (also `program_threads`, `weight`, `soft_streams`, `slow_bytes_per_second`) | The value is not an accepted integer representation (for example, a wrong shape, boolean or nonnumeric text). |
| Integer `OutOfRange` / `InvalidInteger` | ktav's lexical representation can affect classification: negative decimal and out-of-range magnitudes may be `OutOfRange`, while some forced strings (for example `slow_bytes_per_second:: 99`) can be accepted. Use unquoted positive integers. |
| ``invalid configuration value for field `slow_bytes_per_second` (MissingRequired)`` / ``... for field `soft_streams` (MissingRequired)`` | Exactly one field of the slowdown pair is present; set both together or remove both. |
| `configuration parse error (syntax, line N, offset M)` | ktav syntax error; location only. |
| `configuration parse error (schema)` | Unknown field or wrong value shape; no field name is reported. |
| `configuration file loading failed (Io)` / `(TooLarge)` / `(InvalidUtf8)` | The file cannot be opened/read, exceeds 1 MiB, or is not UTF-8. |

SDK loaders return `configuration file loading failed (<Io|TooLarge|InvalidUtf8>)`; CLI diagnostics add `shaar-server: configuration: ` or `shaar-client: configuration: `. Direct Client listener bind errors are `listen bind failed (<kind>)`. Syntax/schema errors are not attributed to a field; compare your file with the examples.

## Command line

| Binary | Invocation |
|---|---|
| `shaar-server` | `shaar-server` (starts if its effective existing config is complete; otherwise prints setup guidance and exits 1) · `shaar-server <target>` (provision, then serve) · `shaar-server --config <path.ktav>`. Mixing the forms is a usage error: `usage: shaar-server [--config <path.ktav> | <target>]` and exit 1. |
| `shaar-client` | `shaar-client` (bare invocation: an existing `./client.ktav` is loaded through ordinary config parsing, so incomplete/invalid content fails normal validation; if absent, provisions or reuses `<data>/client/client.ktav`, starts if that role config is complete, and otherwise gives missing-key/address setup guidance) · `shaar-client <server-key> [server-address]` · `shaar-client --config <path>`. Other forms print `usage: shaar-client [--config PATH] | [server-key [server-address]]` and exit 1. |

The unified binary also exists: `shaar <role> [<role arguments>...]` dispatches on the first word — `shaar server ...` takes the `shaar-server` rows above and `shaar client ...` the `shaar-client` rows, with the remaining arguments interpreted by that role's grammar. The grammar carries over unchanged, but the program name in the quoted `usage:` strings and in the error prefix is the one that was started: `shaar server` or `shaar client` for the unified binary.

Precedence: a positional `<target>` (server) or `<server-key>` / `<server-address>` (client) overrides the config file value **for that run only**; the config file is never rewritten by an override. The client persists the positional server key and address into its generated `client.ktav` at **first generation only** (as `server:: <hex>` / `server_address:: <addr>`); later positional values are again per-run overrides and the file is never rewritten afterwards. `init` writes a requested client pin only when it creates the config file; if it keeps an existing client config that names another server, it says so and gives the `config set server <server-key>` command for that file. Only a bare `shaar-client` — run with no arguments at all — checks `./client.ktav` in the working directory; if present, it goes through ordinary config parsing, so incomplete or invalid content fails normal validation rather than taking the first-run setup path. If absent, the bare invocation provisions or reuses `<data>/client/client.ktav`: a complete existing role config starts, while a newly generated template without a server key prints setup guidance. Positional and `--config` forms do not check `./client.ktav`. The server's generated `server.ktav` has no `target:` line; the positional target fills the gap without touching the file. There are no logging flags. Subcommands accept `--help` and, after the subcommand name, the password options: the first non-empty source wins in the order `--password`, `SHAAR_KEY_PASSWORD`, `--password-file`, standard input (when it is not a terminal), terminal prompt.

### Generated first-run files

What the binaries **write** on first run (these are not example files; see [operations.md](operations.md#first-run)). Values use the `::` literal-string form so paths and hex keys always parse as strings.

Server `<data>/server/server.ktav` (note: no `target:` line — the comments explain that `target:` must be added, or a positional target can be given):

```text
## Sha'ar Server configuration (ktav 0.9), generated by the first run.
## The binary never rewrites this file; edit it freely.
## Set the local TCP service to forward to by adding one line, for example:
## target: 127.0.0.1:8080
## Or run: shaar-server 127.0.0.1:8080
key_file:: <path of shaar.key>
allowlist_path:: <path of allowed.txt>
```

Client `<data>/client/client.ktav` (`key_file::` always; `server::` and `server_address::` are written only when the corresponding positional arguments were given at first generation, and the file is never rewritten afterwards):

```text
## Sha'ar Client configuration (ktav 0.9), generated by the first run.
## The binary never rewrites this file; edit it freely.
## client: the server key pins the server; server_address is required today
## (direct-only first run); both may also be given on the command line.
key_file:: <path of shaar.key>
server:: <64 hex server public key>
server_address:: <server ip:port>
```

Server `<data>/server/allowed.txt` starts as a comment-only template (an empty allowlist denies everyone):

```text
## Sha'ar allowlist: one client public key per line (64 hex characters).
## Empty lines and lines starting with # are ignored.
## An empty allowlist denies every client.
## Append a client key as one line, then RESTART the server: the file is
## read once at startup.
```
