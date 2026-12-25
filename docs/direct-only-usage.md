# Direct-only Server/Client quick start

This document describes the direct-only shape (no `network` object) of the current `shaar-server` and `shaar-client` binaries. It is not a claim of complete production acceptance. The complete guide, including the composed shape (DHT, relay, Yggdrasil), is in [guide/](guide/README.md); where the two differ, the guide is current. Use ktav 0.9 syntax; both config schemas reject unknown fields. The examples use the scalar and socket-address forms present in `crates/shaar/tests/config.rs` and the ktav fixtures.

## 1–3. Configuration, keys and ports

These are described in one place only, the guide:

- [First run and the shapes](guide/README.md): `init` creates the key, the configuration and (for the Server) the allowlist.
- [Operations](guide/operations.md): the key commands (`address`, `key export|import|public|encrypt`), the key file forms, the allowlist and `config check`.
- [Configuration reference](guide/configuration.md): every field and default, including how `bind` and `listen` choose a port.

## 4. Start and use

Start the target service on the server, then launch the server and client:

```text
shaar-server --config server.ktav
shaar-client --config client.ktav
```

The unified binary offers the role-qualified equivalents `shaar server --config server.ktav` and `shaar client --config client.ktav`: the first argument selects the role, and the remaining arguments follow the same grammar as the legacy executables above.

The client also accepts no arguments, in which case it reads `client.ktav`. Connect a local application to `127.0.0.1:2222`; its TCP streams are forwarded through the authenticated direct session to the server's configured loopback `target`. The client retries failed dials up to three times with bounded timeouts/backoff. Errors classified as access-denied or peer-mismatch are not retried, but a wrong pinned key can surface as a generic connection failure and consume the retry budget. A live session is reused. If it closes, workers for that session are retired and a later accepted local connection initiates a new dial. This is not a promise that existing streams survive reconnection.

## 5. Limits and transport restrictions

`fallback` accepts `signal` or `standby` and defaults to `standby`. Without a `network` object both binaries accept either value, print a notice that the configured fallback is not active and run direct-only; `standby`/Ygg fallback is unavailable in this shape. Signal carries no application data and signaling negotiation is unsupported here. There is no relay/data fallback or guaranteed NAT traversal. Server admission is capped at 32 sessions; the client endpoint allows one session and accepts at most 16 concurrent local stream workers. The allowlist is checked before target forwarding. Expose only a target service you intend to make reachable by allowlisted clients.

## 6. Shutdown and security

Stop either process with Ctrl-C; on Windows both also handle Ctrl-Break. The server stops accepting and drains active session tasks before closing its endpoint; the client aborts stream workers, drops its session/listener and closes its endpoint. The client listener does not authenticate local applications: any process able to reach it can use the client's authorized access. Restrict access to the host and its local network namespace accordingly. Keep key files private and out of logs/configs, use a trusted channel to distribute the server public key, and keep the allowlist to intended client keys. A compromised client key grants that identity allowlisted access; a compromised server seed permits server impersonation. Direct peer addresses expose network metadata; this setup does not provide anonymity, protect compromised hosts, or defend against volumetric denial of service.

## 7. Acceptance status

D1 (the direct-only Server/Client milestone) has real-process acceptance. The tests in `crates/shaar/tests/identity/process_smoke*` start the actual `shaar-server` and `shaar-client` binaries with ktav config files and key files, and cover:

- byte-exact loopback forwarding through the client's local port to the server's target;
- startup validation (bad config, busy listener) and rejection of an empty allowlist or a wrong server pin, with zero connections reaching the target;
- recovery after the target becomes available, and cancellation of an active native dial;
- console shutdown, rebinding the same port, and a server restart with the client reconnecting.

They passed in GitHub CI on Linux and Windows for `341e14b` (`direct-d1-complete-152`, run 40807774299; `develop`, run 40813234362) and for `86080b9` (`license-d1-combined-166`, run 40814009922).

This acceptance is scoped: it runs on loopback inside CI runners. It does not establish operation on every home or mobile network, the Yggdrasil adapter (P07), or production readiness. Earlier P03 evidence covers the scoped signaling-only and controlled NAT experiments; see the path verification document for its limits.

## Source references

- `crates/shaar/tests/config.rs` and `crates/shaar/tests/fixtures/{server,client}.ktav` — ktav syntax examples and parser cases.
- `crates/shaar/src/config/server/mod.rs` and `crates/shaar/src/config/client.rs` — ktav fields, defaults, and validation.
- `crates/shaar/src/config/raw/` — fallback modes (`mod.rs`), address rules and excluded IPv6 prefix (`address_scope.rs`).
- `crates/shaar/src/identity/store/mod.rs` — key format, platform-specific permission checks and exclusive creation.
- `crates/shaar-server/src/main.rs` and `crates/shaar-server/src/cli/lib.rs` — invocation, binding, admission, allowlist parsing and shutdown.
- `crates/shaar-client/src/main.rs` — CLI, direct dialing, stream/reconnect lifecycle and shutdown.
- `docs/verification/iroh-paths.md` — limitations of experimental acceptance evidence.
