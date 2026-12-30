# Sha'ar Stack guide: from keys to a TCP connection

Sha'ar forwards one local TCP port of a client to one fixed loopback TCP service of a server; a program that embeds the Server through the [SDK](sdk-api.md) may hand the streams to its own in-process handler instead. Both sides are identified by Ed25519 keys; the client pins the server key and the server admits only allowlisted client keys.

| Page | Content |
|---|---|
| [operations.md](operations.md) | Keys, allowlist, startup, shutdown, `signal` vs `standby`, what the DHT record discloses, errors and recovery |
| [configuration.md](configuration.md) | Every ktav 0.9 field, defaults, validation messages |
| [sdk-api.md](sdk-api.md) | SDK: start at [the walkthrough](sdk-api.md#a-program-with-its-own-key-and-contacts) of a program with its own key and contacts; then the reference and one [table of bounds](sdk-api.md#bounds) |
| [limits-and-evidence.md](limits-and-evidence.md) | OS, NAT, relay, Yggdrasil and FFI limits; the checks that were actually run and what was not |
| [examples/](examples/) | Config files, allowlist and key program used below; each is exercised by a test |

Labels: **Verified** = exercised by tests that ran in GitHub CI; **Source** = read from the code only; **Unverified** = no evidence. Public run 43671098240 completed an exchange whose Yggdrasil-standby route was inferred by exclusion; run 43751396899 directly observed Yggdrasil standby. Later local runs observed sealed-record opening/native forwarding on one Windows/LTE-Android pair; controlled fixtures cover only their specified cone-NAT case. These are bounded observations, not general acceptance: they establish neither general NAT traversal nor reliable cold discovery.

## The messenger example window

The window compiles and its parts that need no window are tested in CI (run 51264324376). CI also has a Windows [smoke test](../../crates/shaar/examples/messenger/window-tests/run.mjs), run when a change selects it: it starts the debug window with a fresh state folder, starts without a password, creates one address and waits for its QR picture, checks that the application process owns no TCP or UDP endpoint, closes the window and checks a zero exit code, no reported error or panic, and a non-empty state folder (that step passed in run 51353652204). **Unverified**: everything else in the window. It exists only for Windows and needs the Microsoft Edge WebView2 runtime; on other systems the binary says so and exits.

`cargo run -p shaar-messenger` opens it. The page is embedded in the binary and served by a custom protocol under a strict content policy. Addresses, keys, contacts and message history are kept encrypted in `%LOCALAPPDATA%\shaar\messenger-state` (the web view keeps its profile folder in `%LOCALAPPDATA%\shaar\messenger-web`).

- The first start asks for a password. Starting without one is a separate choice with a warning: anyone who copies the folder then reads it.
- A lost password cannot be recovered. "I forgot the password" asks you to type `START OVER`, renames the state folder to `messenger-state.aside-<time>-<n>` beside it and begins an empty one; nothing is deleted.
- "Change password" in the open window asks for the current password (left empty for data without one) and the new one twice; data without a password gets one the same way. A change does not replace the internal key: a copy of the folder made earlier still opens as before, with the old password or without one. The window cannot remove a password. A change that is stopped or fails leaves the old password or the new one.
- A damaged journal or vault is refused and left as it is; the screen then offers the same start over. One instance uses the folder at a time.
- Each wrong password, also at a change, delays the answer longer, up to 30 seconds. The password crosses the web view, whose copies of it cannot be wiped.

The chosen language (English, Russian or Hebrew) is saved with the other data and applied when the store opens. The screens before that (first start, password) cannot read it: they use the system language, or the one picked there, which is then saved once the store is open. It is kept nowhere outside the store, and a keys backup does not carry it.

"Pause" on an address refuses new connections to it, also from contacts, and stops publishing its record (copies already in the DHT last until they expire); connections that are already open go on. The page says so beside the control.

"Keys backup" in the open window writes the secret keys of the addresses with their contacts into one file under a password of its own, and imports such a file without changing what is there. Message history is not in it, and imported addresses arrive stopped.

Present limits: a share code is imported from a PNG picture through the Windows open-file dialog, scanned with a camera, or pasted as text; a contact is reached by its key, over a direct path or, when that is not available, over Yggdrasil standby (the window then says so). Neither path is promised on a real network.

## Choose a shape

| | Direct-only | Composed |
|---|---|---|
| Config | no `network` object | with a `network` object |
| Client needs | server key **and** a numeric `server_address` | server key only |
| Finds the server by | the address you give | the Mainline DHT |
| Fallback | none (`fallback` is accepted but not active) | `signal` or `standby` |
| You must supply | a reachable address | DHT bootstrap node(s) and Yggdrasil peers; a libp2p relay is optional |
| Evidence | real processes on loopback in CI | real processes against owned fixtures in CI, controlled NAT and blockade matrix |

The direct-only shape is the simplest path and is described first.

## Quick start with the subcommands (public networks, key-only client) **Source**

The subcommands ([operations.md](operations.md#subcommands)) generate the files, print the address and edit the configuration; the generated files already carry the public Mainline bootstrap hosts and Yggdrasil peers, so the client needs the server's key only. The SDK equivalent is in [sdk-api.md](sdk-api.md#the-facade-crate-root).

A single unified binary is also built: `shaar <role> [<role arguments>...]` (`shaar server ...`, `shaar client ...`) routes by the first word into the same command set as `shaar-server`/`shaar-client`; the role word replaces the executable name, so every command below can be run as `shaar server init` instead of `shaar-server init`, `shaar client connect` instead of `shaar-client connect`, and so on. The role-qualified form uses the same role-specific configuration files, data directories, key files and server allowlist as the corresponding legacy executable, and its first-run guidance names the program that was used to start it.

1. **Server machine:** `shaar-server init` prints `public_key=<64 hex>` (the address to hand out), `peer_id=` and `ygg_ip=`. Then `shaar-server config set target 127.0.0.1:8080` (your local TCP service). `shaar-server address` prints the address again.
2. **Client machine:** `shaar-client init <SERVER_KEY>` prints your own key (`your public key for the server allowlist: public_key=<CLIENT_KEY>`). If a configuration for another server is there already, it stays, and `init` prints the command that changes its server.
3. **Server machine:** `shaar-server allow add <CLIENT_KEY>`, then start the server: `shaar-server run` (the allowlist is read once at startup).
4. **Client machine:** `shaar-client connect` prints `listening=<ip:port>`; connect your application there. With the unified binary the same steps are `shaar server init`, `shaar server config set target 127.0.0.1:8080`, `shaar server address`, `shaar client init <SERVER_KEY>`, `shaar server allow add <CLIENT_KEY>`, `shaar server run`, `shaar client connect`.

`--private` writes direct-only files without public networks (the client then needs `--address ip:port`). `shaar-server config check` and `shaar-client config check` validate a configuration file and the files it names before you start (the server's allowlist, an address-key file when set, and the identity key; an encrypted identity key is checked for its form and access rights only, not opened) (with the unified binary: `shaar server config check`, `shaar client config check`). Contacting the public DHT and Yggdrasil peers is what the generated defaults do at startup; nothing in this guide proves a direct path through real NATs (see [limits-and-evidence.md](limits-and-evidence.md#nat-and-direct-quic)).

## Quick start (zero-configuration first run) **Source**

First-run provisioning creates/reuses a per-user data directory (`shaar-server`: `<data>/server/`, `shaar-client`: `<data>/client/`) containing a config template, an Ed25519 key file (`shaar.key`, never overwritten) and — for the server only — a comment-only `allowed.txt` template (an empty allowlist denies everyone). The server's no-argument form loads/provisions its data-directory files and starts if the effective config has a target; an incomplete config prints setup guidance and exits 1. Bare `shaar-client` first checks `./client.ktav`: when present, ordinary config parsing applies, so incomplete or invalid content fails normal validation rather than first-run setup. When absent, it provisions or reuses `<data>/client/client.ktav`; a complete existing role config starts, while a fresh template with no server key prints setup guidance. On Unix the role directory is created with owner-only permissions; an existing directory is reused and never re-permissioned. Existing files are reported as `kept:` and left byte-for-byte untouched, so provisioning is idempotent. The generated configs are direct-only (no `network` object). The unified binary behaves the same way when started as `shaar server` or `shaar client` with no further arguments: the first argument selects the role, and the remaining arguments are handled by that role's parser exactly as above.

For details on the data directory rules, the exact stdout contract and what the first run deliberately does **not** do, see [operations.md](operations.md#first-run).

1. **Provision and read the server key.** On the server machine run `shaar-server` (or `shaar server`) with no arguments. It loads/provisions the server files. If the effective config has a target, the server starts; if the required target is missing, it prints the summary lines, `public_key=<64 lowercase hex>`, `no forward target configured` and `next step: run shaar-server <target:port> or set target: in <config path>`, then exits with a failure status. A freshly generated server template has no target, so add one with the next step or use step 2 to start with a per-run target. (When started as `shaar server`, the printed next-step command is role-qualified: `next step: run shaar server <target:port> or set target: in <config path>`.)
2. **Start the server with a target.** Run `shaar-server 127.0.0.1:8080` (or `shaar server 127.0.0.1:8080`), where the target is your local TCP service. It prints the readiness line `bound=<ip:port> public_key=<hex>` first, then the operator block (`allowlist <path>: empty - append each client's public key as one line, then restart the server to admit it`, then `forward target: <target>`). Give each client your machine's reachable address with the bound port, plus the public key.
3. **Provision the client.** On the client machine run `shaar-client` (or `shaar client`) with no arguments. If `./client.ktav` exists, it is loaded through ordinary config parsing: a complete config starts, while incomplete or invalid content fails normal validation instead of printing first-run setup guidance. If it is absent, the data-directory config is provisioned or reused; a complete existing `<data>/client/client.ktav` starts, while a freshly generated template has no server key, so it prints the summary lines and `public_key=<64 lowercase hex>` — your own key for the server allowlist — then `no server key configured` and `next step: run shaar-client <server-public-key> <server-address>`, and exits with a failure status. (When started as `shaar client`, the printed next-step command is role-qualified: `next step: run shaar client <server-public-key> <server-address>`.)
4. **Allowlist yourself.** Append your public key as one line to `<data>/server/allowed.txt` on the server host, then **restart the server** (the allowlist is read once at startup).
5. **Connect.** Run `shaar-client <server-public-key> <server-ip>:<bound-port>` (or `shaar client <server-public-key> <server-ip>:<bound-port>`). The positional key/address are per-run overrides and do not rewrite the role-directory config from step 3, whether it was freshly provisioned or reused; for a freshly provisioned template only, set `server` and `server_address` in `<data>/client/client.ktav` for later bare reuse, ensuring no `./client.ktav` in the working directory takes precedence (a reused complete config may already contain the pin). If `./client.ktav` exists, bare startup loads that file instead. Pins supplied when `client.ktav` is first created are written then only. It prints `listening=<ip:port>` first, then the summary, `your public key for the server allowlist: public_key=<own hex>`, `pinned server: public_key=<server hex> address=<addr>` and `add your key as one line to the server allowlist file, then restart the server`. Connect your application to the printed `listening=` address; its TCP stream is forwarded to the server's `target`. A client whose key is not in `allowed.txt` is refused and the target sees no connection.
6. **Stop** both with Ctrl-C.

If something fails, [operations.md](operations.md#error-messages-and-recovery) maps each message to a cause.

## Quick start with explicit config files

You need the `shaar-server` and `shaar-client` binaries, or the single unified binary built with the `unified` feature of the `shaar-server` package (CI builds both; see [operations.md](operations.md#binaries)) and a program to create keys ([`examples/keygen.rs`](examples/keygen.rs), a tiny crate depending on `shaar`).

1. **Keys.** Create one identity per side and note the printed public keys:

   ```text
   keygen create server.key     # prints SERVER_PUBLIC (64 hex)
   keygen create client.key     # prints CLIENT_PUBLIC (64 hex)
   ```

2. **Allowlist** on the server host: `allowed.txt` with one line, `CLIENT_PUBLIC` ([`examples/allowlist.txt`](examples/allowlist.txt) shows the format).
3. **Server config** `server.ktav` from [`examples/server-direct.ktav`](examples/server-direct.ktav): set `target` to your service, for example `127.0.0.1:8080`. Keep `key_file`, `allowlist_path` in the working directory or adjust them.
4. **Start the target service**, then the server: `shaar-server --config server.ktav` (or `shaar server --config server.ktav`). It prints `bound=0.0.0.0:PORT public_key=SERVER_PUBLIC`.
5. **Client config** `client.ktav` from [`examples/client-direct.ktav`](examples/client-direct.ktav): set `server` to `SERVER_PUBLIC` and `server_address` to the server host's reachable IP and `PORT` (a numeric address; UDP must be allowed through any firewall).
6. **Start the client**: `shaar-client --config client.ktav` (or `shaar client --config client.ktav`). It prints `listening=127.0.0.1:2222`.
7. **Connect** your application to `127.0.0.1:2222`. Its TCP stream is forwarded to the server's `target`. A client whose key is not in `allowed.txt` is refused and the target sees no connection.
8. **Stop** both with Ctrl-C.

If something fails, [operations.md](operations.md#error-messages-and-recovery) maps each message to a cause.

## Quick start: composed (key-only client)

Same keys and allowlist (at most 256 entries; hole punching and Yggdrasil fallback serve only 16 of the clients, the others need a directly reachable Server: see [operations.md](operations.md#allowlist-server)). In addition you provide: 1 to 4 Mainline bootstrap entries (numeric IPv4 endpoints or DNS `host:port` names) and 1 to 4 Yggdrasil peer URIs; a libp2p relay pair is optional. `init` writes public bootstrap and Yggdrasil defaults, so you need not type them; nothing public has been tried beyond the recorded smokes.

1. Server: [`examples/server-composed.ktav`](examples/server-composed.ktav) with your values, `fallback: standby` or `signal`. Start it; read `public_key=` from its stdout line `bound=<ip:port> public_key=<hex>` (also on its stderr startup line).
2. Client: [`examples/client-composed.ktav`](examples/client-composed.ktav) with `server: <that key>` and the same `network` section (no `server_address`). The client prints `listening=<ip:port>` on stdout once its local listener is bound (so `listen` may use port 0).
3. Start the client and connect to `listen`. With `standby` payload may fall back to Yggdrasil when direct QUIC is blocked; with `signal` it fails closed. Details and limits: [operations.md](operations.md#path-modes).

## Tests that keep this guide honest

`crates/shaar/src/startup/facade/tests/guide.rs` compiles and runs `sdk-example.rs` and the program the SDK walkthrough quotes, `crates/shaar/examples/contacts.rs`; `crates/shaar/src/config/network/guide_examples_tests.rs` loads the five `.ktav` examples verbatim and asserts their values and the quoted validation messages; `crates/shaar-server/src/tests/allowlist.rs` parses `allowlist.txt` with the production parser; `crates/shaar/tests/sdk_network.rs` compiles `keygen.rs` and calls its `create_key` and `show_key` functions; `crates/shaar/src/identity/provision/tests/mod.rs` covers the provisioning layer; binary first-run tests exercise the two binaries' first-run flows, and the ignored process case `process_smoke::startup::real_first_run_bootstrap_without_arguments` is run by CI's process-feedback job. The CI impact map (`.github/ci/policy.py`) selects them when an example changes.
