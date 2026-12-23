# Operations: keys, startup, path modes, errors

Claims are tagged where it matters. **Verified** means exercised by tests that ran in GitHub CI (runs are listed in [limits-and-evidence.md](limits-and-evidence.md)). **Source** means read from the code and not separately exercised. **Unverified** means no evidence exists.

## Binaries

`shaar-server` and `shaar-client` are built by CI. CI also builds the single unified binary `shaar` from the `shaar-server` package with the `unified` feature: its first argument selects the role (`shaar server ...` or `shaar client ...`) and the remaining arguments are handled by that role's CLI. The exact CI build commands are:

```text
cargo build --locked -p shaar-server -p shaar-client --message-format=json
cargo build --locked -p shaar-server --features unified --bin shaar --message-format=json
```

The legacy `shaar-server` and `shaar-client` executables continue to be built as before. A fresh checkout cannot run a plain `cargo build`: the manifests depend on pinned third-party sources that the CI recipes prepare under `target/` (`.github/actions/prepare-sources/action.yml`; CI pins toolchain 1.99.1). No packages, installers or release artifacts exist (non-goal of v1). **Unverified**: building on a machine outside the CI recipes.

## Keys

One 32-byte Ed25519 seed is one identity. The same seed yields the QUIC endpoint key, the libp2p PeerId and the Yggdrasil address (`Identity::ygg_address`), so anyone who knows the public key can link all four.

- Plain format: exactly 32 raw bytes. No text, no hex, no header. A plain file of any other size is rejected; the 94-byte encrypted form written by `key encrypt` (see [Subcommands](#subcommands)) is also loaded.
- The binaries can now also **create** keys: both binaries provision a `shaar.key` identity on first run (see [First run](#first-run)). `shaar-client` also prints its own public key in the first-run output. If you prefer explicit key files, create them with the public SDK: [`examples/keygen.rs`](examples/keygen.rs) is a complete program (`keygen create <file>` prints the 64-hex public key, `keygen show <file>` prints it again). The integration tests compile it and call its `create_key` and `show_key` functions; they do not invoke its argument parser as a child process (`crates/shaar/tests/sdk_network.rs`). **Unverified**: building it as a separate crate outside the workspace.
- `create` never overwrites (`identity key file already exists`). On Unix the file is created with mode 0600 in one step; on Windows with an owner-only ACL before the first byte is written (exercised by the identity test suites in Linux and Windows CI).
- Loading rejects a non-regular file, a wrong size, and (Unix) any group/other permission bit or (Windows) an ACL that is not owner-only. A rejected key is never repaired, regenerated or overwritten. On other platforms only the type and size checks apply.
- The address key of the encrypted publication (`address_key_file`, see [What the DHT record discloses](#what-the-dht-record-discloses)) is a second secret of the same format: 32 random bytes, owner-only, loaded by the same checks. Create it with the same keygen program (`keygen create address.key`; the printed public key is meaningless for it) and give the same file to the Server and to every Client that may learn the address, or carry it as text with `address-key export` and `address-key import` (see [Subcommands](#subcommands); SDK embeddings can instead supply `AddressKey` in memory).
- Protect the parent directory yourself: the checks cover the file, not its directory. Back the key up: a lost seed is a lost identity, a leaked seed allows impersonation of that identity.

## Allowlist (server)

`allowlist_path` is a text file, one **client public key** per line, exactly 64 hexadecimal characters (either case). Blank lines and lines whose trimmed text starts with `#` are ignored. An empty file admits nobody. [`examples/allowlist.txt`](examples/allowlist.txt) is read verbatim by the production parser in a test (`crates/shaar-server/src/tests/allowlist.rs`).

- Limits: at most 256 entries and 16,896 bytes, in both shapes. In the composed shape the Server builds hole punching, Yggdrasil standby and the relay signaling carrier for at most **16** of the keys, the ones that hold a *fallback place*: the first 16 distinct keys in ascending public-key order. Every other key is admitted over **native QUIC only**, and its punch or Yggdrasil dial only times out: see [fallback places](sdk-api.md#fallback-places).
- The server's own key must not be in its allowlist in the composed shape (`identity role conflict: application identity collides with a distinct required role`).
- The file is read once at startup. Restart the server after editing it.
- Admission order: handshake authenticates the client key, the key is checked against the allowlist, and only then may a target TCP connection be opened. A key that is not listed never causes a target connection (**Verified** in both fallback modes for the composed server and for the direct-only server).
- Errors printed by the server: `could not read allowlist`, `allowlist file exceeds 16896 bytes`, `allowlist exceeds 256 entries`, `invalid allowlist key on line N` (N counts comments and blank lines; the key text is never printed).

## First run

Both binaries can now set themselves up with zero configuration. Label: **Source** — read from the code (`crates/shaar/src/identity/provision/` and the binaries' first-run tests; the ignored process case `process_smoke::startup::real_first_run_bootstrap_without_arguments` is run by CI's process-feedback job).

### CLI grammar

- `shaar <role> [<role arguments>...]` — the unified binary routes by the first word (`server` or `client`) into that role's command set; the remaining arguments are handled exactly like the corresponding `shaar-server`/`shaar-client` form below, and the first-run guidance names the program that was started (`shaar server` or `shaar client`).
- `shaar-server` — without arguments, it loads/provisions the server files and starts when the effective config is complete. If the required target is missing, it prints setup guidance and exits 1; the newly provisioned template has no target, so it is incomplete. A complete existing config with a target starts; a bare run never guesses the TCP forward target.
- `shaar-server <target>` — provision, then serve; the positional target overrides the config file value for that run (the file is untouched).
- `shaar-server --config <path.ktav>` — explicit config, as before. Mixing the forms is a usage error: `usage: shaar-server [--config <path.ktav> | <target>]`.
- `shaar-client` — bare invocation first loads an existing `./client.ktav` through ordinary config parsing; incomplete or invalid content fails normal validation rather than entering first-run setup. If that working-directory file is absent, it provisions or reuses `<data>/client/client.ktav`; the Client starts if the existing role config is complete; otherwise setup guidance is for missing key/address. The new template has no server key and prints missing-key setup guidance.
- `shaar-client <server-key> [server-address]` — provision once; the server key (and address, if given) is written to `client.ktav` only when that file is created. Later positional values are per-run overrides and do not rewrite or re-pin an existing file. With a key but no address the client exits 1 after printing `no server address configured` (with no `network` object; a composed client needs no numeric address).
- `shaar-client --config <path>` — explicit config, as before. Usage: `usage: shaar-client [--config PATH] | [server-key [server-address]]`.

### Data directory

- Windows: `%LOCALAPPDATA%\shaar` — the machine-local profile, so the device key never roams to other machines or a file server. Unix: `$XDG_DATA_HOME/shaar` when `XDG_DATA_HOME` is non-empty and absolute, otherwise `$HOME/.local/share/shaar` (this works on macOS and on Termux/Android, which only set `HOME`).
- Only the environment variables `LOCALAPPDATA` (Windows) and `XDG_DATA_HOME` and `HOME` (Unix) are read (`APPDATA` is never read); none of them are set by default anywhere. If none is usable the binary fails with `first run: no per-user data directory: set ...`.
- The role directory (`server/` or `client/`) is created with owner-only permissions on Unix (`0o700`, recursive) at creation time. An **existing** directory is reused and its permissions are never silently changed. On Windows `create_dir_all` inherits the per-user profile ACL (no new FFI).

### Files created per role

| Role | Files |
|---|---|
| `shaar-server` | `server.ktav` (ktav 0.9 template **without** a `target:` line; comments explain that `target:` must be added), `shaar.key` (Ed25519 identity), `allowed.txt` (comment-only allowlist template; an empty allowlist denies everyone) |
| `shaar-client` | `client.ktav`, `shaar.key` (no allowlist file) |

`shaar.key` is created only if missing and never overwritten; on Unix it is created with mode 0600, on Windows with an owner-only ACL. Existing files are **never overwritten**: an existing key, config or allowlist is left byte-for-byte untouched and reported as `kept:`. Second runs are idempotent — same identity, `reused` directory. A key file that exists but is corrupt or has too-broad permissions is an error (never repaired, regenerated or overwritten). The generated configs are direct-only (no `network` object). See [configuration.md](configuration.md#generated-first-run-files) for the exact file shapes.

### Stdout contract

The readiness line is printed **first**, the operator block after it:

- `shaar-server <target>`: `bound=<ip:port> public_key=<hex>`, then the summary lines (`first run data directory: <dir> (created|reused)`, one `created:`/`kept:` line per file, `public_key=<64 lowercase hex>`), then `clients connect direct: give each client this public key and this machine's address with the bound port`, then either `allowlist <path>: empty - append each client's public key as one line, then restart the server to admit it` or `allowlist <path>: <N> client key(s) loaded; edits apply after a restart`, then `forward target: <target>`.
- `shaar-client <server-key> <server-address>`: `listening=<ip:port>` first, then the summary lines, then `your public key for the server allowlist: public_key=<own hex>`, `pinned server: public_key=<server hex> address=<addr>`, `add your key as one line to the server allowlist file, then restart the server`.
- First-run forms with missing required settings print guidance and exit 1: the relevant `no ... configured` and `next step: ...` lines go to stdout, and the missing-setting validation error goes to stderr. Bare `shaar-client` uses existing `./client.ktav` when present; an incomplete existing file fails validation rather than taking the first-run guidance path. `first run:` names a data-directory or provisioning failure, not a missing setting. With `--config` the binary does not provision the data directory.

### Allowlist restart rule

The allowlist is read once at startup. Append each client's public key as one line to `<data>/server/allowed.txt` and restart the server to admit the client; later edits also apply only after a restart.

### What the first run does not do today

The generated configs of first-run forms are direct-only (no `network` object), and no default relay, bootstrap or Yggdrasil peers are invented. `init` or `config network public` is the explicit way to add public defaults (never a relay). A first-run config therefore does not publish a DHT record; direct-only clients need a numeric server address, while `fallback` remains inactive. A composed Client can discover by key only when configured with a `network` object, but reliable cold discovery is not established. The observed NAT and path results below are specific to their stated fixtures and runs, not a general reachability guarantee.

## Subcommands

Both binaries have subcommands next to the first-run forms above. Clap answers only when the first argument is a subcommand name, `help`, `--help`, `-h`, `--version` or `-V`; every other invocation goes to the first-run parser, with its usage text and exit code unchanged. A subcommand that clap refuses prints clap's usage and exits with status 2; a failing operation prints `shaar-server: <message>` or `shaar-client: <message>` on stderr and exits with 1. Messages name fields and stages; key material and rejected values are redacted, but filesystem and console errors may carry OS error text or paths.

Where the files are: `--config <path.ktav>` names the configuration file; identity and allowlist paths come from it. `--dir <base>` names the data directory instead (default: the per-user directory of [First run](#data-directory); role files are under `<base>/server/` or `<base>/client/`). `init` and directory-based administration use those role-directory files. When a configured `key_file` or `allowlist_path` is nondefault, use the same explicit `--config` for startup and administration; `--dir` does not discover those custom paths. The two options exclude each other.

**shaar-server**

| Command | What it does |
|---|---|
| `init [--dir D] [--private]` | Creates `shaar.key`, `server.ktav` and `allowed.txt` (existing files are kept); the generated config has no target. The Server creates no client pin. |
| `address` | Prints `public_key=`, `peer_id=` and `ygg_ip=` of the Server's key: the key is the address a Client needs. |
| `address-key new <path>` | Creates a 32-byte key file (owner-only, never overwrites) for `publish_address: encrypted`; give the same file to every Client that may learn the address. |
| `address-key export <path> [--out FILE] [--print-secret] [--config P \| --dir D]` | Writes the address key of the file `<path>` (the one `address_key_file` names) as one line of text, to a new owner-only file (`--out`, never overwritten) and/or to the output (`--print-secret`); without one of the two flags the command refuses. Whoever holds the text can open the published address. Identity and address key files look alike, so the identity key is refused: a file named `shaar.key`, or one with the same bytes as the `shaar.key` beside it or as the identity key file of `--config` / `--dir` (default: the per-user data directory). Pass the same `--config` as the Server uses, or a custom `key_file` is not compared; a relative `key_file` resolves against the current directory, and one not found there refuses the export. An encrypted identity file is refused too, but a plain copy of an encrypted identity cannot be recognized. A positional operand after `<path>`, or a key text used as a path, is refused without being echoed. |
| `key export [--out FILE] [--print-secret] [--config P \| --dir D]` | Leaf KEY-1. Writes the Server's key as one line of text (base58 of a version byte, an identity-key kind byte, the 32-byte seed and a four-byte checksum; a different kind from an address-key text, so the two are not interchangeable), to a new owner-only file (`--out`, never overwritten) and/or to the output (`--print-secret`). The text is the identity key itself: without one of the two flags the command refuses. Carry the text to the other device over a channel you trust. |
| `key import [--from FILE] [--config P \| --dir D]` | Leaf KEY-1. Creates the key file of the place from an identity-key text made by `key export`, read from FILE or the standard input (one line when the input is a terminal), never from an argument; a positional operand is rejected with a fixed hint that names no key text. The directory is created when missing; an existing key file is never overwritten; a text that is not an identity key (an address-key text is a different kind and is refused), or whose checksum does not match, creates nothing. A text of the earlier version 1 (no kind byte) is refused as invalid; re-export the key from its file. |
| `key public [--config P \| --dir D]` | Prints what `address` prints. |
| `key encrypt [--memory-kib N] [--passes N] [--config P \| --dir D]` | Leaf KEY-2. Encrypts the key file in place under a password: Argon2id (default 64 MiB and 3 passes; at most 256 MiB and 10 passes) derives a key, ChaCha20-Poly1305 seals the seed, the file becomes 94 bytes that start with `SHAARKEY`. The new file is written next to the old one, read back and opened with the password, and only then moved over the plain one; on any failure the plain file stays. An empty password is refused; on a terminal the password is asked twice. |
| `key decrypt [--config P \| --dir D]` | Makes the encrypted key file plain again (same write, read-back and replace). A wrong password changes nothing. |
| `key password [--new-password P] [--new-password-file F] [--memory-kib N] [--passes N] [--config P \| --dir D]` | Changes the password of the encrypted key file; the new password also comes from `SHAAR_NEW_KEY_PASSWORD` or the terminal (twice). |
| `allow add <key>...`, `allow remove <key>...`, `allow list` | Edits or lists `allowed.txt`: comments stay, a changed edit keeps the old content as `<allowlist path>.bak` (a no-op edit writes nothing), the entry bounds of [Allowlist](#allowlist-server) apply. A running Server reads the file only at startup: restart it. `list` prints one key per line and `clients=<n>`. |
| `config show`, `config check` | `show` prints the file. `check` strictly validates the ktav text and loads the plain identity file it names; it does not read the allowlist, the address-key file, or open an encrypted identity. It prints `ok: <path>` and, for the Server, `public_key=`. |
| `config set <key> <value>`, `config unset <key>`, `config network public\|private` | Edits one top-level setting (`target`, `bind`, `key_file`, `allowlist_path`, `fallback`, `publish_address`, `address_key_file`) or switches the `network` object. See *Editing a configuration* below. |
| `diag nat-ports [--sockets N] [--map] [--show-address] [--config P \| --dir D]` | Measures the NAT in front of this machine (leaf NAT-3a). Opens N fresh UDP sockets (default 6, at most 16), pings the first two distinct DHT bootstrap hosts of the configuration and up to 12 more nodes on public IPv4 addresses that those hosts name in their `find_node` replies (leaf NAT-7; a host answers only when its reply carries the external endpoint, which the older routers do not) from each, and prints one line per socket and host, `nat-ports socket=I local_port=L host=H external_port=E` (`none` when the host did not answer within 2 s), then `nat-ports summary sockets=N answered=A endpoint_independent=yes\|no\|unknown preserved_ports=K external_steps=[d1,d2,...]` (`yes`: for each socket, its available comparable replies all report the same port; missing replies are ignored. `unknown`: no socket has comparable ports. `preserved_ports`: sockets whose external port equals the local one; `external_steps`: the difference between the external ports of consecutive sockets, `?` where one is missing). Ports and counts only unless `--show-address` is given, which appends `external_ip=A.B.C.D` to the lines of answering hosts (the address stays on that screen and log; keep it out of repositories and reports); one ping (about 60 bytes) per socket and destination plus one `find_node` query (about 92 bytes) per bootstrap host; needs a configuration with bootstrap hosts. With `--map` (leaf NAT-6) the sockets sit on the first free ports of the fixed set and the home router is asked (PCP and NAT-PMP sharing one 3 s budget, then UPnP with its own 3 s) to map each port to itself before its socket pings; the mappings (120 s lifetime) are held until every socket is measured and then deleted (a router that accepts only permanent mappings ignores the lease and keeps the mapping). Each socket prints `nat-ports socket=I local_port=L map=granted protocol=P mapped_port=E` first (or `map=refused:C`, `silent`, `unsupported`, `io` or `no-gateway`), and the last line is `nat-ports map-summary sockets=N mapped=M seen_at_mapped_port=K released=R` (`K`: sockets for which every answering host reported the mapped external port). It changes the home router's mapping table for about a minute, so run it on purpose. |
| `diag nat-fanout [--destinations N] [--rate R] [--config P \| --dir D]` | Measures whether the NAT in front of this machine limits the sessions of one socket (leaf NAT-9). One UDP socket sends one Mainline `find_node` to each of N distinct nodes (default 2000, at most 8000), learned from the bootstrap hosts and from the replies, at R per second (default 100, at most 200), for at most 100 s. It prints one line per hundred destinations in send order (`fanout bucket=I sent=S answered=A`) and a closing line (`fanout destinations= answered= errors= dry= last_replying_bucket= elapsed_ms= rate= bucket_size=`). Answers that stop at a fixed bucket suggest a limit in the NAT; a slow decline means dead nodes. Counts only: no address, key or node list. Not part of any product path; a query is about 92 payload bytes, so the sent payload of a run stays under 1 MB (replies and headers are extra). |
| `diag port-map [--port PORT] [--show-address]` | Leaf PORT-1, steps 2 and 3b. Asks the home router of this machine (the gateway the system names, a private address) for a UDP mapping of PORT (default: the first port of the fixed set) to the same external port, first by PCP and then by NAT-PMP on the gateway's UDP port 5351, prints what it got and deletes the mapping again; then it does the same by UPnP (an SSDP search sent to the gateway's port 1900, its description and SOAP actions over HTTP, only to the gateway's own address). The mappings are asked for 120 s only; a router that accepts only permanent mappings ignores the lease, so one that is not deleted can stay behind — check the router if removal matters. Lines: `port-map gateway=<found\|none>`, `port-map request internal=<P> external=<P> lifetime_s=120`, `port-map result=granted protocol=<pcp\|nat-pmp> external-port=<N> same-port=<yes\|no> lifetime_s=<N>` or `port-map result=<refused:<CODE>\|silent\|io>`, `port-map release=<yes\|no:<TOKEN>>`; then, for UPnP, `port-map upnp result=granted external-port=<N> same-port=<yes\|no> external-scope=<public\|private\|none>` or `port-map upnp result=<refused:<CODE>\|unsupported\|silent\|io>`, and `port-map upnp release=<yes\|no:<TOKEN>>`. `external-scope=private` reports that the gateway returned an address in a private or carrier-grade class; it is a reported address class only, not proof that a second NAT exists. Addresses appear only with `--show-address` (the gateway's and the external one). It changes state on the router for its 120 s and needs no configuration. |
| `diag nat-filter listen [--seconds S] [--knock-ip IP [--knock-after S]] [--sweep-ip IP [--sweep-after S] [--sweep-rate R] [--sweep-from P] [--sweep-to P]] [--show-address] [--config P \| --dir D]` | Leaf NAT-3b, the receiving half of a measurement of what the NAT in front of this machine lets in. Opens one fresh UDP socket, asks the DHT bootstrap hosts of the configuration for its external endpoint (up to three rounds of 2 s) and prints `nat-filter listen local_port=L external_port=E` (plus `external_ip=` with `--show-address`) at once, then listens for `S` seconds (default 90, at most 110). Every well-formed probe-tag datagram prints `nat-filter recv label=<uppercase letter> seq=N from_port=P at_ms=T` (the source port only, never an address; `A` and `B` are the probe labels, `C` has its own counter and all other uppercase labels share `other`), and the run ends with `nat-filter listen summary received=N a=.. b=.. c=.. other=.. knocks_sent=K sweep_sent=S`. With `--sweep-ip` the listening socket itself sends one sweep datagram to every port of that address, starting `--sweep-after` seconds in (default 8), at `--sweep-rate` datagrams per second (default 1500, at most 5000), over ports `--sweep-from` to `--sweep-to` (default 1024 to 65535); it also prints `nat-filter listen swept from=<P> to=<P> sent=<N> errors=<N> elapsed_ms=<MS>`. With `--knock-ip` it sends one datagram per 2 s, from the same socket, to that address (port 9), starting `--knock-after` seconds in (default 30, shorter than the window): this opens the filter of this NAT for that address. Exits with an error when no bootstrap host answers. |
| `diag nat-filter probe --target IP:PORT [--wait S]` | Leaf NAT-3b, the sending half. Sends 3 probes labelled `A` from 3 fresh sockets (so 3 fresh external ports behind a NAT) to the listener's external address, waits `S` seconds (default 40, at most 100), then sends 3 probes labelled `B` the same way; prints `nat-filter probe phase=A sent=3` and `... phase=B sent=3`. Needs no configuration. Reading the listener's counts: `A` arrives, the filter ignores the sender; `A` does not but `B` does (after the listener knocked this machine's address, with `--knock-after` shorter than `--wait`), the filter checks the address only; neither arrives, it checks address and port. The diagnostics describe the responses to these sockets and destinations: a cutoff, a missing probe or a reported 'private' gateway suggests an explanation; it does not by itself establish the NAT type, the QUIC socket's mapping or Internet reachability. Six datagrams of 22 bytes in all. |
| `diag nat-filter catch --target IP:PORT [--seconds S]` | From one socket, talks to a listening device (the other half of leaf NAT-3b) and reports the sweep datagram that reaches it. Runs `S` seconds (default 75, at most 110) and prints `nat-filter catch caught external_port=<P> from_port=<P> from_target=<true\|false> at_ms=<MS>` and `nat-filter catch summary caught=<true\|false> external_port=<P\|none> sweep_seen=<N> a_sent=<N> c_sent=<N>`. Needs no configuration. Interpret the catcher result alongside `from_target`: the sweep can arrive from a non-target source. |
| `run [--config P \| --dir D] [TARGET]` | Serves exactly like `shaar-server --config P`, or like the first run of `D`; `TARGET` overrides `target` for this run. |

**shaar-client**

| Command | What it does |
|---|---|
| `init <server-key> [--address ip:port] [--dir D] [--private]` | Client provisioning validates supplied key/address pins and writes them only when it creates `client.ktav`; an existing config is unchanged and is not re-pinned. Server provisioning ignores supplied pins. |
| `address` | Prints this Client's `public_key=`, `peer_id=` and `ygg_ip=`. |
| `address-key import <path> [--from FILE]` | Creates the address key file `<path>` (owner-only, never overwritten; a missing directory is created) from the text of the Server's `address-key export`, read from FILE or the standard input (one line when the input is a terminal), never from an argument. Any other text, an identity-key text included, creates nothing. Then name the file with `config set address_key_file <path>`, using an absolute path: a relative one is resolved against the working directory of the running Client, not against the configuration file; it opens an `encrypted` record only with a `network` object (not in a direct-only configuration). |
| `key export [--out FILE] [--print-secret] [--config P \| --dir D]` | Leaf KEY-1. Writes the Client's key as one line of text (base58 of a version byte, an identity-key kind byte, the 32-byte seed and a four-byte checksum; a different kind from an address-key text, so the two are not interchangeable), to a new owner-only file (`--out`, never overwritten) and/or to the output (`--print-secret`). The text is the identity key itself: without one of the two flags the command refuses. Carry the text to the other device over a channel you trust. |
| `key import [--from FILE] [--config P \| --dir D]` | Leaf KEY-1. Creates the key file of the place from an identity-key text made by `key export`, read from FILE or the standard input (one line when the input is a terminal), never from an argument; a positional operand is rejected with a fixed hint that names no key text. The directory is created when missing; an existing key file is never overwritten; a text that is not an identity key (an address-key text is a different kind and is refused), or whose checksum does not match, creates nothing. A text of the earlier version 1 (no kind byte) is refused as invalid; re-export the key from its file. |
| `key public [--config P \| --dir D]` | Prints what `address` prints. |
| `key encrypt [--memory-kib N] [--passes N] [--config P \| --dir D]` | Leaf KEY-2. Encrypts the key file in place under a password: Argon2id (default 64 MiB and 3 passes; at most 256 MiB and 10 passes) derives a key, ChaCha20-Poly1305 seals the seed, the file becomes 94 bytes that start with `SHAARKEY`. The new file is written next to the old one, read back and opened with the password, and only then moved over the plain one; on any failure the plain file stays. An empty password is refused; on a terminal the password is asked twice. |
| `key decrypt [--config P \| --dir D]` | Makes the encrypted key file plain again (same write, read-back and replace). A wrong password changes nothing. |
| `key password [--new-password P] [--new-password-file F] [--memory-kib N] [--passes N] [--config P \| --dir D]` | Changes the password of the encrypted key file; the new password also comes from `SHAAR_NEW_KEY_PASSWORD` or the terminal (twice). |
| `connect [--config P \| --dir D]` | Runs the Client of that configuration (`listening=<ip:port>` first). Without the file it says to run `init` first. |
| `config show\|check\|set\|unset\|network` | As for the Server; the editable keys are `server`, `server_address`, `listen`, `key_file`, `fallback`, `address_key_file`. |

### Editing a configuration

`config set`, `unset` and `network` use `ktav::edit`, validate the result against the role schema, keep the previous contents of a changed file in `<file>.bak` and install the edited text through a temporary file and a rename, and do not write on a no-op; other bytes normally stay unchanged. An inline root such as `{a: 1, b: 2}` may reflow when an edit exceeds its line limit (parsed values stay exact), and unsetting a last entry without a final line ending may add one; missing `target`/`server` and a pending encrypted-publication half can be edited stepwise, while `config check` is strict. Replacing or removing an object with comment lines or a noncontiguous dotted/reopened object is refused with a typed error, never lossily edited. `public` keeps any existing network header and adds the generated one only when supported; `private` removes only the exact LF header on its own line above the entry (edited and CRLF headers stay), and explicit or inline roots receive no generated header.

Evidence for this section is stated in [limits-and-evidence.md](limits-and-evidence.md#sdk-and-command-line).

## Startup

With no arguments, both binaries now bootstrap themselves ([First run](#first-run)); the forms below still work unchanged. Prepare keys and configs ([configuration.md](configuration.md)), start the fixed target service, then the server, then the client.

### Direct-only shape (no `network` object)

```text
shaar-server --config server.ktav
shaar-client --config client.ktav
```

With the unified binary the same roles start as `shaar server --config server.ktav` and `shaar client --config client.ktav`; the role is selected by the first word and the rest of the arguments are the legacy ones above.

The server prints a notice that the configured fallback is not active, then one stdout line `bound=<ip:port> public_key=<64 hex>`. `bound=0.0.0.0:PORT` means "listening on all interfaces"; give the client a reachable host address with that PORT as `server_address`. The client prints `listening=<ip:port>` on stdout when its local listener is ready. Connect your application to that address. **Verified** end to end with real processes on loopback in CI (D1); not on any real network.

### Composed shape (`network` object)

Needs a Mainline bootstrap node and Yggdrasil peers that you provide; a libp2p relay is optional ([configuration.md](configuration.md)). The Server prints `shaar-server: composed startup: public_key=<hex> fallback=<mode>` on stderr, then `bound=<ip:port> public_key=<hex>` when its native endpoint is bound; the Client prints its composed banner and `listening=<ip:port>` when its local listener is bound. A bound listener is only local startup evidence. Empty or unusable snapshots can be accepted locally (`Ok`) while publication status is unavailable. Each composed role publishes its endpoint snapshot under its own key and can mirror it to configured pkarr relays. On Server only, `publish_address: plain` may add a DHT-voted public IP with the local QUIC port; `encrypted` seals the list, with no plain address in the record. `record publication outcome=ok` is a local publisher result, not evidence of DHT storage or client lookup: a DHT PUT acknowledgement and the Client lookup result are suitable evidence for those steps. Controlled fixtures demonstrated direct forwarding through the specified cone NATs; public smokes included one standby route inferred by exclusion and one directly observed Yggdrasil standby route; later local runs observed sealed-record opening and native forwarding on one device pair. These observations do not establish general NAT traversal or reliable cold discovery.

### Router mapping (leaf PORT-1, step 3c)

No manual router change is required. Composed CLI roles request a mapping by default: they ask the system's home gateway to forward the bound UDP port, trying PCP, NAT-PMP and then UPnP; the keeper renews known leases. On joined shutdown it attempts to release a known live mapping, but deletion is not guaranteed (a router may refuse, be silent, or retain a permanent mapping). A failed mapping does not otherwise block startup, and loopback endpoints are not mapped. Set `SHAAR_ROUTER_MAPPING=off` (also `0`, `no`, `false`) to disable it. The library, SDK builders and direct-only CLI roles default to no mapping; an SDK Server with a network opts in with [`ServerBuilder::router_mapping`](sdk-api.md#router-mapping). `shaar-server diag port-map` reports what the router answers without starting a role.

## Shutdown

Stop either binary with Ctrl-C (SIGINT) or, on Unix, SIGTERM; on Windows Ctrl-Break also works. A normal stop exits 0. Server joined shutdown stops local publication and forwarding, withdraws its local record generation, then closes Mainline and endpoint; it does not remove remote record copies. Composed Client shutdown joins path/resource owners. Do not infer direct CLI listener-release ordering for composed Client shutdown. Established TCP streams end with shutdown.

## Path modes

`fallback` selects what the second and third networks may do. Native direct QUIC is the first choice when usable and is the only payload path in `signal`.

| | `signal` | `standby` (default) |
|---|---|---|
| `Direct QUIC to the published or hinted address` | first choice when usable; payload path | first choice when usable; payload path (ready hit or eligible resume precedes fresh candidate search) |
| libp2p relay | negotiation only; carries no application bytes | negotiation only; carries no application bytes |
| Yggdrasil | control-only; never carries payload | first enabled backup, may carry payload only when policy selects it |
| Direct path unavailable | In `signal`, native is the only payload route; if no native route is established by the attempt budget, the Client role returns an exhausted-path error and the composed CLI exits. | Payload may move to Yggdrasil when selected by policy. |

**Path policy contract (Source).** Native is preferred when usable; in standby, Yggdrasil may dial concurrently and become usable first. A Client's one live-session slot is per endpoint, so Native and standby sessions can coexist; it is not a process-wide Client cap. In `signal`, native is the only payload path. Standby Yggdrasil may dial while native maintenance continues. Native candidate dialing uses public-first staggered concurrent dials. Six ordinary native attempts are not a total cap when a backup is usable: maintenance continues. The 2 s grace begins after loss of an established active native route, not on cold startup; native resumes after 5 s stable.

**Verified** in controlled fixtures for the specified cone-NAT direct-forwarding case and the specified Yggdrasil standby fallback. These results do not establish traversal through arbitrary NATs, symmetric NAT or CGNAT, or reliable public-network discovery.

Policy details (**Source**; not configurable from the files; the SDK exposes them through `RoleOptions`): a native attempt has 3 s; ordinary retries use a 500 ms backoff doubling to a 4 s cap. The attempt limit and grace apply as described above. Only **new** TCP streams use the selected route; established streams end with their connection and are never replayed or migrated. Standby requires `network.ygg.peers` on both sides; Yggdrasil dials the configured peers and opens no listening port.

The SDK `Server` and `Client` facades expose the public `LogSink` trait (`line(&str)`, also implemented for compatible closures). `ServerBuilder::log_sink` and `ClientBuilder::log_sink` set or replace the sink before build; `Server::with_log_sink` and `Client::with_log_sink` set or replace it on configured instances. Callbacks are synchronous, once per line, on the SDK thread producing the line, in that thread's order; distinct SDK threads may call concurrently. Keep them quick, nonblocking and nonpanicking, and do not call back into the same instance. `Server::run` without a sink keeps its caller-runtime behaviour unless a declared program thread total exists, in which case it is refused typed; with a sink it serves through the shared generation, starting the role first and then racing caller shutdown with role completion, joining shutdown on request (it does not poll the shutdown future while startup is still running). A successful joined `shutdown()`/`wait()` releases the sink and prevents further calls; dropping a running handle is best-effort and callbacks may continue until its role exits. No-sink stderr output is unchanged. CLI observations, NAT diagnostics and the lines printed by the two Ygg crates are excluded; DHT tracing uses an SDK-scoped dispatcher and does not replace or install the host's global subscriber. The SDK builds that dispatcher at DHT startup, so `t` starts when the dispatcher is built.

## Session observability lines (stable grammar)

This section's line grammar is **Verified** by tests and controlled process cases; that verifies emitted lines, not general network behavior. The public smokes included one standby route inferred by exclusion and one directly observed Yggdrasil standby route; later local runs observed sealed-record opening and native forwarding on one device pair. These do not establish reliable cold discovery or general NAT traversal.

CLI runs print operator-facing lines on **stderr** with a fixed grammar (`crates/shaar/src/network/forwarding/observe/`); a sink-installed SDK thread receives in-scope SDK lines synchronously instead. SDK sinks do not receive CLI-only observations or stderr emitted directly by the Ygg crates. Lines carry only counts and typed tokens — never key material, addresses, or third-party data.

Client route line — printed once when a dial establishes or adopts a link:

```text
shaar-client: route path=<P> candidates=record:<R>,hint:<H> resolve=<X> elapsed_ms=<MS>
```

The listed lines are product observations: a Client route line describes the link established or adopted for that dial, not a path/policy selection for later traffic. A composed Server route line reports the path of a session that passed the Server's single ingress; a refused session has no route line, only its bounded rejection line. The command-line direct-only Server likewise prints its route line only after its per-key session limit. A Server `session result=ok` reports the serving task's outcome, not success of every stream; handler bytes are not measured.

```text
shaar-server: route path=<P>
```

Session line — the Server prints it for a reaped serving task and the Client for each local forward that returned an outcome (a cancelled join can leave no line):

```text
<shaar-server|shaar-client>: session path=<P> result=ok bytes_in=<N> bytes_out=<M>
<shaar-server|shaar-client>: session path=<P> result=error error=<TOKEN> bytes_in=0 bytes_out=0
```

Values:

- `path` P ∈ {`native`, `ygg-signal`, `ygg-standby`}. `ygg-signal` is reserved for future signal-mode negotiation routes and is not emitted today. A route line identifies the established link; it does not say which path an individual stream used later.
- `resolve` X ∈ {`found`, `not-found`, `timeout`, `cached`}: `found` = the lookup returned addresses (it can be served from a resolver cache or a pkarr relay, not only a fresh Mainline walk; the `record:` count is the taken candidate count, capped at the 4-candidate bound); `not-found` = the lookup completed with zero addresses; `timeout` = the lookup produced no answer in its budget (this also covers a resolver runtime failure — no answer is the observable fact); `cached` = no lookup happened for this decision (candidates were already carried: the configured hint or the retained list of an earlier resolve).
- The `ygg-standby` Client route line carries the most recently available native resolve observation; it may come from an earlier dial, not necessarily the same dial cycle (standby itself never consults the record). With no native resolve observation it reports `cached` with zero counts.
- `elapsed_ms` measures the dial that produced the route (from its start to the established link), saturating at `u64::MAX`; hit adoption and successful resume without lookup report `resolve=timeout` with zero counts and `elapsed_ms=0` as placeholders.
- `result=ok` means the Server's serving task ended without a serving error (or the Client's local-forward task returned cleanly); for the Server it does not prove success of every stream. Handler-owned stream bytes are not measured. `result=error` names the typed cause via `error` ∈ {`invalid-target`, `capacity`, `access-denied`, `path-unavailable`, `target-unavailable`, `protocol`, `deadline`, `stream-reset`, `task-failure`, `limit-reached`, `io`} — `peer-closed` is never emitted as an error; error-line byte counts are literal zeros (unknown). `limit-reached` is the typed `ForwardError::LimitReached`: under the `shaar/tcp/2` wire exchange the server answers refusal status 3 when the stream-budget gate refuses the charge. A finite gate is installed via `ProgramBudget::install` or `program_streams`; it affects newly admitted service streams only, and local slot backpressure does not produce a false `limit-reached`.
- Classification rule: only the peer's APPLICATION-level close is a clean end; locally-closed teardown, transport failures and timeouts remain typed errors.
- `bytes_in`/`bytes_out` count bytes only for completed fixed-target forwarding streams. Handler-owned SDK stream bytes are not measured; their serving-task report can show zero even when the handler processed bytes.

Hole-punch diagnostics — tokens and counts only, never an address:

```text
shaar: <client|server> punch candidates=<N> outcome=<direct|fallback> reason=<direct|deadline|no-answer|closed|probe> elapsed_ms=<MS>
shaar: <client|server> punch ports own=<PORTS|-> peer=<PORTS|->
shaar: server punch offer candidates=<N> answer=<sent|none|refused>
shaar: <client|server> punch scan ring=<R> probed=<N> found=<yes|no>   (R is the slice of the peer's key-ordered port set, 1 to 5)
shaar: reflexive window outcome=<skipped|empty|observed> lookup=<ok|incomplete|bounded|failed:<ERROR>> info=<some|none|failed> elapsed_ms=<MS>
shaar: reflexive window outcome=exposed elapsed_ms=<MS>
shaar: reflexive port mapping=<kept|changed>
shaar-client: record lookup outcome=<found|not-found|failed:<TOKEN>> record=<N> late=<yes|no> elapsed_ms=<MS>
shaar-client: direct attempts candidates=<N> local=<K> connected=<yes|no> elapsed_ms=<MS>
shaar-client: native link lost age_ms=<MS|-> reason=<paths-gone|peer-closed|transport-closed|timed-out|reset|local|other> max_gap_ms=<MS|-> silent_ms=<MS|-> quic_foreign=<N|->
shaar-server: record publication outcome=<ok|failed:<TOKEN>> retries=<N>
shaar-server: record publication queued changed=yes
shaar: dht <get-finished|get-failed|get-dropped|get-round|get-repeat|get-deadline|query-done|put-start|put-done|put-failed|pace|pace-outcome|put-wait> t=<MS> <NAME>=<N> ... [error=<VARIANT>]
shaar: spray discover pings=<N> sent_bytes=<N> recv_bytes=<N> found=<yes|no>
shaar: spray role=<hard|easy> sockets=<N> probes=<N> sent_bytes=<N> recv_bytes=<N> hit=<yes|no> elapsed_ms=<MS>
shaar: spray handover outcome=<ok|failed:<TOKEN>> elapsed_ms=<MS> quic_tx=<N> quic_rx=<N> quic_dropped=<N> quic_foreign=<N> foreign_sources=<N> quic_follow=<0|1> dir=<dial|accept>
shaar: spray handover adopted waited_ms=<MS>
shaar: spray offer outcome=<answered|no-answer|skipped:<role|address|time|retry|endpoint>> left_ms=<MS> waited_ms=<MS> role=<hard|easy|unknown>
shaar: spray offer-in outcome=<answered|dropped:<role-unknown|role-hard|cooldown|busy|endpoint|address>> role=<hard|easy|unknown>
```

The SDK sink receives in-scope lines emitted on sink-installed SDK threads; it excludes CLI-only output and Ygg crate stderr.

```text
shaar: punch registration unavailable
shaar: local accept failed
shaar: ygg pump stopped
shaar: ygg accept parked
shaar: ygg accept completed
shaar: rejected/failed session
shaar: rejected/failed session: <fixed NetworkError display text>
shaar: refused-session lines suppressed=<N>
shaar: ygg accept parked lines suppressed=<N>
shaar: control refused (<gate|capacity|read bound|malformed>)
shaar: control stale
shaar: control acceptance refused
shaar: control refusal lines suppressed=<N>
shaar: router mapping outcome=granted protocol=<pcp|nat-pmp|upnp> lifetime_s=<N>
shaar: router mapping outcome=unavailable reason=<refused:<CODE>|silent|unsupported|io|no-gateway>
shaar: pkarr read relay=<I> result=<TOKEN> ms=<MS>
shaar: pkarr read off reason=client
shaar-server: pkarr relay=<I> result=<TOKEN> stored=<N|?> elapsed_ms=<MS>
shaar-server: pkarr relay mirror off reason=client
shaar: ygg phase=<core-ready|first-send|first-recv> t_ms=<MS> unix_ms=<MS>
shaar: ygg phase=<peer-up|peer-down> peer=<I> up=<N> t_ms=<MS> unix_ms=<MS>
```

Relay indices are zero-based. Read `result` tokens: `found`, `rejected`, `not-found`,
`too-large`, `rate-limited`, `server-error`, `status-<CODE>`, `timeout`, `network`; write `result`
tokens: `stored`, `bad-request`, `stale`, `too-large`, `rate-limited`, `server-error`,
`status-<CODE>`, `timeout`, `network`. `shaar: ygg accept completed` means the endpoint finished
accepting and authenticating the peer and constructed its endpoint session; it does not mean
Server-role admission. Role admission happens later at Server ingress and is observable through
subsequent stream behavior and the existing session lines, such as
`shaar-server: session path=ygg-standby result=ok bytes_in=<N> bytes_out=<M>` or
`shaar-server: session path=ygg-standby result=error error=<TOKEN> bytes_in=0 bytes_out=0`.
Ingress rejections are reported by lines such as
`shaar: ingress rejected a session outside the allowlist` and
`shaar: ingress rejected a session over the live-session limit of its key`. The Ygg core `phase=` lines go to
stderr directly.

The refused-session lines of one SDK Server accept loop (`rejected/failed session`, `ingress rejected` and `ingress refused`)
share one bound: at most 8 in a window of 10 seconds, which opens at the first refusal after the previous
window ended. The rest are only counted, and `shaar: refused-session lines suppressed=<N>` reports the count
when the window ends or the Server closes. The accept loop of the command-line direct-only Server has the same
bound for its `rejected/failed session` lines. One `ingress` line is outside the bound: the refusal of a
resumed hit session is printed directly, at most once per session, after which that session's task ends.

Two more groups of lines have a bound of the same size, each of its own. The count of such a group is
reported with its next line after the window, or when its owner closes, not by a timer:

- the `control refused`, `control stale` and `control acceptance refused` lines, one bound per Server;
  their count is reported as `shaar: control refusal lines suppressed=<N>`;
- `shaar: ygg accept parked`, one bound per Yggdrasil endpoint; it is printed before the allowlist check,
  and its count is reported as `shaar: ygg accept parked lines suppressed=<N>`.

- A punch attempt names why it ended. The Client counts the candidate list it offered; in a server burst the count is the eligible candidate list received from the peer. A side can offer a usable bound address without a reflexive vote, so a count does not prove a public observation.
- `punch ports` lists candidate ports offered by this side (`own`) and offered or answered by the peer (`peer`), comma separated and at most four per side, `-` for none; it never prints an address. These are offered candidate values, not observed source ports, and do not establish NAT source-port rewriting. The Client prints it when the Answer arrives, the Server when it answers an Offer. Mainline's port comparison refers to the DHT UDP socket, not the QUIC socket.
- The same trace lines appear on mutually exclusive punch channels: without a pinned relay, the Yggdrasil bridge control datagrams; with a pinned relay, the authenticated libp2p carrier link (leaf L4b). On the carrier link the punch messages are side-channel datagrams next to the QUIC packets; the relay still carries signaling only, never application data. With a relay the Client punches between bringing up the carrier link and the relay negotiation, using up to half of the remaining attempt, and falls through to the unchanged negotiation when no answer or probe succeeds.
- The Server answers an Offer only when it has candidates of its own; `answer=none` means it had none to answer with.
An address observation is not path proof: the Mainline port comparison describes the DHT socket, not QUIC's external mapping. Punch `probed` counts addresses, not handshakes; ring selection follows attempt epochs; unanswered attempts can skip a slice. `exposed` is emitted when the confirmed public address changes; equal values emit no line. Publication queueing emits `changed=yes` only for a distinct snapshot; equal snapshots emit no queue line.

- One reflexive window is one lookup of the DHT address watcher. `lookup` is the lookup outcome and `info` is the actor state afterward. `exposed` is emitted when the confirmed public address changes (two agreeing windows); an equal confirmed address emits no line. The single-window punch hint is not published. A vote is untrusted input.

- `reflexive port mapping` compares Mainline's observed DHT socket port with that socket's local port. It does not establish the QUIC socket's external port or mapping.
- `record lookup` reports each collected result and each completed result left uncollected. `record` counts record addresses; a sealed record counts after opening. `late=yes` means the dial abandoned waiting before collection; it does not necessarily mean the walk completed. `elapsed_ms` is cumulative from the first walk. Failure tokens may include `resource:<VARIANT>`. Only an uncollected, exact typed `policy:CacheMiss` is retryable. The hold may run at most three further walks, separated by 5 s pauses, with a 60 s cutoff from the first walk; other failures are not retried.
- `record publication` reports one finished local publisher operation (even a Client process can emit this server-prefixed line): `ok` or `failed:<TOKEN>` with the number of failed publications before it. Tokens may include `policy:<VARIANT>` and `resource:<VARIANT>`. `ok` is not proof that DHT nodes stored the record or that a Client can look it up; use DHT PUT acknowledgements and the Client lookup result as evidence for those stages.
- `direct attempts` reports candidate counts and whether any connected; it does not imply that every candidate started a handshake.
- `native link lost` (leaf LOST-1) is printed once when the native link of the path owner ends, before the next dial starts: `age_ms` is the time since a session made by a birthday-trial hit was established (`-` for any other session) and `reason` says how it ended: `paths-gone` (the connection is still open but no path that can carry the payload is left), `peer-closed` (the peer closed it at the application level), `transport-closed` (a QUIC transport close), `timed-out` (idle timeout), `reset` (stateless reset), `local` (closed on this side) or `other`. `max_gap_ms`, `silent_ms` and `quic_foreign` (leaves SILENCE-1 and SILENCE-2) are, for a session that a hit made, the longest time between two batches of datagrams that the hit path handed to QUIC the time since the last batch and the number of datagrams of another source than the hit peer that the transport dropped so far (the count of the handover line, so a number above the one that the handover line showed names datagrams that came after it), read when the line is printed; on a hit path before the first QUIC receive `max_gap_ms` and `silent_ms` read `-` while `quic_foreign` stays numeric, and a session that no hit made reads `-` for all three. The connection of a hit session ends after 5 s without a datagram; read `silent_ms` as the sampled receive gap, not a guaranteed timeout threshold, and `max_gap_ms` shows whether the path had shown shorter gaps before. No address, key or peer text is printed.
- `shaar: dht` operator lines stay on stderr for the CLI; SDK sink routing follows the documented contract above. DHT tracing uses a scoped dispatcher and does not replace or install the host's process-global subscriber. `t` is the milliseconds since that dispatcher was built; the other fields are whichever of these counts the event carries, never a target, key or address. `get-finished` prints `op` (the lookup's number), `total_ms` (its duration), `items` (the verified records it saw) and `completed` (1 when a node answered); `get-dropped` and `get-failed` print `op`, `stage` (1 waiting for the DHT task, 2 waiting for admission, 3 waiting for the result) and `total_ms`, and `get-failed` adds `error=<VARIANT>`, the typed error's variant name (letters, digits and underscores only; a value that carries data is never printed); `get-dropped` means the caller stopped waiting, for instance at its own deadline. `get-round` (leaf FIX-3c) is printed when an owned lookup admits a round of requests (at most six per lookup, three for the lookup of the node's own address): `round` is its number, `candidates` the nodes it may ask, `room` the requests the lookup may still send and `timeout_ms` how long a request may stay unanswered (500 to 2000), which is how long a round waits for a silent node. `get-repeat` is printed, with the same fields, when a round that no node answered is asked again (at most twice per lookup; written, not yet run). `get-deadline` is printed when the lookup's own deadline stopped it: `round` rounds taken, `closest` nodes known, `candidates` not yet asked, `visited` asked, `inflight` requests still unanswered and `room` requests left to send. `query-done` closes one iterative query: `closest` nodes known near the target, `visited` nodes asked, `responders` nodes that answered with a token. `voted`, `voted_addresses` and `voted_ports` count the answers that named this socket's public address, the distinct addresses they named and the distinct ports among them: one port for all answers suggests the NAT keeps one mapping for the socket whoever is asked; several ports suggest the mapping depends on the destination, so a peer cannot predict the port it must send to. `put-start` says to how many nodes (`closest_secure_nodes`) a store was offered, `put-done` how many (`stored_at`) accepted it and `put-failed` how many requests (`nodes_count`) it had sent. A lookup whose `query-done` shows few `visited` nodes did not travel far; a `stored_at` of 1 or 2 means the record sits on few nodes.

The `record publication queued changed=yes` line is emitted only when a distinct snapshot queues behind an active publication; equal snapshots emit no line. After the active publication, the queued snapshot is published or retried after a pause.
- The `pace`, `pace-outcome` and `put-wait` lines of `shaar: dht` (leaves PACE-1, PACE-3a and PACE-STALL) describe the pacing of the DHT requests that leave this device. `pace` is printed when the pacing changes: `rate` is the requests per second it now allows (0 means unpaced) and `share_pct` the share of the last window of requests that were answered. `pace-outcome` is printed once for each request that left: `sent` is its number in the order of departure on this socket (from 0) and `kind` how it ended, 0 answered, 1 expired without an answer, 2 dropped with its operation. `put-wait` is printed at most twice for a store that is still open, at or after 10 s and at or after 20 s after it started: `age_ms`, `inflight` (requests that left and wait), `queued` (requests still held back by the pacing), `attempts` and `rpc` (requests the socket holds in all).
- `shaar: spray` summarizes staged outcomes: trial eligibility requires qualifying DHT votes and failed honest punch rounds; either complementary role may initiate. `skipped:role` means unknown initiating role; `dropped:role-hard` means both sides hard. Cooldown is per-instance peer state at each dialer/responder, not a process-wide timer (10 minutes). Trial caps are 20 s, 4096 sockets or 256 probes, 64-byte datagrams and 1 MiB sent per device. `probed` counts addresses, not handshakes. Handover tokens, QUIC counters, `quic_follow` and `dir` describe the later handshake/carrier handover; the path owner adopts a handed-over session before fresh search. `waited_ms` is its wait; sessions closed while waiting are dropped.

- `shaar: forward lost cause=<TOKEN>` (leaf FWD-CAUSE-1) is printed by the Client when the forward of one local connection ends with an error on its QUIC connection: `TOKEN` is the reason the connection was closed (`peer-application`, `peer-transport`, `stateless-reset`, `timed-out`, `locally-closed`, `version-mismatch`, `transport-error`, `cids-exhausted` or `other`), or `open-failed` when the error is `path-unavailable` and the connection has no close reason. It comes before the `session` line of that forward, which may read `result=ok`, `error=access-denied` or `error=path-unavailable` for them, and it shows no address, key, code or text.
- `shaar: serve ended cause=<TOKEN> max_gap_ms=<MS|-> silent_ms=<MS|-> quic_foreign=<N|->` (leaf SERVE-CAUSE-1; the three fields of leaves SILENCE-1 and SILENCE-2 read as on the `native link lost` line, `-` for a session that no hit made) is printed by the Server when the serve loop of a connection stops on an accept-stream failure (an orderly local stop prints no line): `TOKEN` is the reason of the close as the Server's side sees it, the same words as the `forward lost` line (`peer-application` is a clean close by the peer; `locally-closed` and `transport-error` are a close that the Server's side made or caused). It comes when the serve loop of that connection stops, before its `session` line, and it shows no address, key, code or text.
- `shaar: native resume outcome=<ok|failed:TOKEN> elapsed_ms=<MS>` (leaf RESUME-1) is printed by the Client and by the Server for each resume of a hit session that the path lost: the hit socket holds the NAT mapping, so it is kept for 20 s after the loss instead of being closed with the session, and a new endpoint over it dials the Server's key (Client, one dial of at most 3 s before any search for a path) or accepts the Client's handshake again (Server, at most three resumes of one hit, 20 s each). `TOKEN` is the token of the handover line (`deadline`, `access-denied`, `peer-mismatch`, `capacity`, `closed`, `handshake`, `other`). The Client adds four more (leaf RESUME-2): `cancelled` (its attempt was dropped before the dial ended), `no-time` (nothing of the attempt was left, so no dial was made), `not-kept` (a hit session whose socket was not kept) and `not-resumable` (the peer or this side closed it), the last three with `elapsed_ms=0` and no dial; its dial ends 500 ms before the deadline of its attempt (half of what is left when that is less), so that a dial with no answer usually reports `deadline` itself; if the bind takes longer than that margin, the owner cancels the dial and the line says `cancelled`; the drain of a failed endpoint runs in the background and does not delay the line. A resume sends no datagram of the trial and tries no port, and does not change the per-instance peer cooldown state maintained independently by each dialer/responder; cooldown is not process-wide. A failed resume only gives up the kept socket: the Client's dial goes on to its search as before, and until a new route is made the exchanges stay on standby. A session that no hit made, one that the peer closed, and one that was stopped are not resumed.

Consumers: the public smoke harness (`.github/probes/public-smoke/`) reads these lines from the product stderr and fails a run whose observed path contradicts its expectation. Absence of the lines (older binaries) keeps the previous inferred wording.

## Overlap diagnostic (test runs only)

The DHT overlap diagnostic compares endpoint observations without printing endpoints. It is enabled per process, only when that process receives `SHAAR_DHT_OVERLAP_KEY` in its environment: exactly 64 lowercase hexadecimal characters encoding fresh random bytes generated for one run. To compare a Server log with a Client log, give both processes the same value; a different value in each makes the tags unrelated. It is not a CLI option or configuration setting. If absent, it is silent and off; a malformed value emits only `shaar: dht overlap-disabled t=<MS> reason=invalid-key`.

`target_tag` identifies the target. `peer_tag` fingerprints the target together with IPv4 address and port; equal tags mean a 64-bit fingerprint match, not proof of exact equality. Tags from different runs are unrelated.

```text
shaar: dht overlap-put-ack t=<MS> at_ms=<N> op=<N> publication=<N> target_tag=<TAG> peer_tag=<TAG>
shaar: dht overlap-get-sent t=<MS> at_ms=<N> op=<N> walk=<N> round=<N> sent=<N> target_tag=<TAG> peer_tag=<TAG>
shaar: dht overlap-get-reply t=<MS> at_ms=<N> op=<N> walk=<N> sent=<N> target_tag=<TAG> peer_tag=<TAG> outcome=<answered|expired|dropped|open> class=<no-value|sequence-only|read-only|protocol-error|mutable-accepted|mutable-rejected|other|none>
shaar: dht overlap-walk-end t=<MS> at_ms=<N> begin_ms=<N> op=<N> walk=<N> target_tag=<TAG> status=<done|failed|cancelled> items=<N> completed=<true|false> sends=<N> replies=<N> suppressed=<N>
shaar: dht overlap-reseed t=<MS> at_ms=<N> op=<N> walk=<N> round=<N> target_tag=<TAG> initial_shortlist=<N> table_size=<N> decision=<parked|released|offered|deferred|scheduled|skipped:<REASON>> reason=<none|table-ready|other-work-drained|cutoff|put-join|ineligible-at-creation|no-matched-response|protocol-error|stored-item|round-cap|deadline|cancellation|already-used|no-new-address|no-surviving-candidate>
shaar: dht overlap-pub-end t=<MS> at_ms=<N> op=<N> publication=<N> target_tag=<TAG> status=<done|failed|cancelled> acks=<N> suppressed=<N>
shaar: dht overlap-end t=<MS> walks=<N> pubs=<N> suppressed=<N>
shaar: dht overlap-disabled t=<MS> reason=invalid-key
```

Bounds are 96 `get-sent` and 96 `get-reply` lines per walk, 16 `put-ack` lines per publication, at most 8 `overlap-reseed` decision lines per walk, and, per process, 16 walk batches and 16 publication batches. `suppressed` counts events omitted because applicable per-walk or per-publication sampling bounds were reached, or because the process batch limit was reached. The same peer tag joins a put acknowledgement with get observations in this run. The events come from the patched DHT library (slices A1, A2a and A2b of leaf DHT-OVERLAP-LOG-1); this section describes the product side only.

`overlap-reseed` lines (leaf DHT-OVERLAP-LOG-1, re-seed slice) are buffered with their walk's batch and printed when the walk ends, in the walk's own order. `decision` is the closed re-seed transition: `parked` (the walk entered its re-seed park window), `released` (a parked walk left the window; `reason` then names what released it — `table-ready`, `other-work-drained`, `cutoff` or `put-join`), `offered` (the ordinary table was offered to the walk's shortlist), `deferred` (the offered round rides a jitter-deferred admission, not this tick), `scheduled` (the offered round advanced the walk's round counter — at once when the offer admitted it, otherwise at its later jitter admission; `round` names that admitted batch, counted from 0 like the `get-sent` rounds of the same `walk`), or `skipped:<REASON>` with REASON ∈ {`ineligible-at-creation`, `no-matched-response`, `protocol-error`, `stored-item`, `round-cap`, `deadline`, `cancellation`, `already-used`, `no-new-address`, `no-surviving-candidate`}. `reason` is `none` for ordinary decisions and names the cause otherwise. `initial_shortlist` is the walk's shortlist size at its creation and `table_size` the ordinary table size at the decision; both are plain counts and print no address, key or target. Decisions beyond the 8-line per-walk bound count in `suppressed`. The decision path never sends a packet of its own: a key-off run (no `SHAAR_DHT_OVERLAP_KEY`) emits no re-seed line and sends exactly the packets of the key-on run.

Reading the lines: a batch is printed when its walk or publication ends, so a process that is killed first prints nothing for it, and a missing batch is missing evidence, not zero overlap. On `get-sent` lines, `round` is the walk's admission counter of query batches, counted from 0: the first admitted batch of a walk prints `round=0`, and each later admitted batch increments it by one. It orders the batches within one walk and is not a time or a duration; it tells the first admitted batch from later ones, not where a candidate came from (a later batch can also hold candidates that were already known when the lookup began). `round` comes from the patched DHT library, so a log from a library build without it simply has no `round=` token on `get-sent` lines. `class=mutable-accepted` means that the item's signature and target verified for the walk, not that the walk kept it; `outcome=expired` is not proof that no packet came back, because a datagram the decoder rejects never reaches the classifier. A request still in flight when its walk ends is reported `open`. Two overlapping publications of one target in one process are not attributed and count in `suppressed`. The allowances of 16 walk batches and 16 publication batches belong to the process and are never reset. The lines otherwise contain counts and keyed tags only: no raw address, port, node ID, target, token, value, or secret.

## What the DHT record discloses

The record profile rejects non-IP transport entries, including custom and relay addresses; IPv6 requires zero scope ID and flowinfo. It excludes synthetic transport prefix `fd15:070a:510b::/48` but does not filter every numeric address in the Yggdrasil range. It allows at most four addresses, with nonzero ports, no wildcard/multicast/broadcast IPs and no link-local IPv6. The record has no allowlist, target or other config value; signed age is limited to 300 s and DNS TTL to 30 s. Each composed role publishes its endpoint snapshot under its own key and can mirror it to configured pkarr relays. Only the Server has `publish_address`: `plain` may add its DHT-voted public IP using the local QUIC port, replaced by the granted external port of a live router mapping of the Server itself when that granted port differs; `encrypted` seals the list, with no plain address in the record. `record publication outcome=ok` is a local publisher result, not evidence of DHT storage or Client lookup; use a DHT PUT acknowledgement and the Client lookup result for those steps.

Consequences for the operator: a `plain` record is public to anyone who can query it and reveals addresses; loopback and private addresses are not filtered out. **Unverified**: the exact address set on real hosts, including with mapping disabled and minimal net-report configuration. The key links QUIC, PeerId and Yggdrasil identities. The system provides no anonymity (`docs/architecture/threat-model.md`). A Client's DHT lookups and direct dial expose its address to the nodes it contacts and to the Server (**Source**).

**Encrypted address (`publish_address: encrypted`).** The record carries no plain address: the list that `plain` would publish is sealed with ChaCha20-Poly1305 under a key derived from the 32-byte `address_key_file` and the Server public key, using a fresh random salt per publication; the signed timestamp and Server key are authenticated. A passive DHT observer, storage node or crawler sees that a record exists, its size and sequence number, but no address. A Client with the same key can open the list. Later local runs observed sealed-record opening and native forwarding on one device pair; this does not establish general NAT traversal or reliable cold discovery. The record's existence and identities remain visible.

## Error messages and recovery

Messages are printed on stderr as `shaar-server: ...` / `shaar-client: ...`; exit status 1. The first-run guidance lines (`no ... configured`, `next step: ...`) are the exception: they are printed on stdout and describe what to do next, not an error; the accompanying error line on **stderr** is either the `first run: ...` provisioning error or the missing-setting validation error itself (see [First run](#first-run)). Redaction: key bytes, peer URIs and upstream I/O text never appear in configuration and transport errors; filesystem and console errors may carry OS error text or paths.

| Message | Cause and action |
|---|---|
| `first run: no per-user data directory: set ...` | None of `LOCALAPPDATA` (Windows) or `XDG_DATA_HOME` / `HOME` (Unix) is usable. Set one and retry. |
| `first run: ...` (other first-run provisioning errors) | The data directory or a file could not be provisioned (for example a corrupt key or too-broad key permissions; the key is never repaired, regenerated or overwritten). Fix the cause and retry; existing files are never overwritten. |
| `no forward target configured` / `next step: run shaar-server <target:port> or set target: in <config path>` | First-run setup, or an effective existing server config with a missing required target (not every bare run): pass the target as a positional argument or add `target:` to `server.ktav`. |
| `no server key configured` / `next step: run shaar-client <server-public-key> <server-address>` | A bare Client (no `./client.ktav`) whose provisioned or reused role config pins no Server key. A complete `<data>/client/client.ktav` starts; an existing `./client.ktav` is loaded through ordinary config parsing, and missing or invalid content fails normal validation. Run setup with the Server's public key and address. |
| `no server address configured` / `next step: run shaar-client <hex> <server-address>` | A Client that has a valid Server key but no address and no `network` object: `shaar-client <server-key>`, or a bare Client that reuses a direct-only role config with a key and no address. A composed Client needs no numeric address. |
| `could not load configured identity key` (server) | Missing file, not a regular file, size not 32, or group/other-accessible permissions. The Server hides the reason; check with `keygen show`. |
| `configuration exceeds size limit` (Client CLI) | The Client CLI's own loading diagnostic includes `configuration exceeds size limit`; file I/O and UTF-8 errors propagate. Typed loading messages belong to the SDK loader and Server startup. |
| `configuration: ...` / other Client config error | See [configuration.md](configuration.md); fix the named field. |
| `endpoint bind failed: ...` (server, direct-only) | The `bind` address is unusable or taken (`a usable native unicast address is required`, `native endpoint bind failed`). |
| `server_address is required for direct-only operation without network settings` (client) | Add `server_address` or a `network` object. |
| `dial failed: handshake deadline exceeded` / `native peer connection failed` (client, direct-only) | This local connection's dial failed. The Client makes at most three attempts in all (12 s each; waits of 250 ms and 500 ms between them), then closes that local connection and continues accepting for later local connections. |
| `peer is not allowed` / `authenticated peer does not match the pinned key` | The Client's identity is not in the Server allowlist, or the peer identity does not match the pinned Server key. The connection fails; a wrong pin may look like a generic connection failure. |
| `session admission limit reached` | The 32-session server cap; Client cap: 1 live session per endpoint (Native and standby sessions may coexist), plus 16 local stream workers. |
| `program budget attachment failed: ...` (direct CLI Server) | Direct CLI reports attachment failure before binding. Composed construction reports `composed startup: program budget: …`; a composed activation failure is the `stream-budget` shutdown stage. |
| `forwarding stream limit reached` / `target TCP connection failed` | 16 streams per session are busy, or the server cannot reach `target`. Start or repair the target; new connections succeed afterwards (**Verified**: recovery after the target becomes available). |
| `composed startup: ...` followed by one of the lines below | Startup or run failure of the composed shape. Stages are named, values are not. |
| `composed startup requires the shared network settings; ...` | A role was started without a `network` object. |
| `identity role conflict: relay\|application\|service identity collides ...` | Your key equals the relay's key, the pinned server key (client), or an allowlisted peer (server). Use distinct keys. |
| `native endpoint/signaling bind failed`, `Mainline discovery runtime start failed`, `Yggdrasil start failed: ...`, `Yggdrasil payload endpoint construction failed`, `local listener bind failed` | A port is taken or unusable, or a peer URI was rejected by the Yggdrasil adapter (the message names the field, e.g. `invalid configuration: peers`). Free the port or fix the field. A failed start rolls back what it had acquired. |
| `address key file could not be loaded` | `address_key_file` is missing, not a regular file, not exactly 32 bytes, or readable by group or others. Fix the file (the message never names the path). |
| `relay reservation failed at startup` (server) | The pinned relay could not be reserved. Check `relay` and `relay_address` and that the relay is reachable. |
| `no usable path remained within the attempt budget` (client) | In `signal`, the native route was unavailable through the attempt budget; in `standby`, neither path became usable. The composed role returns this error and the CLI exits. |
| `shutdown failed at the <stage> stage` | A cleanup stage reported an error; the message is the first error, the process still exits non-zero. |
| `program budget activation failed: ...` (direct CLI Server) | Direct mode reports this activation error after binding its endpoint. A composed activation failure reports `shutdown failed at the stream-budget stage`. |

Recovery behaviour (**Verified** with real processes and owned fixtures in CI): after the server is stopped and started again with the same key the running client reconnects and new connections forward exact bytes, in `signal` and `standby`; the native path being lost makes the client refresh its DHT lookup and recover onto a new native session; a client that loses its session in direct-only mode dials again for the next local connection. Existing TCP streams do not survive any of these events.
