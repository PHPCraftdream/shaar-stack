# Public SDK API (`shaar` crate)

Start with [step 0, the build setup](#step-0-set-up-the-build): nothing compiles from a fresh checkout without it. Then read [a program with its own key and contacts](#a-program-with-its-own-key-and-contacts), or, for a Client that knows only the Server's key, [the two-program walkthrough](#a-client-that-knows-only-the-servers-key). The other sections are the reference, and every bound is in one [table](#bounds).

The crate is `publish = false` and lives in this workspace. Add it as a path dependency of a crate in the same workspace; a detached consumer workspace additionally needs the product root's patch entries and the prepared source trees (see the [recipe](#appendix-detached-direct-consumer-checkout)). The supported embedding surface is the facade described in "The facade (crate root)" plus the lower layers documented in the sections below (`shaar::identity` with `provision`, `shaar::config`, `shaar::network` and `shaar::startup`); signatures are taken from the source. The [allowlist](#appendix-root-declarations) lists the four public modules and the root re-exports; CI compares those declarations with the crate root. `AllowAction` and `allowlist_command` are public only for the workspace products and are `#[doc(hidden)]`. The CLI commands, diagnostic formatters and NAT/port-measurement helpers remain public for the workspace products; they are not part of the supported embedding surface. Exceptions from the facade, still supported: `LogSink` is a supported facade alias, and signature companions such as `StreamHandler` and `YggStartFailure` are supported because they occur in the public signatures of the composed roles. The two binaries are the reference callers: `crates/shaar-server/src/main.rs`, `crates/shaar-client/src/main.rs`, and the public-API integration tests `crates/shaar/tests/sdk_network.rs`.

## Step 0: set up the build

Do this before you write code: first [prepare the sources](#prepare-the-sources). Then either [add the SDK to an application you already have](#add-the-sdk-to-an-existing-application), or start a new one with the [consumer recipe](#appendix-detached-direct-consumer-checkout). Both change the build of the whole application:

- **The patches apply to the whole application.** The `[patch.crates-io]` table redirects those crates for every member of your workspace and every dependency of theirs, not only for the crate that uses `shaar`.
- **Some patches fail silently.** Without the patch, `hickory-resolver`, `multibase` and `n0-future` still compile and the protection of the patched copy is lost, so run the [check](#add-the-sdk-to-an-existing-application) after every dependency change. The `libp2p-swarm` patch matters for wasm only.
- **`tokio` uses a compatible range.** Ordinary, unpatched requirements — `tokio` among them — are declared as Cargo compatible ranges with the old tested version as the floor, so `shaar` requires `tokio` `1.54.1` (any `1.x` at or above that floor), not an exact pin. Only the recipe-patched and vendored library requirements stay exact-pinned. The product's own build is not affected by a consumer's choice: its resolved versions stay governed by its unchanged `Cargo.lock`, the 7-day new-version quarantine, license notices and the dependency-graph guards.
- **The new-application recipe overwrites the lock.** `cp ../shaar-stack/Cargo.lock Cargo.lock` replaces `Cargo.lock`; do not use it on an application that has its own.

### Prepare the sources

Some dependencies are patched copies that are built under `target/` from pinned archives. You need:

- A Git clone of this repository (the script below reads `.git`). On Windows set `git config --global core.longpaths true` before cloning: some tracked paths are long.
- Python 3.11.4 or newer (`tomllib` and safe archive extraction); CI uses 3.11. Use `python3` where `python` is another version.
- Rust 1.99.1, the toolchain CI uses; the repository has no `rust-toolchain` file, and other versions are not tested: `rustup toolchain install 1.99.1 --profile minimal --component rustfmt,clippy`. Installing does not select it: run `rustup override set 1.99.1` in the directory of the workspace you build (for the new consumer, after the recipe has created it), or name it in each command, as in `cargo +1.99.1 build`.
- A C compiler and linker for your target (some dependencies compile C code). The consumer recipe is tested on the GitHub Ubuntu and Windows runner images.
- The 16 archives below, downloaded by you into one directory outside the checkout. The script downloads nothing. It finds each file by its pinned SHA-256, but the name must end in `.crate` or `.tar.gz`, so save the two GitHub archives under the names given.

The authoritative URLs are the `curl` lines of [`action.yml`](../../.github/actions/prepare-sources/action.yml):

| Save as | URL |
|---|---|
| `adapter-source.tar.gz` | `https://codeload.github.com/n0-computer/iroh-address-lookups/tar.gz/0f5f547cc65514e4537d4e66f776319ea8e30a2e` |
| `yggdrasil-ng.tar.gz` | `https://codeload.github.com/Revertron/Yggdrasil-ng/tar.gz/c9a54f1587bb133a06072596484c972a336db0d2` |
| `n0-mainline-0.7.0.crate` | `https://static.crates.io/crates/n0-mainline/n0-mainline-0.7.0.crate` |
| `n0-future-0.3.2.crate` | `https://static.crates.io/crates/n0-future/n0-future-0.3.2.crate` |
| `serde_bencode-0.2.4.crate` | `https://static.crates.io/crates/serde_bencode/serde_bencode-0.2.4.crate` |
| `iroh-dns-1.7.0.crate` | `https://static.crates.io/crates/iroh-dns/iroh-dns-1.7.0.crate` |
| `multibase-0.9.3.crate` | `https://static.crates.io/crates/multibase/multibase-0.9.3.crate` |
| `noq-proto-1.7.0.crate` | `https://static.crates.io/crates/noq-proto/noq-proto-1.7.0.crate` |
| `iroh-1.7.0.crate` | `https://static.crates.io/crates/iroh/iroh-1.7.0.crate` |
| `noq-1.7.0.crate` | `https://static.crates.io/crates/noq/noq-1.7.0.crate` |
| `simple-dns-0.13.1.crate` | `https://static.crates.io/crates/simple-dns/simple-dns-0.13.1.crate` |
| `libp2p-relay-0.22.0.crate` | `https://static.crates.io/crates/libp2p-relay/libp2p-relay-0.22.0.crate` |
| `libp2p-swarm-0.48.0.crate` | `https://static.crates.io/crates/libp2p-swarm/libp2p-swarm-0.48.0.crate` |
| `libp2p-dns-0.45.0.crate` | `https://static.crates.io/crates/libp2p-dns/libp2p-dns-0.45.0.crate` |
| `hickory-resolver-0.26.3.crate` | `https://static.crates.io/crates/hickory-resolver/hickory-resolver-0.26.3.crate` |
| `libp2p-kad-0.49.0.crate` | `https://static.crates.io/crates/libp2p-kad/libp2p-kad-0.49.0.crate` |

Then, from the root of the checkout:

```sh
python -I .github/actions/prepare-sources/local_prepare.py --archives ../shaar-archives
```

It exits nonzero and names each missing or mismatched archive with its expected SHA-256. It never overwrites a prepared tree: if it reports a stale one, remove or move that tree yourself and run it again. The other registry dependencies are fetched by Cargo as usual.

### Add the SDK to an existing application

For an application with its own `Cargo.lock` and dependencies. The script only reads; you edit the manifests and run Cargo. It needs the checkout at a path the application can keep, with its sources prepared. Run these from the workspace root of the application (commit its manifests and lock first):

1. Print the lines to add:

   ```sh
   python -I ../shaar-stack/.github/actions/prepare-sources/sdk-consumer/integrate.py fragment --app Cargo.toml
   ```

   Put the `shaar` line under `[dependencies]` of the crate that uses the SDK, and the `[patch.crates-io]` entries into the workspace root manifest. If another crate than the root uses the SDK, add `--member path/to/its/Cargo.toml` so that the path is relative to it. If the application already has a `[patch.crates-io]` table, merge the entries into it; if it patches one of the same crates itself, the two cannot both apply.

   `fragment` does not print a `tokio` line. The examples of this guide need these features in the crate that uses the SDK (keep the ones you already have; `signal` is for the Server program that stops on Ctrl-C):

   ```toml
   tokio = { version = "1.54.1", features = ["macros", "rt-multi-thread", "time", "io-util", "signal"] }
   ```

   This is a compatible range, not an exact pin: any `tokio` `1.x` at `1.54.1` or newer satisfies `shaar`, and you may keep your own newer `1.x` requirement. The exact `=1.54.1` form also works and is what the product's lock resolves to.
2. Move the shared crates to the tested versions:

   ```sh
   python -I ../shaar-stack/.github/actions/prepare-sources/sdk-consumer/integrate.py align --app-lock Cargo.lock
   ```

   Run each `cargo update` command that it prints, then run `align` again until it prints none. If it printed none the first time, run `cargo metadata --format-version 1` once so that the lock contains `shaar`, then run `align` again. Each `warning: untested version` names a package of the SDK graph at a version the product was not tested with. That is not a failure: Cargo resolves new packages to the newest version, which may also be very recently published, so prefer the tested one (`cargo update -p name@version --precise tested`, the versions are in the `Cargo.lock` of the checkout). Run all of them even when Cargo refuses one: a package that another one pins exactly, such as `thiserror-impl`, moves with that other one, and the next `align` no longer prints it. A command that is still printed and refused then means that your own requirements exclude the tested version; you keep yours, untested.
3. Check what Cargo resolved, then build:

   ```sh
   cargo metadata --format-version 1 > metadata.json
   python -I ../shaar-stack/.github/actions/prepare-sources/sdk-consumer/integrate.py check --metadata metadata.json
   cargo build
   ```

   `check` prints `SDK_CHECK_OK`, or fails naming each problem: a patched crate that `shaar` uses and that is not the prepared copy, any other copy at the patched version, `shaar` missing, or the test-only `iroh` feature `shaar-native-gate`. A copy at the patched version comes with the `cargo update` command that removes it. It reads the graph of all platforms and features that Cargo resolved; run it again after every change of dependencies.

CI runs these steps on Ubuntu and Windows on the fixture [`existing/`](../../.github/actions/prepare-sources/sdk-consumer/existing/run.sh), an application with a registry `multibase` and an older `tokio`: the check fails before the steps and passes after them, and the application builds. CI resolves offline among already downloaded crates, so an online resolution with untested versions, a merge into an existing patch table and a multi-crate workspace are not covered there.

## A program with its own key and contacts

[`examples/contacts.rs`](../../crates/shaar/examples/contacts.rs) is a whole program on the public API: an owner with the contacts Bob and Carol moves Bob, and only Bob, to a new key, then every program stops and comes back from its state directory. It uses the Direct shape on loopback. The snippets below are excerpts of it; the small helpers they call (`blocking`, `save`, `load`, `check`, `lock` and the `Directory` table) are in the same file. CI runs the loopback program as a library test and with `cargo run --example contacts -- contacts-state` (a directory that does not exist yet) from the detached consumer workspace.

The example installs `.log_sink(|line: &str| eprintln!("{line}"))` explicitly: builder SDK telemetry is silent by default. In composed mode Yggdrasil may still write directly to stderr outside the sink.

### 1. Identity and state directory

Each program owns a directory: its key file, its contact file and, for the owner, the rotation journal and the keys of its new addresses.

```rust
/// A new state directory with its own key; gives the share code of that key.
async fn new_program(dir: PathBuf) -> Result<String, Failure> {
    let made = dir.clone();
    blocking(move || std::fs::create_dir(made)).await?;
    let identity = Identity::load_or_create(dir.join("key")).await?;
    Ok(PeerKey::of(&identity).to_share_code())
}
```

`Identity::load_or_create` creates the key file on the first start; later starts use `Identity::load`, which never creates one. The key files of the example are **not** encrypted: `shaar::identity::provision::encrypt_key` encrypts one and `Identity::load_with_password` opens it. `load` and `load_or_create` on an encrypted file fail with `IdentityError::PasswordRequired` and leave it as it is.

To create or open an encrypted identity key, so that the plain seed is never written to disk (an excerpt, not part of the example). `password` must not be empty: with an empty one the first start takes the password from `SHAAR_KEY_PASSWORD`, the standard input or the terminal instead.

```rust
use std::error::Error;
use std::io::ErrorKind;
use std::path::Path;

use shaar::identity::provision::{PasswordSources, import_key_encrypted};
use shaar::identity::{Identity, IdentityError};

async fn open_encrypted(path: &Path, password: &str) -> Result<Identity, Box<dyn Error>> {
    match Identity::is_encrypted(path).await {
        Ok(true) => {}
        Ok(false) => return Err("the key file is not encrypted".into()),
        // The first start: the new key reaches the file only sealed.
        Err(IdentityError::Io(error)) if error.kind() == ErrorKind::NotFound => {
            let text = Identity::generate().export_text()?;
            let sources = PasswordSources::new(Some(password.to_owned()), None);
            import_key_encrypted(path, &text, sources).await?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(Identity::load_with_password(path, password).await?)
}
```

The rotation keys `<label>.key` of [step 5](#5-rotate-chosen-contacts) need the same: the example makes them with `load_or_create`, so they are plain. Use this function where `request.expected` is `None`, and `Identity::load_with_password` where it is `Some`, which must never make a key.

### 2. Share codes and contacts

A program shows its key as a [share code](#share-codes); the other side decodes it and keeps the key in its contact file. The file has the allowlist format, so `AllowList::read` loads it and `AllowList::text_with` adds a key.

```rust
/// Adds the key behind `code` to the contact file of `dir`, in the allowlist format.
async fn add_contact(dir: &Path, code: &str) -> Result<(), Failure> {
    let key: PeerKey = code.parse()?;
    let path = dir.join("contacts.txt");
    let read = path.clone();
    let text = blocking(move || match std::fs::read_to_string(read) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(String::new()),
        other => other,
    })
    .await?;
    if let Some(text) = AllowList::text_with(&text, &key)? {
        save(path, text).await?;
    }
    Ok(())
}
```

A connection is admitted by the Server that is dialed, so both sides add each other:

```rust
// Share codes are what one program shows and another one reads.
add_contact(&owner_dir, &bob_code).await?;
add_contact(&owner_dir, &carol_code).await?;
add_contact(&bob_dir, &owner_code).await?;
add_contact(&carol_dir, &owner_code).await?;
```

### 3. Start

Keep the Server's own key out of `allow`: `build()` returns `SdkError::Setup` for that mistake, even on loopback. One builder gives the Server of a program, with the contacts as its allow list and a handler for their streams. Here the handler echoes [framed messages](#framing-messages):

```rust
/// A Server that admits `allow` and sends every framed message back.
fn echo(identity: Identity, allow: AllowList) -> ServerBuilder {
    Server::builder(identity)
        .log_sink(|line: &str| eprintln!("{line}"))
        .allow(allow)
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .handler(|_: PeerKey, stream: ServiceStream| async move {
            let mut framed = Framed::new(stream);
            let mut message = Vec::new();
            while let Ok(true) = framed.recv_into(&mut message).await {
                if framed.send(&message).await.is_err() {
                    return;
                }
            }
            // A stream dropped without a shutdown is reset.
            let _ = framed.into_inner().shutdown().await;
        })
}
```

`Peer::start` starts that Server and lets the program dial as well:

```rust
async fn start(builder: ServerBuilder, directory: &Directory) -> Result<Peer, Failure> {
    let peer = Peer::start(builder.build()?).await?;
    directory.enter(peer.key(), peer.local_addr())?;
    Ok(peer)
}
```

### 4. Dial a contact

The Direct shape has no lookup: the application keeps the address of each key, and the ports of a loopback run change at every start. A dial makes three attempts of at most 12 s with pauses of 250 and 500 ms; `max_attempts`, `retry_base_ms` and `retry_cap_ms` of the [connection settings](#connection-settings-direct-endpoint-and-sdk) change that.

`Peer::connect` returns an `OpenedStream`. It implements Tokio `AsyncRead + AsyncWrite`, so pass it straight to `Framed::new`. Inspect `path()` before moving it if you need the route.

```rust
fn target(&self, key: PeerKey) -> Result<PeerTarget, Failure> {
    let address = lock(&self.0).get(&key).copied();
    let address = address.ok_or("no address is known for the key")?;
    Ok(PeerTarget::direct(key, address))
}
```

```rust
/// One message to the Server at `to`, which sends it back.
async fn greet(from: &Peer, to: PeerTarget) -> Result<(), Failure> {
    let mut framed = Framed::new(from.connect(to).await?);
    framed.send(b"hello").await?;
    let mut reply = Vec::new();
    let answered = framed.recv_into(&mut reply).await?;
    check(answered && reply == b"hello", "the message is not echoed")?;
    framed.into_inner().shutdown().await?;
    Ok(())
}
```

A composed Peer needs no such table: `PeerTarget::by_key(key)` (see [Messenger](#messenger-peer)). A destination holds one of the Peer's [destination places](#bounds) until `peer.forget(key)`.

**Adding and removing a contact at run time** (not part of the example). `peer.server_control().allow_key(key)` admits a key and `remove_key(key, SessionClose::CloseLive)` removes it and closes its sessions (see [Server control](#server-control)). Both change the running Server only: write the contact file too, because a restart starts from it. On a Server with a network a key added at run time ranks last for a [fallback place](#fallback-places): it gets hole punching and Yggdrasil standby if one is free. On the lane this program dials the contact with, `remove_key` takes the Yggdrasil standby from new streams and, with `CloseLive`, closes the session that the lane dialed over Yggdrasil; its native session stays, and `peer.forget(key)` ends the lane.

A contact that is refused gets the typed denial, also when the close of its session arrives before the open:

```rust
/// A moved contact gets no data session on the old key.
async fn refused(from: &Peer, to: PeerTarget) -> Result<(), Failure> {
    match from.connect(to).await {
        Err(SdkError::AccessDenied) => Ok(()),
        Err(other) => Err(other.into()),
        Ok(_) => Err("the old key still serves a moved contact".into()),
    }
}
```

A refusal has one form, `SdkError::AccessDenied`, for every destination of a `Peer`, a `Client` and a `Server`.

### 5. Rotate chosen contacts

The `Rotator` drives the move (see [The rotation driver](#the-rotation-driver-rotator)). The application gives it two things: the running Server of a source key, and a Server for the key of each group. `request.label` names that key for good, so the example stores the key under the label before a Server uses it, never makes an offered key anew and reuses a Server that already runs:

```rust
/// The Server of the new key that `request.label` names.
async fn serve(&self, request: TargetRequest) -> Result<TargetServer, Failure> {
    let path = self.dir.join(format!("{}.key", request.label));
    // The seed is on disk before a Server uses it, and an offered key is never made anew.
    let identity = match request.expected {
        Some(_) => Identity::load(path).await?,
        None => Identity::load_or_create(path).await?,
    };
    let key = PeerKey::of(&identity);
    if let Some(control) = self.control(key) {
        return Ok(TargetServer::new(key, control));
    }
    let allow = AllowList::new(request.contacts)?;
    let server = echo(identity, allow).build()?.start().await?;
    self.directory.enter(key, server.local_addr())?;
    let control = server.control();
    lock(&self.running).insert(key, control.clone());
    lock(&self.targets).push(server);
    Ok(TargetServer::new(key, control))
}
```

```rust
impl RotationHost for Host {
    fn source(&self, key: PeerKey) -> Option<ServerControl> {
        self.0.control(key)
    }

    fn target(
        &self,
        request: TargetRequest,
    ) -> Pin<Box<dyn Future<Output = Result<TargetServer, TargetFailure>> + Send>> {
        let owner = Arc::clone(&self.0);
        Box::pin(async move { owner.serve(request).await.map_err(|_| TargetFailure) })
    }
}
```

The owner records the plan and advances it. Only the chosen contacts take part:

```rust
/// Offers Bob, and not Carol, a move to a new key.
async fn offer_move(
    owner: &OwnerProgram,
    bob: PeerKey,
    carol: PeerKey,
) -> Result<[u8; 16], Failure> {
    let contacts = [bob, carol].map(|key| Contact {
        key,
        state: ContactState::Active,
    });
    let plan = plan_rotation(&RotationRequest::new(
        owner.home.key(),
        &contacts,
        &[bob],
        Grouping::PerContact,
        &[RotationTarget::Fresh],
        RotationBounds::DEFAULT,
    ))?;
    let id = owner.rotator.begin(plan, WINDOW).await?;
    // Starts the Server of the new key, admits Bob on it, then records and gives the offer.
    owner.rotator.advance(id).await?;
    Ok(id)
}
```

The contact asks over the key it already trusts, stores the offered key **before** it accepts, then accepts:

```rust
/// Bob's side: asks the key he trusts, keeps the new one, then accepts.
async fn accept_move(
    bob: &Peer,
    home: PeerKey,
    dir: &Path,
    directory: &Directory,
) -> Result<(), Failure> {
    let old = directory.target(home)?;
    let RotationNotice::Offered(offer) = bob.ask_rotation(old).await? else {
        return Err("Bob is offered no move".into());
    };
    // A program must refuse a target it knows as another contact's key; Bob has one contact.
    // The target is kept before the acceptance, whose answer may be lost.
    save(dir.join("moved-to.txt"), offer.target().to_share_code()).await?;
    let new = directory.target(offer.target())?;
    bob.accept_rotation(&offer, old, new).await?;
    Ok(())
}
```

The program, not the SDK, judges the target: it refuses a key it knows as another contact's or as its own address. The proof carries only the new key: how a contact learns where to dial it is the application's matter in the Direct shape (here the address table); a composed Peer dials it by key.

The owner's view follows the acceptance:

```rust
let moved = [(bob.key(), ContactProgress::Moved)];
let mut view = owner.rotator.watch();
view.wait_for(|view| {
    view.rotations.iter().any(|rotation| {
        rotation.id == id
            && rotation.stage == RotationStage::Finished
            && rotation.groups.iter().all(|group| group.contacts == moved)
    })
})
.await?;
```

A finished rotation stays in the journal until `Rotator::forget`; the journal is [bounded](#bounds). Take its moved and cut contacts out of the source's contact list before that call.

### 6. Stop and restart

What a program keeps on disk, and what the example calls it:

| State | File | Who |
|---|---|---|
| Own key | `key` | every program |
| Contacts and their keys | `contacts.txt` | every program |
| A key a contact moved to, written before the acceptance | `moved-to.txt` | the contact |
| Rotation journal (and its `.lock`) | `rotations.ktav` | the owner |
| The key of each new address, under its label | `<label>.key` | the owner |

Sessions, lanes, lookups and the address table are not kept. The owner comes back in this order: open the `Rotator`, advance every rotation that is unfinished or has a moved contact, attach the source and start it, advance the same rotations again.

```rust
async fn start(dir: PathBuf, directory: &Directory) -> Result<Self, Failure> {
    let identity = Identity::load(dir.join("key")).await?;
    let contacts = AllowList::read(dir.join("contacts.txt")).await?;
    let journal = dir.join("rotations.ktav");
    let owner = Arc::new(Owner {
        dir,
        directory: directory.clone(),
        running: Mutex::default(),
        targets: Mutex::default(),
    });
    let rotator = Rotator::open(journal, Host(Arc::clone(&owner))).await?;
    // The order the Rotator asks for after a restart: advance, attach and start the
    // source, advance again. A first start has nothing to advance.
    let pending = pending(&rotator);
    for &id in &pending {
        rotator.advance(id).await?;
    }
    // `attach` right before every start: it installs the journal's confirmation hook.
    let builder = rotator.attach(echo(identity, contacts)).await?;
    let home = start(builder, directory).await?;
    lock(&owner.running).insert(home.key(), home.server_control());
    for &id in &pending {
        rotator.advance(id).await?;
    }
    Ok(Self {
        owner,
        rotator,
        home,
    })
}
```

```rust
fn pending(rotator: &Rotator) -> Vec<[u8; 16]> {
    let view = rotator.watch().borrow().clone();
    view.rotations
        .iter()
        .filter(|rotation| {
            let mut contacts = rotation.groups.iter().flat_map(|group| &group.contacts);
            rotation.stage != RotationStage::Finished
                || contacts.any(|&(_, progress)| {
                    matches!(progress, ContactProgress::Moved | ContactProgress::MovedCut)
                })
        })
        .map(|rotation| rotation.id)
        .collect()
}
```

The `stop(peer)` helper calls `peer.shutdown().await?`. `Peer::shutdown` consumes the handle, explicitly requests stop, and joins the lanes and Server. For a resumable stop, call `request_stop()` and then `wait()`; `wait()` alone only observes the Peer and does not stop it.

It stops the source first, then ends the journal, then stops the Servers the `Rotator` was given:

```rust
async fn stop(self) -> Result<(), Failure> {
    stop(self.home).await?;
    // The journal ends before the Servers that the host holds.
    self.rotator.close().await;
    let targets = std::mem::take(&mut *lock(&self.owner.targets));
    for server in targets {
        server.shutdown().await?;
    }
    Ok(())
}
```

After the restart Bob reaches the new key, Carol the old one, and the old key gives Bob no data session:

```rust
greet(&bob, directory.target(new)?).await?;
greet(&carol, directory.target(carol_knows)?).await?;
refused(&bob, directory.target(old)?).await?;
```

### 7. On a real network

The example shows the Direct shape; the composed shape below has not been run with it.

- Build each Server with `.network(Network::Public)` or `Network::Custom(..)`, without `bind`. It publishes its record under its own key, and a contact dials `PeerTarget::by_key(key)` with no address table (see [Messenger](#messenger-peer), which has the whole program shape).
- Set `.publish_address(..)`: it is `Off` by default, and the record then lacks the NAT-observed public address that a contact on another network dials.
- `Peer::start` returns before the record is published. `peer.server_control().resume().await?` returns once it is, so call it before you tell a contact to dial.
- A first dial by key takes a record lookup (at most 30 s) and then waits at most 20 s for a route; set your own timeout for one total bound.
- Only 16 contacts of an address have a [fallback place](#fallback-places) (hole punching, Yggdrasil standby, relay carrier). Name them with `fallback_priority`, also on every Server built for a new key; the others connect only where the Server is directly reachable.
- The publish gate of `Rotator::advance` waits until the record of the new key is published, at most 60 s.
- An [`AddressRegistry`](#several-addresses-in-one-program) holds several listening Servers and dials from none. A program whose addresses also dial keeps one `Peer` for each and its own table of them.


## A Client that knows only the Server's key

Two programs: the Server publishes its address record under its key, and the Client is given that key and no address. Each admits or names the other by its public key, so exchange the two keys first. Both need `.network(..)`: a builder without it has the Direct shape, where a Client must be given `server_address` and no record is published or looked up.

Three things differ from the Direct shape:

- **`start()` succeeds although the Server is unreachable or refuses the key.** `start()` returns before the first path is up. `connect()` (and `connect_with_path()`, which also reports the path) waits for the Server's acknowledgement: a refusal is `SdkError::AccessDenied`. While there is no route it waits, but not for ever: once the attempt budget is spent and no path is left, the Client ends and the pending call answers `SdkError::Forward(ForwardError::PathUnavailable)`; a later call answers `SdkError::Closed` (`shutdown` names `Exhausted`). Give it a timeout too.
- **`publish_address` is `Off` by default.** The Server can still publish its direct endpoint snapshot, including any public addresses it contains. `Off` excludes the NAT-observed extra address and all Yggdrasil listener advertisements. `Plain` adds them, readable by anyone who knows the Server's key; `Encrypted` seals the record with an [address key](#encrypted-address-publication-with-an-in-memory-key).
- **The record is not published yet when `start()` returns.** On a serving Server `control().resume()` returns `Ok` once it is. The first publication may still lack the public address if the DHT has not voted it yet; it is added by the next one.

The complete programs are [key_only_server.rs](../../crates/shaar/examples/key_only_server.rs) and [key_only_client.rs](../../crates/shaar/examples/key_only_client.rs). Detached consumer CI compiles both examples but does not run them. They use `Network::Public` and the Server publishes in plain text. Only run them if you intend to use that network and disclose the address.

Both builders opt in to SDK diagnostics with `.log_sink(|line: &str| eprintln!("{line}"))`. Without it, builder telemetry is silent. Yggdrasil can still write directly to stderr outside the sink.

From the prepared workspace, use separate terminals and keep each program's working directory stable:

1. `cargo run -p shaar --example key_only_client` prints the Client key and exits without connecting.
2. `cargo run -p shaar --example key_only_server -- CLIENT_KEY` admits that Client. Wait for `published` and take the printed Server key.
3. `cargo run -p shaar --example key_only_client -- SERVER_KEY` opens a stream, reports its path and checks the four-byte echo. Press Enter in the Server terminal to stop it.

## SDK shutdown and thread footprint

A cancelled `start()` future is not proof that its role has stopped or been joined. For a running handle, use `request_stop()` then `wait()` when you need a resumable, joined stop; `wait()` only observes role completion and never initiates a stop. `shutdown().await` explicitly requests stop and joins, but consumes the handle. Roles do NOT each own a dedicated thread or runtime: every started role runs through ONE process-wide shared generation — a single supervisor thread, a single host thread and one shared serving runtime whose configured-total layout comes from the SDK generation sizing function and defaults to the machine's parallelism when unset. The bootstrap/control runtime which calls into a configured CLI serving run remains alive but idle while that call joins the dedicated serving thread; it is not absent during the wait. This separate CLI runtime is not the SDK shared generation's default serving pool. One small process-wide supervisor thread remains parked even after all roles end; it does not mean a role is still running. A sinkless `Server::run` serves on the caller's runtime, and a declared `program_threads` total makes it fail typed before anything starts.

Cancellation: unless an item says otherwise, **dropping a future is not a clean shutdown**. Await the explicit `close`/`shutdown`/`stop` operations. Many futures are documented `cancel-safe: NO` in their doc comments.

## The facade (crate root)

The facade wraps the composed roles and the direct endpoint in typed builders and `Send` handles; everything below it stays available. The supported facade items are the ones in the table below — `PeerKey`, `KeyError` and `ShareCodeError`, `AllowList` and `AllowListError`, `Server` and `Service`, `Client` with their builders and running handles, `Handler`, `Network` and `NetworkSpec`, `ServiceStream`, `OpenedStream` and `StreamPath`, the optional message framing helper `Framed` with `FrameError`, `DEFAULT_MAX_FRAME` and its split halves `FrameReader`, `FrameWriter` with `SendStart` (see [Framing messages](#framing-messages)), and the messenger `Peer` with `PeerTarget`, `PeerError`, `MAX_PEERS` and `HARD_PEER_LIMIT`, the [Server control](#server-control) handle `ServerControl`, the [`AddressRegistry`](#several-addresses-in-one-program), the [`Rotator`](#the-rotation-driver-rotator) with its `RotationHost` and `JournalSeal`, and the [`ProgramBudget`](#program-wide-stream-budget) — plus `LogSink` (its own section below), `SdkError` and the `AddressError` it wraps. The example [`sdk-example.rs`](sdk-example.rs) is included in the crate's test build (`#[cfg(test)]` only — it is not part of the shipped library) and run verbatim by `startup::facade::tests::guide`.

```rust
let server = Server::builder(server_identity)
    .allow(AllowList::new([client_key])?)
    .bind("127.0.0.1:0".parse().unwrap())
    .handler(|peer: PeerKey, mut stream: ServiceStream| async move { /* serve one stream */ })
    .log_sink(|line: &str| eprintln!("telemetry: {line}"))
    .build()?
    .start()
    .await?;
let running_client = Client::builder(client_identity, server.key())
    .log_sink(|line: &str| eprintln!("telemetry: {line}"))
    .server_address(server.local_addr().unwrap())
    .build()?
    .start()
    .await?;
let mut stream = running_client.connect().await?;      // AsyncRead + AsyncWrite
```

| Item | Behaviour |
|---|---|
| `PeerKey` | A public Ed25519 key: the address of a Server, the name of a Client. Text form 64 hex digits (parsing accepts either case and the key type's other text forms); `of(&Identity)`, `from_bytes`, `as_bytes`, `peer_id()` (libp2p text), `ygg_ip()`, `summary_lines()`, `to_share_code() -> String` and `from_share_code(&str) -> Result<PeerKey, ShareCodeError>` (see [Share codes](#share-codes)). Ordered and hashable. |
| `AllowList` | Distinct client keys, sorted. `new(keys)`, `parse(text)`, `read(path).await` use the allowlist file format and its bounds (at most `AllowList::MAX_ENTRIES` = 256 input keys counted before deduplication, 16,896 bytes) with the messages of the binary. Facade peer lists are deduplicated before composed preflight, which accepts at most 256 application-peer entries; of those keys at most 16 hold a [fallback place](#fallback-places). `text_with` and `text_without` edit allowlist text keeping comments. |
| `Server::builder(identity)` | `log_sink`, `allow`, `forward_to(loopback target)` or `handler(..)` (one is required), `network(Network)`, `fallback`, `publish_address`, `address_key_file`, `address_key` (in-memory; see below), `bind` (direct shape only), `router_mapping()` (composed shape only; see [Router mapping](#router-mapping)), `start_paused()` (the Server binds but neither advertises nor admits until the first `resume`; see [Server control](#server-control)), `rotation_confirm(hook)`, `rotation_proof_validity(Duration)` and `restore_rotation(contact, offer, phase)` (see [Rotating the contacts of an address](#rotating-the-contacts-of-an-address)), `budget(ProgramBudget, weight)` (initial process-budget share weight) to bind this Server identity to a process-wide weighted stream budget, `slow(soft_streams, slow_bytes_per_second)` (the optional slowdown pair, equivalent to the configuration fields of the same names; it needs a process budget at build time) |
| `Server::from_config_file(path)` / `Server::from_config_file_with_password(path, password)` (for a key file `key encrypt` made) / `Server::from_config(config, identity, allow)` / `Server::from_config_with_relay(config, identity, allow, relay) -> Result<Server, SdkError>` | Both file loaders load the identity and allowlist, and build the configured own relay when present. `from_config` accepts a validated config with a fixed `target`; it refuses `network.own_relay` as `SdkError::Config` with `NotApplicable`. Use `from_config_with_relay` to supply an explicit `RelayService`; it also supports custom relay services for composed configs without `own_relay`. A supplied relay requires a network and is checked against the Server identity and allowed keys. Both config constructors attach the process budget through the SDK entry, which runs the ONE transaction that also serves the builder (see [Program-wide stream budget](#program-wide-stream-budget)): they accept configured `program_threads` as the `ProgramTotals.threads` total (minimum four, equal totals share, conflicts fail, and a new total after first role start is refused), reconcile `program_streams`, register the identity at file `weight` (default 1), and apply the slowdown pair. CLI configurations use the same declaration validation and budget transaction in legacy and unified Server commands, in direct and composed shapes. The public attachment hook and `ServerRole::new` also accept configured `program_threads`. |
| `Server::run(shutdown)` | A start-paused Server is refused with `SdkError::Setup` before any bind (`run` has no handle to resume it). Without a sink, serves on the caller's runtime when no `ProgramTotals.threads` total is installed (no SDK runtime or thread starts; the caller's runtime is never resized). With one installed, it fails typed with `BudgetError::SinkFreeRunThreadsInstalled` — its Display names `program_threads` — BEFORE anything starts: a sink-free run and the fixed shared-generation sizing are mutually exclusive, so use `Server::start` or configure `log_sink`/`with_log_sink` instead. A sink-free run still claims the generation-start slot, so a NEW thread total afterwards fails with `BudgetError::ProgramThreadsAfterStart`. With `log_sink`/`with_log_sink`, serves through the same shared generation as `Server::start`, awaits startup before polling, then selects caller shutdown against role completion, and joins shutdown on request; dropping the run future is not clean shutdown. |
| `Server::start()` | Runs the Server through the shared generation (one supervisor, one host thread, one shared runtime; no dedicated per-role thread) and returns a `Send` `RunningServer` once it is up: `key()`, `local_addr()` (the native socket; a wildcard IP means all interfaces), `request_stop()`, `shutdown().await`, `wait().await`. `wait()` is cancel-safe to resume: dropping it keeps the outcome and the joined shutdown, and a later `wait()` returns the original outcome exactly once (`Closed` afterwards). `shutdown().await` consumes the handle, so a cancelled `shutdown` cannot resume; prefer `request_stop()` (synchronous, idempotent) followed by `wait()`. |
| `Handler` | Implemented for `Fn(PeerKey, ServiceStream) -> Fut` where the closure is `Send + Sync + 'static` and `Fut: Future<Output = ()> + Send + 'static`; called once per admitted stream with the authenticated client key; at most 16 per client session; a panic ends that stream only. |
| `ServerControl` | The cloneable handle of a running Server (`RunningServer::control()`, `Peer::server_control()`): state, events, `pause`, `resume`, `request_stop`, the live allowed keys and the rotation offers. See [Server control](#server-control). |
| `AddressRegistry` | The Servers of one program, one per key, under one budget. It listens only. See [Several addresses in one program](#several-addresses-in-one-program). |
| `Rotator` / `RotationHost` / `JournalSeal` | Moves chosen contacts of an address to new keys from a journal file, plain or sealed by the program. See [the rotation driver](#the-rotation-driver-rotator). |
| `ProgramBudget` | Program-wide totals of streams and threads, shared by key weights. See [Program-wide stream budget](#program-wide-stream-budget). |
| `Peer::start(server)` / `Peer::start_with_limit(server, destinations)` / `Peer` | Starts the supplied `Server` through the shared generation and keeps its identity privately (the second form sets the [destination limit](#bounds)); returns a `Peer` with `key()`, `local_addr()` (same meaning and `Option<SocketAddr>` shape as `RunningServer::local_addr`), `server_control()`, `resolve(&self, PeerKey) -> Result<Vec<PeerTarget>, SdkError>`, `connect(&self, PeerTarget) -> Result<OpenedStream, SdkError>` (use the returned stream directly), `watch_path(&self, PeerKey)` (see [Messenger](#messenger-peer)), `forget(&self, PeerKey)`, `ask_rotation(&self, PeerTarget)` and `accept_rotation(&self, &VerifiedRotation, old, target)` (see [Rotating the contacts of an address](#rotating-the-contacts-of-an-address)), synchronous idempotent `request_stop(&self)`, observing `wait(&mut self)` (does not stop), and consuming `shutdown().await` (requests stop and joins). It dials and listens: how it opens, fails and stops is in [Messenger](#messenger-peer). |
| `PeerTarget` | One destination: `PeerTarget::direct(PeerKey, SocketAddr)` or `From<(PeerKey, SocketAddr)>` (a Direct target with a stored address), or `PeerTarget::by_key(PeerKey)` (a key-only target accepted only by a composed Peer), with `key()` and `address() -> Option<SocketAddr>` (`None` for a key-only target). The same key reuses the existing lane; the first registered target wins. |
| `PeerError` | The one typed carrier for Peer outcomes: `PeerError::LimitReached { limit }`, `PeerError::NotComposed` (a Direct Peer has no Mainline lookup), `PeerError::NotFound` (the key has no published address record), `PeerError::LookupFailed` (the lookup ended without an answer) and `PeerError::PeerDown` (a Direct destination could not be reached; Display `the destination peer could not be reached`; when: [Messenger](#messenger-peer)). The destination limit is produced before a destination Client is built or started. |
| `SdkError::Peer(PeerError)` | The facade variant that carries a `PeerError`, so a Peer precondition refusal or a Direct destination that went away is told apart from a failed open. Its Display is `peer: ...`, and the typed error is available as `source()`. |
| `MAX_PEERS` / `HARD_PEER_LIMIT` | The destination limit of a `Peer`: `MAX_PEERS = 16` is what `Peer::start` uses, and `Peer::start_with_limit(server, destinations)` takes `1..=HARD_PEER_LIMIT` (32). A value outside that range is `SdkError::Setup` before anything is bound or leased. The chosen value is the `limit` reported by `PeerError::LimitReached { limit }`. Key-only destinations take session slots of the Peer's Server, a pool of 32 shared with inbound sessions, so a high limit can leave no slot for inbound clients. |
| `Client::builder(identity, server)` | `server_address` (required for `Network::Direct`), `network`, `fallback`, `listen` (the only way a built Client opens a local port; any local process that reaches it uses the Client's identity), `address_key_file`, `address_key` (in-memory; see below), and `log_sink(impl LogSink)`; `build()` validates like a config file (a Direct builder rejects a missing server address at build, whereas parsed config text can retain no address until start; an in-memory `address_key` is not subject to the file-path Direct-mode rejection). `Client::from_config_file(path)`, `from_config_file_with_password(path, password)`, `from_config(config, identity)` and `with_log_sink(impl LogSink)` are also available. |
| `Client::start()` / `RunningClient` | `start()` returns a running handle; `connect().await -> Result<ServiceStream, SdkError>` and `connect_with_path().await -> Result<OpenedStream, SdkError>` are methods on `RunningClient` (the latter additionally reports which payload path opened that stream (`StreamPath`), resolving only after the Server acknowledges setup); `local_addr()` (the loopback listener: `Some` only when `ClientConfig::listen()` is `Some`, including the default address supplied by file parsing; `None` otherwise, in both shapes, and then no local port is open); `request_stop(&self)`, `shutdown`, `wait`. Calling `request_stop()` through an `Arc<RunningClient>` wakes a pending `connect()` waiting for a path with `SdkError::Closed`. Join the sharing tasks and recover the handle with `Arc::try_unwrap` before calling `wait(&mut self)`. `wait()` is cancel-safe to resume: the outcome is returned exactly once (`Closed` afterwards), after the role is joined through the shared generation. `shutdown().await` consumes the handle, so a cancelled `shutdown` cannot resume; prefer `request_stop()` followed by `wait()`. After such a joined stop, a further `connect()` on the retained handle returns `Closed`, or `AccessDenied` when the Server refused this key. `connect()` and `connect_with_path()` never use the listener: in both shapes the role opens the stream itself and they resolve after the Server acknowledged it. `status()` watches `ClientStatus::Running { path }` and `Ended`; a Direct Client ends on unexpected session loss, but after its own `close()` it stays running with `path: None` and redials on the next open. A composed Client reports route changes without another open (`path: None` while searching). Copy the status and drop the guard from `borrow`, `borrow_and_update` or `wait_for` before any `.await` or blocking work. A held guard can block publication and stall other roles on the shared host. A composed `start()` does not wait for a path, so an open waits for one; give it a timeout. |
| `Network` | `Direct` (one QUIC socket, no discovery), `Public` (the defaults `init` writes) or `Custom(NetworkSpec)`, built with `NetworkSpec::new(bootstrap, ygg_peers)` and `.with_relay(peer_id, address)`, or `NetworkSpec::default()` with its public fields set. `bootstrap_dns` selects `auto`, `verified` or `system`; omitted means `auto`. `pkarr_relays` selects up to four public PKARR relay base URLs; omitted means none. A Client accepts the shared setting but ignores it at runtime. `ygg_listen` and `ygg_listen_keys` configure Server-only inbound Yggdrasil listening; an empty/omitted `ygg_peers` list is valid only when `ygg_listen` is non-empty. With `ygg_listen_keys` the listener admits exactly those keys until the Server stops. Without it the listener follows the contact list of the running Server: an added key is admitted at once, a removed or refused key is refused at once and its link ends about a second later, or, when `SessionClose::KeepLive` kept a session of the key, a second after that session has ended. Server allowlist keys accept uppercase or lowercase hex. A failed bind is reported once and is not retried until restart; outbound peer retries are unchanged. When it also dials peers, the node forwards for the public mesh. `ygg_advertise` (`NetworkSpec.ygg_advertise`) accepts 0 to 2 numeric public TCP/TLS listener URIs on a Server and only with `ygg_listen`; they use the same signed address record, so `Plain` exposes them to anyone and `Encrypted` only to openers. With `Off`, listening remains enabled but no listener entry leaves the Server, even in a sealed record or relay copy. A pinned Client on standby reconciles advertised peers beside configured peers; this adds no share-code handling, mapping or persistence. Both types are `#[non_exhaustive]`. |
| `ServiceStream` | One bidirectional byte stream. `shutdown()` finishes the sending side. Dropping an unfinished QUIC stream resets it. A composed Client open uses a bounded in-memory duplex stream pumped to QUIC, not a local TCP socket. `ServiceStream::pair(buffer)` creates two connected in-memory ends without networking; each direction buffers `buffer` bytes (minimum one) before writes wait for reads. |
| `SdkError` | `#[non_exhaustive]`. A refusal of this key is `SdkError::AccessDenied`, from the Server, Client, `Peer` and lanes alike. Otherwise it wraps the config, identity, allowlist, startup, network, stream and local I/O errors (`From` for each); forwarding failures wrap as `SdkError::Forward(ForwardError)`, including `LimitReached` for the peer's stream-budget refusal (see the `shaar::network` wire protocol below). `SdkError::Rotation(RotationFailure)` is a rotation that was not offered or accepted (see [Rotating the contacts of an address](#rotating-the-contacts-of-an-address)). `SdkError::Peer(PeerError)` carries the messenger preconditions, lookup outcomes and Direct peer-down (the destination limit reached, a Direct Peer asked to resolve or given a key-only target, a key with no record, a lookup without an answer, `PeerDown` for a Direct destination that went away). `SdkError::Address(AddressError)` reports a live Server key lease conflict or a composed Yggdrasil key-in-use conflict (below), and `SdkError::Budget(BudgetError)` a [program budget](#program-wide-stream-budget) that could not be installed, registered or activated. Plus `Setup(&'static str)` for builder misuse and `Closed`; `RolePanicked` is returned by `wait()` when the role panicked; the Server or Client has then been closed, and its remaining handles answer closed. Display names fields and stages only; exceptions: identity I/O errors forward the OS error's text, which may include a path, and `SdkError::Io` retains its `std::io::Error` as `source()`. `may_pass()` says whether the same call may succeed later although the program changes nothing: `true` for a condition that ends by itself or by an act of the other side (a deadline, a busy key, a peer that is down), `false` for a wrong setting, input or key file. The SDK repeats nothing by itself; the command-line programs repeat only a start whose bootstrap names did not resolve. |

For a local handler test, `let (client, service) = ServiceStream::pair(4096);` gives you both ends without a role or a socket. Pass `service` to the handler and drive `client` concurrently so a full buffer cannot stall the exchange.

**A denied composed Client is final.** A composed Client that the Server denies (its key removed, refused or moved, or the Server paused) ends with `SdkError::AccessDenied`, and open requests that wait for a route or come later answer the same. It does not dial again, even after the key is allowed again or the Server resumes: start a new Client. A denial of another dial does not end a live session: the Client ends once no session is left to it.

`Server`, `RunningServer` and `Peer` expose the identity as `key()`. The running handles expose `local_addr()` for the bound socket. `PeerTarget::address()` is the optional destination socket, not a key.

**One live Server per key (process-wide lease).** `Server::start`, `Server::run` and `Peer::start` (both Direct and composed shapes) take a process-wide lease on the Server's `PeerKey` before any bind, generation claim or budget activation; a second live Server with the same key in the same process is refused with `SdkError::Address(AddressError::KeyInUse)` (the message carries no key text). A composed role also holds its key on Yggdrasil, once per process: a second composed Client with the key, or a composed Client beside a composed Server with the key, is refused with the same `KeyInUse`. To serve and to dial with one key in the composed shape, use a `Peer`. The lease is released when the Server's resources are gone: after its joined close and before `wait()`/`shutdown()` returns, so a same-key restart starts directly without a retry loop (the `Stopped` status comes a moment earlier and is not that barrier); a failed start, a dropped start future or handle, and a panicked role release it too. A dropped `run` future without a log sink releases it at once, while its resources may still be closing. A Direct Client holds no key: two of them, or one and a Server, may share it. The lease does not cover other processes, other devices holding the same seed, or crate-internal roles that bypass the facade.

**What `config()` of a built Server or Client reports.** The builders put their typed values through the same constructors and rules as a configuration file, without writing or parsing a text, and `config()` reports only what was set. `ServerConfig::forward_target()` is `None` for a handler and `Some` for a forwarding target. `identity_key_file()` and `allowlist_file()` are `None` for in-memory inputs. `ClientConfig::listen() -> Option<SocketAddr>` is `None` unless the builder requested a listener. File parsing supplies `Some` even when the field is omitted. `Client::from_config` preserves that option, including `None` on a cloned builder config. `budget`, `slow` and `program_totals` appear as `weight`, `soft_streams`, `slow_bytes_per_second`, `program_streams` and `program_threads`. Paths need not be UTF-8. `Server::from_config` requires a fixed forwarding target and immediately returns a `target` (`MissingRequired`) error if absent. Use the builder for a handler.

### Several addresses in one program
`AddressRegistry` holds the Servers of one program, each under its own key and all under one
`ProgramBudget`. The application names each address with an `AddressId` of its choice. Pause,
resume, live keys, status and events are the methods of the `ServerControl` of an address.

```rust,ignore
let registry = AddressRegistry::new(ProgramBudget::install(ProgramTotals::new(None))?);
registry.start(AddressId::new(1), Server::builder(friends).allow(a).handler(h1), weight).await?;
registry.start(AddressId::new(2), Server::builder(work).allow(b).handler(h2), weight).await?;
if let Some(control) = registry.control(AddressId::new(1)) {
    control.pause().await?;                               // address 2 is not affected
}
registry.stop_and_wait(AddressId::new(2)).await?;         // key and budget share are free
let failures = registry.shutdown().await;                 // stops the rest, starts nothing more
```

`start` refuses before anything is built or bound, in this order: `AddressError::RegistryClosed`,
`IdInUse`, `LiveLimit` (8 live addresses, or up to 32 with `with_live_limit`), `KeyInUse`. A
paused address counts as live and keeps its budget share; an address that ended by itself stays
listed as `Stopped` until `stop_and_wait` takes it away or a new `start` reuses its id (at most
32 ended entries are kept, the lowest ids go first). An address stopped while it starts is ended
by its own `start` call, which returns `Stopped`; `stop_and_wait` and `shutdown` do not wait for
such a call, so await it too before the program ends.

A registry only listens: no method of it gives a `Peer`. A program whose addresses also dial keeps
one `Peer` for each address and its own table of them.

The addresses have independent keys, sockets and records, but one program does not hide that
they belong together: they share the public IP address of the device, and records published or
sessions closed at the same moment can be linked by an observer or by a contact that knows both.
The resource use of many live addresses that join the DHT and Yggdrasil has not been measured.

### Router mapping

`ServerBuilder::router_mapping()` makes a Server with a network ask the home router (the gateway
the system names) to forward the UDP port of its native endpoint, by PCP, NAT-PMP, then UPnP, with
the same keeper as the command line. It is off unless called, on every builder: a program that
builds another Server (a new address of a `Rotator`, an `AddressRegistry` start) calls it again.
A Server from a configuration file has no mapping, the SDK does not read `SHAAR_ROUTER_MAPPING`,
and `build` refuses the call with `SdkError::Setup` for `Network::Direct`.

The mapping is requested when the Server starts (a `start_paused` one too), renewed while it runs
and deleted by the joined shutdown (`shutdown`, `wait` after `request_stop`). Dropping the handle,
or a sink-free `run` future, only signals the stop: a program that exits right afterwards deletes
nothing, so call `shutdown().await` before exit. Deletion is best-effort: after a killed process the
mapping lasts until its lease ends, a router that grants only permanent UPnP mappings may keep it,
and a stop while the first request is in flight does not delete what the router may already have
granted. The `LogSink` gets
`shaar: router mapping outcome=granted protocol=<pcp|nat-pmp|upnp> lifetime_s=<N>` or
`shaar: router mapping outcome=unavailable reason=<...>`, one line per change of outcome, without
an address or a port. A failed mapping does not stop the start; a loopback endpoint is not mapped.

If the router grants a private or shared (carrier-grade) address, another NAT is in front of it.
The Server then also tries to map through it, as the command line does: a few TTL-limited probes
toward a root name server find the next gateway (`shaar: chain ...` lines). A process makes at
most four such walks, one at a time, across all its Servers and restarts; a Server that is refused
one (`shaar: chain trace outcome=refused reason=in-flight|cap-reached`) maps only its home router.

What it does with `publish_address`:

- `Off` (the default): the mapping adds neither the granted external port nor
  an external address to the direct snapshot, so a client that only resolves the key learns nothing from the mapping.
  An admitted peer still learns the public address in the signaling exchange, with the local port:
  a router that granted that same port and whose external address is the observed one is reached
  there. Otherwise the forward helps only a peer that learns the address and port some other way.
- `Plain` or `Encrypted`: the public entry of the record (the DHT-voted public IP with the local
  port) takes the granted external port when the two differ. When the second-NAT mapping succeeds
  with a public address, the outer router's granted address and port are published in place of
  that voted entry.

The mapping changes no admission rule: the allow list applies as before.

### Relay service

Opt a composed Server into serving a libp2p relay by adding
`.relay(RelayService::new(relay_identity, relay_bind_addr).keys(peer_keys).limits(relay_limits))`
to its builder. The relay identity must be distinct from both the Server identity and the
selected `peer_keys`. By default, the relay follows the contact list of the running Server: an
added key is served at once, and a removed or refused key loses its connection with its reservation
and its circuits. `.keys(peer_keys)` serves exactly the selected keys instead, until the Server stops. Change single limits with the `with_*` setters of `RelayLimits::default()`; the values are checked at the start of the Server. Relay is opt-in: a bind failure is logged once while the Server keeps serving.
A listener accept error is nonfatal and the relay continues serving. If the listener ends after
startup, the SDK logs `shaar-server: relay listener outcome=ended`; the main Server keeps serving,
but the relay is terminal and is not restarted. An ordinary shutdown logs nothing. For a configured relay, `RunningServer::relay()`
returns `None` once its listener has ended; `Peer::relay()` is the same. `ServerControl::node()` watches the
states of the relay and of the Yggdrasil listener (`NodeStatus`): `Off`, `Listening`, `BindFailed` or `Ended`. While present, `RelayStatus` exposes the public relay
`id: String` (used for `network.signaling.relay`) and `address: SocketAddr`. Relay shutdown is
joined with the Server. This does not add publication or router mapping. The own relay is supported
by both the SDK and CLI.

### Framing messages

`Framed` is an optional application-level helper that turns any
`AsyncRead + AsyncWrite + Unpin` byte stream (a `ServiceStream`, including an
`OpenedStream`'s stream, or any other stream) into whole messages. It is not a
product wire protocol: `shaar/tcp/2` is unchanged and nothing in the SDK uses
it, so both ends must opt in. Each message is a 4-byte big-endian unsigned
length followed by that many bytes; an empty message is legal. The default
maximum is `DEFAULT_MAX_FRAME` (1 MiB); `Framed::with_max(stream, max)` changes
it and clamps `max` above `u32::MAX` to `u32::MAX`. `send` refuses a message
longer than the maximum with `FrameError::TooLarge` before writing any byte;
`recv_into` refuses an oversize length with `FrameError::TooLarge` before
allocating or reading any body byte and leaves the stream unusable for further
reads. `send` flushes after a whole frame; a failed or cancelled `send` may
leave a partial frame and further sends fail with `FrameError::Io`
(`BrokenPipe`). `recv_into` is cancel-safe (a cancelled call keeps partially
read header and body bytes), returns `Ok(false)` at a clean end of stream on a
frame boundary, `FrameError::Truncated` inside a header or body, and carries
stream failures as `FrameError::Io`. The caller reuses its `Vec` across
messages.

A session whose traffic flows both ways must read while it writes: a peer
that keeps sending frames after the other side stopped reading fills the
stream window, and then both sides wait for each other forever. Split the
directions with `Framed::split` into a `FrameReader` (needs only
`AsyncRead + Unpin`) and a `FrameWriter` (needs only `AsyncWrite + Unpin`);
a partially received frame, a remembered oversize refusal and a broken send
direction move with their half, and two streams that are already split can
be wrapped directly with `FrameReader::new` and `FrameWriter::new`. Run one
task per half, or one `select!` loop: `recv_into` is cancel-safe;
`FrameWriter::start_send` accepts the next message without waiting and
reports `SendStart::Accepted` or `SendStart::Busy` (a busy message was not
taken and is still the caller's), and `FrameWriter::finish_send` is
cancel-safe, resuming the accepted message at the exact byte after any
cancellation, so the loop keeps reading while a write waits. With nothing
pending `finish_send` returns at once: guard its `select!` branch with
`if writer.is_sending()`, otherwise the loop spins.

```rust
use shaar::identity::Identity;
use shaar::{AllowList, Framed, PeerKey, Server, ServiceStream};
use tokio::io::AsyncWriteExt;

let server = Server::builder(Identity::generate())
    .allow(AllowList::new([client_key])?)
    .bind("127.0.0.1:0".parse().unwrap())
    .handler(|peer: PeerKey, stream: ServiceStream| async move {
        let mut framed = Framed::new(stream);
        let mut message = Vec::new();
        while let Ok(true) = framed.recv_into(&mut message).await {
            if framed.send(&message).await.is_err() {
                return;
            }
        }
        // A stream dropped without a shutdown is reset.
        let _ = framed.into_inner().shutdown().await;
    })
    .build()?
    .start()
    .await?;
```

### Share codes

A public key can be carried as text and as a QR code: `shaar-` followed by
Bitcoin-alphabet base58 of a 38-byte payload. Byte 0 is the share format
version `1`, byte 1 is kind `3` (a public address share), bytes 2..34 are the
32-byte Ed25519 public key and bytes 34..38 are the first four bytes of
`SHA-256(b"shaar-share-checksum/1" || payload[0..34])`. The prefix is
mandatory and case-sensitive; surrounding whitespace is trimmed on import and
the text is not otherwise normalized.

```rust
let code = key.to_share_code();
let imported = PeerKey::from_share_code(&code)?;
```

`PeerKey::from_str` (`FromStr`, or `text.parse::<PeerKey>()`) accepts a `shaar-` share code as well as a hex key. Use `from_share_code` for share-only input and detailed errors. Allowlist files still require hex.

The code carries only the public key: no private key, seed, address, name or
token. Decoding refuses, with its own `ShareCodeError` variant, a missing or
wrong-case prefix, invalid base58, the wrong payload length, an unknown
version, the wrong kind, a checksum mismatch and bytes that are not a valid
Ed25519 public key; errors never echo the input. A secret key text is refused
without echo: without the prefix it is missing one, and with it its version
is unsupported. For a QR code, encode the complete `shaar-...`
string byte-for-byte in byte mode.

### Signatures and key rotation

`Identity::sign(domain, message) -> Signature` signs with the identity seed without exposing it;
`PeerKey::verify(domain, message, &signature) -> bool` verifies. The domains are `Domain::Control`,
`Domain::Rotation`, `Domain::ShareCard` and `Domain::SessionProof`. The signed bytes are one length
byte, a fixed ASCII tag per domain (for example `shaar/sign/rotation/1`) and the message, so a
signature made under one domain never verifies under another. Verification uses strict Ed25519
verification. ``Signature::as_bytes`` and ``Signature::from_bytes`` expose the 64 raw bytes.

`Identity::rotate_to(&new, &audience, rotation_id, issued_at, not_after) -> Result<KeyRotationProof,
RotationError>` creates a proof that the old key authorises `new` for one contact, `audience`, until
`not_after` (Unix seconds, inclusive). `KeyRotationProof::verify(now, &trusted_old, &me)` checks the
signature, that the signer is `trusted_old`, the key the receiver already trusts for this contact
(`RotationError::WrongOld` otherwise: the proof's own `old` field proves nothing by itself, because
any key can sign a well-formed proof), that the proof is addressed to `me`
(`RotationError::WrongAudience` otherwise), an allowance of
300 seconds of future clock skew, and that `now <= not_after` (`Expired` after it). Creation refuses
`new` or `audience` equal to the old key or to each other (`SameKey`) and a validity window that is
empty, inverted or longer than 30 days (`Invalid`; exactly 30 days is accepted). The SDK never reads
the clock: `now` is the caller's clock. The proof states only that the old key authorised the new
key for its audience until `not_after`; checking that the new key is live is the application's
separate job. The fixed wire form is 192 bytes (`to_bytes`, `from_bytes`); `from_bytes` validates
the length and the three keys and does not verify the signature or the audience, so the receiver
calls `verify`. `RotationError` carries no key material.

### Rotation planner

`plan_rotation(&RotationRequest) -> Result<RotationPlan, PlanError>` is a pure
function that only plans: it creates no key, contacts nobody and stops nothing.
The request borrows the source `PeerKey`, the source's `contacts` (`Contact {
key, state }` with `ContactState::Active`, `Redirecting`, `Moved` or
`Retired`), the non-empty `chosen` subset, a `Grouping` (`OneNewKey`,
`PerContact`, or `Partition` of disjoint groups covering the choice) and one
`RotationTarget` per group (`Key(PeerKey)` or `Fresh`, a key the executor will
generate). `RotationBounds::DEFAULT` allows 64 chosen contacts and 32 groups;
`RotationBounds::HARD` allows 256 chosen contacts and 32 groups. Each group is
a new live address, and the planner does not know how many the application can
serve: through one [`AddressRegistry`](#several-addresses-in-one-program), which
holds 8 live addresses by default and at most 32, the source included, a key
per contact serves at most 7 contacts by default and 31 at the highest limit. The
planner checks, in order, the bounds, the contact list (no repeated key and
never the source), the non-empty choice, the contact bound, the choice (known,
distinct and `Active` contacts), the group bound, the partition, the target
count and the targets (never the source, a contact key or another group's
key). `RotationPlan` exposes `source()`, `groups()` (`RotationGroup::target()`
and `contacts()`, in the order of `chosen`) and `target_of(&contact)`.
`PlanError` carries positions, never key material.

### Server control

A running Server exposes an observable, cloneable lifecycle handle:
`RunningServer::control()` and `Peer::server_control()` return a `ServerControl`
(`Clone + Send + Sync + 'static`, `Debug`). Its state is `ServingState`:
`Starting` (the initial state, before ready), `Serving` (the Server announced
ready, so `Server::start` is about to return), `Paused` (admission of new
sessions is closed and the record is withdrawn; every live session keeps
running), `Stopping` (a stop was requested) and `Stopped` (the role ended, by a
stop, by its own end or by an error). `Serving` and `Paused` move back and
forth with `pause` and `resume`; each transition publishes one event; `Stopped`
is final and later calls change nothing.

- `state()` is synchronous and never blocks; it is authoritative.
- `status()` returns a `tokio::sync::watch::Receiver<ServingState>`; a new
  receiver sees the current value immediately.
- `events()` returns a bounded `tokio::sync::broadcast::Receiver<ServerEvent>`
  (capacity 16, no replay). Match `ServerEvent::State(ServingState)` and
  `ServerEvent::Publication(PublicationOutcome)` with wildcard arms for future
  variants. Composed Servers report `Published` for a successful nonempty
  address list. An empty list writes no record and emits no success event;
  a resume with no newer list waiting returns `Publication(NoAddress)`.
  Non-clock failures emit `Failing { retry_step }`. Maintenance reports zero
  on its first attempt and increments the step on consecutive retries.
  Independent periodic refreshes always report step zero on non-clock failure
  and do not advance maintenance backoff. Each successful refresh emits
  `Published`, including recovery after a failure. Servers report `ClockFault`
  once per faulted owner and `Replaced`
  when a successor is adopted, not when it publishes. These events do not
  change serving state. Direct Servers emit only state changes. After
  `RecvError::Lagged`, `state()` recovers lifecycle state, not lost outcomes.
- `pause().await` closes admission of NEW sessions and withdraws the published
  record while every already admitted session keeps running; a repeat in
  `Paused` still waits for the withdraw, so a failed withdraw is retried.
  `resume().await` reopens admission at once and republishes a fresh newer
  record. A Direct Server has no publication, so both only change the state and
  the admission gate. Both are cancel-safe: the state and gate commit before
  the first `.await`, and once its command is queued the maintenance task owns
  the withdraw or republish, so dropping the future does not cancel it; if the
  future is dropped before the command is queued (the bounded command queue is
  full), the state and gate stay committed and a repeated `pause` or `resume`
  repeats the publication request. A repeated `resume` on a `Serving` Server is
  `Ok` only when its record is published: it waits for a publication that runs
  or waits, tries a failed one again at once, and answers without a publication
  only after a successful one. A Server with no address to publish gets no
  record, and `resume` then fails with `NoAddress`. `resume` does not see the
  later refreshes of a published record: it still answers `Ok` after one
  failed. The error of both calls is
  `ControlError` (`Closed` after a stop, `Superseded` when a later pause
  overtook a resume, `State(ServingState)` while still `Starting`, and
  `Publication(PublicationFailure)` with `Closed`, `Timeout`, `Failed` or
  `NoAddress`) and never carries internals.
- `pause` also holds the Server, one that was `Paused` already (a
  start-paused one) included, and `resume` lifts the hold. The publish gate of a
  [`Rotator`](#the-rotation-driver-rotator) opens a Server that was only started paused and
  never a held one.
- `request_stop()` is synchronous and idempotent and has the same effect as
  `RunningServer::request_stop`, callable from any clone without `&mut`.

A running Server also exposes its live allowed-key table: the same table every
inbound check reads (the native endpoint, the Yggdrasil endpoint, the hit
endpoint and the Server ingress share one handle). Three synchronous calls
change it (`cancel-safe: N/A` — each change commits before the call returns),
and all three work while the Server is `Paused`:

- `allow_key(key) -> Result<(), AccessError>` admits a key within the live
  table's capacity. A key already present (Active or Refused) returns `Ok` and
  does **not** reopen a refused key: only `set_access(key, KeyAccess::Active)`
  does.
- `remove_key(key, SessionClose) -> Result<(), AccessError>` removes the key,
  idempotently (removing an absent key is `Ok`). `SessionClose::CloseLive`
  closes every live session of that key at once with the same access-denied
  close code and empty reason an unknown key gets; `SessionClose::KeepLive`
  leaves the live sessions running and only refuses new ones; a later call with
  `CloseLive` for the same key still closes them. A rotation advance that runs
  while a contact is removed from a running target does not bring it back: its
  group fails with `GroupFailure::Refused`. A later advance, or a new Server
  built from the start list, admits the contact again while the journal still
  offers it: to keep a contact out of a rotation, cancel or cut it there.
- `set_access(key, KeyAccess::Active | KeyAccess::Refused) -> Result<(), AccessError>`
  flips the state of a key the table holds (`UnknownKey` when absent).
  `KeyAccess::Refused` keeps the live sessions of the key running: the hard cut
  is `remove_key(key, SessionClose::CloseLive)`.

`AccessError` is `#[non_exhaustive]` (`Copy`, `Display`, `Error`, no key
material): `Closed` after `Stopping` or `Stopped` (a stopped Server refuses all
three changes), `KeyLimit { limit }` when the table is full, `OwnKey` for the
Server's own key, `Reserved` for the pinned relay's peer identity of a composed
Server, and `UnknownKey` from `set_access` on an absent key. `KeyAccess` and
`SessionClose` are `#[non_exhaustive]` too; match them with a wildcard arm.
`AccessError`, `KeyAccess` and `SessionClose` are root re-exports of the crate.

- `refusal_observer()` returns the bounded observer of the same live table
  (#963.2): an authenticated data peer key the admission lookup finds absent
  is recorded with a local millisecond timestamp. An unbound hit, an explicit
  refusal (`KeyAccess::Refused`), a control-only attempt or a source mismatch
  is never recorded. Every call takes the live table's write lock and returns
  a `RefusalReceiver` over the same log, which queues the first 32 distinct
  keys: any attempt while the log is busy counts in the receivers' shared
  `RefusalReceiver::overflow_count()`, even a duplicate of a queued key;
  otherwise a duplicate keeps the queued record's first timestamp, and a new
  key while the log is full counts instead; `take()` drains the queued
  records oldest first without resetting that count. A record
  (`UnlistedRefusal`, `#[non_exhaustive]`, `shaar::network` re-export) names
  the authenticated handshake key and the local time of the denial, not a
  guaranteed caller identity. The call is synchronous and works while the
  Server is `Paused`; it never touches admission, and a restart starts an
  empty log.

A removed or refused contact sees exactly what an unknown key sees on every
path: the same access-denied close code (`1`) with an empty reason and no new
wire message, ALPN or close code. Its Client gets a typed access-denied error:
`SdkError::AccessDenied` at the facade, both for a refused dial and for a session
that a removal closed (the lower layers answer `NetworkError::AccessDenied` or
`ForwardError::AccessDenied`). `CloseLive` ends
the transport: a handler
that is still running sees its streams fail, but application code that touches
no stream is not interrupted. The
session registry sits under the same lock as the live table: a session
registers only while its key is `Active` at that moment, so whoever takes the
lock second between a registration and a removal decides, and a session parked
in a hit resume is re-admitted through the same registration.

A restart starts from the builder's list (`Server::builder(..).allow(..)` or
the configuration file), so the application stores its own contact list and
re-applies its changes after every start.

Two limits are deliberate: (a) on a Server with a network, a key without a
[fallback place](#fallback-places) is served over native QUIC and the control
channel only (but see the keys a `Peer` dials, there), and on a Server with a
pinned relay a key added at run time gets no relay carrier until a restart; (b)
a removed key loses its sessions at once with `CloseLive` and gets no new one,
but with a pinned relay what was built for it at the start (carrier entry, punch
worker) lives until the Server stops and [admits it to
nothing](#removal-at-once), though its relay carrier link still comes up.

#### Fallback places

A Server with a network allows up to 256 keys, as a Direct Server does, but it
serves hole punching, Yggdrasil standby and the relay-pinned signaling carrier
to at most **16** of them: the keys that hold a *place*. The places go to the
keys named with
`ServerBuilder::fallback_priority(keys)`, in the order given, then to the other
start keys in ascending public-key order; a contact restored as moved comes last,
also when named, and a refused key holds none. `build` refuses with
`SdkError::Setup` more than 16 names (a repeated name counts toward the 16 and
takes one place) and a name outside the allow list; a name that a `Rotator` has
cut from the list is skipped. A repeated call replaces the names. A Server built
from a configuration file has none. No remote peer can raise its own rank or rank
another key; the one change a peer causes is its own: a contact that accepts a
rotation offered to it ranks itself last, which counts at the next start.

On a relay-less Server with Yggdrasil, hole punching and the birthday trial
**follow the table** as it changes, and in `standby` so do the Yggdrasil payload
bindings, with or without a pinned relay. A key added
while the Server runs ranks last: it displaces nobody and gets them at once when
a place is free. A removed or refused key frees its place for the next key in
rank, and reopening a refused key puts it back at its rank. A contact that
accepts a rotation offered to it ranks last from then on. An Yggdrasil binding is
not taken from a key while a connection of it over Yggdrasil is live, also when
the key loses its place or is refused: it goes a second after the last one has
closed. With a pinned relay, the carrier and its punch channels are built
once, from the places at the start: a start key that held a place and is removed
and allowed again in the same run keeps those; a key added while the Server runs
gets none of them (the removed and added cases with a pinned relay ran in the full CI
run 51240710016 on both systems).

A key **without a place** connects over native QUIC only, so only when the
Server's address is reachable directly (a public address or a router mapping); the
control channel and rotation work there too. It is **not told so**: there is no
typed refusal, its punch or Yggdrasil dial is dropped and **ends in a timeout**.
Behind a NAT with no mapping it cannot connect at all. The one exception: while a
lane of this Server dials such a key [by key](#messenger-peer), its punch link and,
in `standby`, its Yggdrasil binding are held, so its punch offers are answered and
its standby session is accepted if the key is allowed. There are at most 16
bindings in all. What is alive is not cut: dialed keys and keys with a live
connection keep theirs, and a newly dialed key takes the binding of the last place
holder that has none, which gets it back when the lane ends. The displaced holder
is not told: its Yggdrasil dial meets silence and times out. With all 16 bindings
in use, a newly dialed key gets none and its lane stays native. A
[rotation request](#rotating-the-contacts-of-an-address) over the standby holds a
binding the same way for its own duration, whether or not the key is allowed, and
admits nothing through it.

A restart hands out the places again from the new start list and drops the live
sessions; the application decides when. A Server started with an empty list in
`standby` builds its Yggdrasil payload endpoint with no binding, so a key added
later still gets one, and punching on a relay-less Server. A change made while the
Server is still starting may reach one of these parts and not another; do not rely
on either outcome.

#### Removal at once

After `remove_key` or `set_access(key, KeyAccess::Refused)` has returned, the key
gets no punch or trial Answer, no new probe burst or trial (a queued one is
dropped as it would start) and no Yggdrasil probe reply. A relay-less Server also
drops the key's punch worker shortly after the call, which aborts its running
birthday trial and frees its place. A burst already running keeps probing to its
own bound, as does a trial on a Server with a pinned relay, and the session of a
trial hit is refused. In `standby` a session kept by
`KeepLive`, or running under a `Refused` key, goes on over Yggdrasil too: the
key's payload binding stays until its last connection has closed, and a new dial
over it is denied meanwhile. The binding then goes, after a second in which the
close frames leave, and the key's later dials meet silence. A datagram whose send was already under way when the call
was made may still leave. On a Server with a pinned relay the key's relay carrier
link still comes up, because the carrier admits the peers it was built with; every
handshake on that link is refused. Allowing the key again serves it again. On a
Server with a pinned relay, punching uses the channel built at the start, which a
key of the start that held a place keeps. Standby bindings, and punching on a
relay-less Server, go by the [places](#fallback-places) as they then stand, where
a removed key comes back ranked last. (The relay carrier link and the allowing
again on a pinned relay ran in the full CI run 51240710016 on both systems.)

The own Yggdrasil listener and the own relay of the Server, unless they were given
keys of their own, refuse the key from then on. The relay cuts the key's connection
at once. The listener ends its link after a second in which the close frames leave,
and while a session kept by `KeepLive`, or running under a `Refused` key, is open,
only after its end, because it can run over that link. A paused contact keeps both.

A paused Server looks to a client like an unknown or removed key: it refuses new
sessions with the same access-denied close code and adds no wire message, ALPN
or close code. The withdraw cancels in-flight PUTs, stops the refresh and hides
the local generation, but it does NOT delete records already replicated in the
DHT; they expire by their TTL. Stopping is still terminal, also from `Paused`.

`ServerBuilder::start_paused()` builds a Server whose first observable state is
`Paused`, never `Serving`: it binds its native endpoint and claims its identity
(`local_addr()` is `Some` and `key()` is the identity key), advertises
nothing (no PUT) and admits nothing until the first `resume`. `Server::run` has
no handle to resume with, so it refuses a start-paused Server with
`SdkError::Setup` before any bind. `RunningServer::control`, `request_stop`,
`shutdown`, `wait` and `Peer::start`, `Peer::server_control`,
`Peer::request_stop` all work from `Paused`.

#### Per-key session limit

A Server holds at most 8 live data sessions of one client key
(`shaar::network::MAX_SESSIONS_PER_KEY`), counted over every path (native,
Yggdrasil, hit and resumed sessions). This applies to a direct or composed SDK
Server and to the command-line Server, its direct-only mode included. It does
**not** apply to the public `Endpoint::accept` with `Session::serve`: an
application that serves sessions this way bounds them itself.

The limit is fixed and control connections do not count. It concerns session
places only: what one key holds there leaves the other keys their places, while
pending handshakes and connections that still drain have bounds of their own,
shared by all keys. A peer that is refused after its handshake counts among the
pending ones, with its source, until its connection is gone (3 s at most). A further session is refused and no older one is replaced:
it passes the handshake and is then closed at once, without the access-denied
code. A key that was removed with `CloseLive` and allowed again finds the
places of its closing sessions taken until they end. An SDK Server prints
`shaar: ingress rejected a session over the live-session limit of its key`; the
direct-only command-line Server prints `rejected/failed session: over the
live-session limit of its key` after its program name.

Everything that runs under one key shares these places. A composed `standby`
Client holds two (native and Yggdrasil) and for a moment three, the third being
a hit session that nothing has taken yet; a Direct Client holds one. So two
`standby` Clients or eight Direct Clients of one key fit. A `Peer` that
dials by key also holds two while its standby session outlives the return to
native.

A session that lost its network keeps its place until the Server ends it,
normally at its idle timeout (5 s for native and hit sessions, the transport
default of about 30 s for a Yggdrasil session). It can hold the place longer
while a signaling path of its connection still lives, or while all 16 of its
stream workers are busy, because the Server may then not see the end of the
connection until one of them finishes.

A refused Client sees a closed connection, not a denial. A Direct Client starts
and then ends with `NetworkError::Closed`. A Direct lane of a `Peer` reports
`PeerError::PeerDown` although the other side answered. A composed Client dials
again under its path policy; in `signal` mode repeated refusals spend its
native attempts and it ends with `StartupError::Exhausted`.

### Rotating the contacts of an address

A Server moves chosen contacts to another of the application's keys one by one. The Server
side is below, then the contact's side, then the `Rotator`, which drives the Server side from a
journal file. The application starts and publishes the Server of the target key itself.

- `ServerBuilder::rotation_confirm(hook)` installs the `RotationConfirm` hook, implemented for
  every `Fn(PeerKey, RotationOffer) -> impl Future<Output = bool>`. It records durably that the
  contact accepted. Without it nothing can be offered.
- `ServerControl::offer_rotation(contact, RotationOffer::new(rotation_id, target, window_end))`
  offers a move to an `Active` contact, also while `Paused`. `rotation_id` is not all zeros,
  `target` is neither the Server's nor the contact's key, and `window_end` (Unix seconds,
  exclusive) is after now and at most 30 days ahead. The same id and target again is `Ok` and
  takes the new window end; an exact repeat stays `Ok` after the window. Another offer replaces
  one that is not accepted.
- `ServerControl::withdraw_rotation(contact, rotation_id)` removes an offer that is not
  accepted, idempotently. `ServerControl::rotation(&contact)` reads
  `Option<(RotationOffer, RotationPhase)>`.

`RotationPhase` has two values. `Offered`: the data sessions of the contact go on and new ones
are admitted. The contact asks over the control channel and gets a `KeyRotationProof` made at
that moment for it alone, valid 5 minutes by default (`rotation_proof_validity`, from 1 second
to 1 hour) and, while `Offered`, never beyond `window_end`; other contacts get no proof. `Moved`: the contact
sent a valid signed acceptance and the hook returned `true`. New data sessions of the contact
on this key get the access-denied code, live ones may finish, the control channel stays, and a
repeated acceptance is answered again. A hook that returns `false`, panics or gives no result
within 3 s answers a refusal and leaves `Offered`; it runs again for the same offer and must be
idempotent. Its future can be dropped at any await, also after it wrote its record: a record is
the consent of the contact, and the move is done once `rotation` says `Moved` or the record is
restored as `Moved`. After `window_end` an offer that is not accepted gets no proof and no first
acceptance; nothing else changes. A `Moved` contact gets a proof at any time, with the normal
validity from now, so a contact whose answer was lost, or that restarted, learns its target
again. A stop during the hook drops it and confirms nothing.

`RotationOfferError` is `#[non_exhaustive]` and names no key: `Closed`, `NoConfirmation`,
`NotActive`, `Target`, `RotationId`, `Window`, `Confirming` (an acceptance is being confirmed:
retry) and `Accepted` (the contact already moved; an offer never moves it back).

The state lives in memory. After a restart, give each recorded rotation back with
`ServerBuilder::restore_rotation(contact, offer, phase)`; the contact must be in the allow
list. `remove_key` drops the rotation of the key, with either `SessionClose`, so removing and
adding a key again resets it (a `Rotator` puts its record back with `reapply`). `set_access(key, KeyAccess::Refused)` keeps it. A clock set
back does not fail a start: a restored offer whose window ends more than 30 days ahead is
shortened to 30 days, and the window of a `Moved` contact is not looked at.

The contact signs, under `Domain::Control`, the 113 bytes `0x02 || rotation_id || old key ||
target || contact key`.

**The contact's side** is two calls of a `Peer` (a `RunningClient` has none). The program
decides when to ask: the SDK does not poll, stores nothing and switches no contact by itself.

- `peer.ask_rotation(old).await -> Result<RotationNotice, SdkError>` asks the address whose key
  the program already trusts. `old` is a `PeerTarget`: `direct(key, address)`, or `by_key(key)`
  on a composed Peer. The answer is `NotOffered`, `WindowClosed` or `Offered(VerifiedRotation)`.
  An offer exists only after every check: the TLS peer is `old.key()`; the proof decodes, was
  issued by that key for this Peer's key and carries its signature; the rotation id is not all
  zeros; the target differs from both keys; the proof was issued at most 300 s ahead of this
  clock and is not past its `not_after` (that end has no tolerance); and it is valid for at most
  one hour. `VerifiedRotation` has no public constructor and reads `rotation_id()`, `old()`,
  `target()` and `not_after()`. A contact that already moved is offered its target again, also
  after the window.
- `peer.accept_rotation(&offer, old, target).await -> Result<(), SdkError>` first asks `target`
  over the control channel, with TLS pinned to the offered key, so no acceptance is sent when
  the target is not reached or does not admit this key; it opens no data session and reaches no
  handler of the target. Then it sends the signed acceptance to `old`. `Ok` means the old
  address answered that the contact moved; the program now uses the target. Declining needs no
  call.

What the program must do itself:

- Judge the target. The SDK cannot know whose key it is. Refuse, or ask the user about, a target
  that is another contact's key or one of the program's own addresses: otherwise messages meant
  for one contact reach another.
- Find the target. The proof carries its key only: a composed Peer dials it by key, a Direct program
  needs its address from somewhere else.
- Store `offer.target()` before `accept_rotation`, and try it if the old address later refuses
  data. The answer can be lost after the move was recorded, and `Refused` after a slow
  confirmation hook is not final: the hook may have written its record, and the Server then
  restores the move.
- Do not read the first step of `accept_rotation` as data admission. It shows that the target
  admits the contact to its control channel; the target may still have no free session slot, or
  still hold the contact as `Moved`. Before a move back to such an address, its application
  removes the contact's key there and allows it again.

`RotationFailure` (in `SdkError::Rotation`) is `#[non_exhaustive]` and names no key; each
variant means that no move was confirmed to this call, so keep the old key: `Proof(RotationError)`, `OtherKeys` (the offer was verified
for another own key, old key or target), `TargetUnreachable`, `TargetDenied`, `Stale` (replaced
or withdrawn: ask again), `Refused`, `WindowClosed` and `NoRotation`. A failure to reach the old
address is `SdkError::Network`, `Peer` or `Closed`. The acceptance may then have been recorded:
call `accept_rotation` again with the same offer; a recorded acceptance is answered again, also
after the window, without another run of the confirmation hook. The repeat needs the old address
to answer and, over the Yggdrasil standby below, to still hold a binding for this Peer.

Both calls use the routes of `connect` (a socket of their own for a Direct target, the live
Server's native stack for a key-only one), take no data session slot and leave lanes and their
streams alone. They never punch.

**Over the Yggdrasil standby.** Where the Server runs Yggdrasil in
`standby`, a key-only control request also goes over Yggdrasil once the native path has failed
or has had 10 s, so a key change goes through while direct is blocked. The native path, the
record lookup included, goes on as it would without a standby, and the first answer or denial
wins.

- The destination, the offered key included, **need not be allowed** first. The request holds
  an Yggdrasil binding of that key for itself alone and drops it when it ends. The binding
  admits nothing: no data is dialed to a key that is not allowed, and no session or control
  connection from it is accepted or reaches a handler. While it is held, a handshake of that
  key is refused before it takes a place among the pending ones, and the holder of the key
  learns that this Peer dialed it.
- A key that the own Server refuses (`KeyAccess::Refused`) gets no binding: the request stays
  native. A denial by the destination is final on either path.
- The answering Server must run `standby` and hold a binding for this Peer's key (a
  [fallback place](#fallback-places), or its own lane to this key); otherwise the standby
  times out.
- The request binding takes one of the 16 [bindings](#fallback-places): after the admitted
  lanes and the live connections, before the idle place holders, one of which it may displace
  until it ends. With all 16 in use, the request gets none and only the native path is left.
- Data does not follow: a lane still needs the destination allowed. If the answer to an
  acceptance is lost, calling `accept_rotation` again with the same offer learns the outcome
  only while both hold: the old address still answers, and over the standby it still has a
  binding for this Peer's key. A moved contact ranks last for a
  [fallback place](#fallback-places), so an old Server with more than 16 Active keys usually
  drops that binding once the control connection has closed, and the repeat over the standby
  times out. If the old address is gone, nothing can be fetched from the new key over the
  standby while it is not allowed.

A `signal` Server and a Direct target have no such fallback.

Bounds per destination: a key lookup 30 s, the request 20 s, a Direct socket 20 s to bind and
5 s to close. With a standby, Yggdrasil starts when the native path fails, or 10 s after the
request began, and ends 20 s after it began; a slow lookup, or one that waits for its turn, is
still used if Yggdrasil fails. The destination holds one control connection per contact, so
Yggdrasil may shut a native candidate out: candidates that met a capacity close beside it and
all failed are walked once more after it has failed, within another 20 s. When both fail, the
error is `PeerError::NotFound` or `LookupFailed` (a target of `accept_rotation`:
`RotationFailure::TargetUnreachable`) if the lookup gave no candidate and Yggdrasil did not
reach the destination; `SdkError::Closed` after a stop; else the error of the Yggdrasil path,
such as `NetworkError::Capacity` when this side had no binding to give. An `accept_rotation`
that answers any of these may have been recorded. With a standby the record lookup is part of
the request, so it holds one of the four request turns below while it runs.

A request is attempted up to four times, and again only after the Server's capacity close (it
holds one control connection per contact and four in all) or a connection that closed under it;
a connection refused before the handshake, a timeout and a denial are not attempted again. At
most four rotation requests of one `Peer` run at once, so that asking many contacts together
does not use up the connections of the Server's endpoint; a further one waits for its turn, it
does not fail, and that wait is outside the bounds above. A dropped call leaves nothing running;
the Server may keep the contact's control slot for a few seconds.

#### The rotation driver (`Rotator`)

`Rotator` moves chosen contacts of a source address to new keys and records every step. It
replaces the calls above for a program: the hook, `offer_rotation` and `restore_rotation`.

Who keeps what. The SDK keeps the journal, the order of the steps, the state of each contact and
the confirmation hook. The application keeps the journal path, the seeds of the new keys, builds
and stops the Servers, owns the contact lists and decides every cut and every retirement. It
answers through `RotationHost`:

- `source(key) -> Option<ServerControl>`: the running Server of `key`. It is called from the
  SDK's tasks, so it returns at once, does not panic and does not call the `Rotator`.
- `target(TargetRequest { label, expected, contacts }) -> Future<Result<TargetServer,
  TargetFailure>>`: the started Server of one group's new key. The same `label`
  (`r{rotation id in hex}-{group}`) always names the same key: store the seed under it before
  returning, and reuse a Server that already runs. `expected` is the key the Server must have,
  when the plan named one or it was offered already. `contacts` are the ones to put into its
  allow list: those to be offered, and later the offered and moved ones, also the moved ones
  that were cut from the old key since; a contact cut while only offered is left out. The
  future is dropped after 60 s, or with the call, and asked again later.
  Build a new target with `contacts` in its **START list** and name them with
  `ServerBuilder::fallback_priority`, at most 16. On a target with a network, a contact
  admitted to the running Server ranks last: it gets a
  [fallback place](#fallback-places) only when one is free (see there for what a pinned relay
  leaves out). A contact without a place reaches the new key over native QUIC only.

The calls:

- `Rotator::open(path, host).await` opens or starts the journal. `<path>.lock` keeps a second
  `Rotator` out (`RotatorError::Locked`); on a platform without file locks that rule is the
  application's. An invalid journal is refused and left as it is.
- `Rotator::open_sealed(path, host, seal).await` is the same for a journal that stays unreadable
  on disk. See [a sealed journal](#a-sealed-journal) below.
- `attach(builder).await -> ServerBuilder` installs the confirmation hook, restores the offered
  and moved contacts that are in the builder's allow list, and keeps the hard-cut contacts out
  of that list. Call it for every start of a source, just before the start. A
  `rotation_confirm` after it would lose the recorded consent, so `build` refuses that with
  `SdkError::Setup`. The open offers are restored without the publish gate: that is harmless,
  because a contact asks the target before it sends its acceptance and keeps the old key when
  the target does not answer. Advance the rotation first to spare it that failed try.
- `begin(plan_rotation(..)?, window).await -> [u8; 16]` records the plan; nothing is offered.
- `advance(id).await` asks for the target of every group, admits the group's contacts on it and
  passes the publish gate: `resume` of the target, at most 60 s (longer than the publisher's
  own bound of 45 s), `Ok` only when its record is published (a refresh that fails later is not
  seen). The gate opens a target that was only started paused. One that a
  call of `ServerControl::pause` holds stays paused, also when the call came after the host's
  answer, and its group fails with `GroupFailure::Gate(ControlError::State(ServingState::Paused))`
  until the program resumes it. Only when every group passed, all offers are
  recorded in one write and given to the source. Otherwise nobody is offered, the call is
  `RotatorError::Targets` and the view names each failed group (`GroupFailure`): repeat the
  call, or cancel the group's contacts and the rest go on. A window that closed while the
  targets were prepared is `RotatorError::Window`, and nothing is offered. Later calls see that
  the targets of offered and moved contacts, also of those cut after they moved, are served with
  the recorded keys and offer the open offers again; a target with another key is a failure and
  never replaces the recorded one. A second
  `advance` of the same id at the same time is `Busy`; other rotations pass.
- `cancel(id, &contacts).await` withdraws planned and offered contacts and returns the positions
  of the moved and cut ones, which stay. While the source confirms an acceptance the call
  repeats for about 5 s.
- `cut(id, contact, SessionClose).await` is the hard cut from the OLD key: recorded, then
  `remove_key` on the source, and kept out by `attach` at every later start. It does not concern
  the target: a contact that had moved is shown as `ContactProgress::MovedCut` and stays one of
  its target's contacts; one cut while only offered is `Cut`.
- `lift_cut(id, contact).await` undoes the cut of one contact that was
  only offered: its entry becomes `Cancelled`, `attach` keeps the key in the list again and
  `begin` takes the contact for a new move, while the rest of the rotation, its moved contacts
  included, stays as it is. It admits nobody and offers nothing: the program decides about its
  own list and calls `allow_key` on a running source. A contact that is not cut stays as it is.
  The cut of a moved contact (`MovedCut`) is final: `RotatorError::ContactNotActive`.
- `reapply(source, &contacts).await` gives the running Server of `source`
  what the journal records of `contacts`: the open offer, or the move. The move of a contact
  that was cut after it moved (`MovedCut`) is given back too: a key the program admits again has
  not moved back. Call it after `allow_key` on a running source: `remove_key` dropped the
  rotation of the key, and `attach` restores only the contacts of the builder's list, so a
  contact added later has none either. The journal is only read and nobody is admitted. A
  cancelled contact, one cut while only offered and one the journal does not know change
  nothing; a rotation that the Server holds is not replaced, and only a recorded move of the
  same rotation and target marks it, so a running confirmation goes on. A source that does not
  run is `Ok`. An offered or moved contact that the Server does not admit is
  `RotatorError::Offer(RotationOfferError::NotActive)`, and the others are still done; a
  `MovedCut` one that is not admitted is no error. Pass all contacts in one call: it is one
  command in the journal's bounded queue, and a full queue is `RotatorError::Busy`, so repeat
  the call after a pause.

  **Gap:** `allow_key` and `reapply` are two steps, and this version has no call that does both
  at once. Until `reapply` takes effect, the contact's own key can open a data session on the
  old address, also when it had moved, and the later mark refuses new sessions only: it does
  not close that one. A program that cannot accept this calls `ServerControl::pause` before
  `allow_key` and `resume` after `reapply`: no new session is admitted meanwhile, for any
  contact, and the published record is withdrawn and published again.
- `forget(id).await` drops a finished rotation. Its moved and cut contacts are no longer
  restored or kept out, so take them out of the source's contact list first. To free one cut
  contact and keep the rest, use `lift_cut`.
- `watch()` gives the `RotationView`: per rotation its stage (`Planned`, `Offered`,
  `Finished`), per group the target key and the last failure, per contact its
  `ContactProgress`, and whether the source or a target is down. It is published at every change
  of the journal and every advance. A stopped Server is noticed at the next of those, or at the
  next call of `watch()`.
- `close().await` ends the journal and releases the file, also while a Server still holds the
  hook; that Server then refuses every acceptance.

After a restart of the application: `open`; `advance` every rotation that is not finished or has
a moved contact; start each source through `attach`; then `advance` the same rotations again.

The journal is [bounded](#bounds) and keeps finished rotations until `forget`.

A move is the contact's consent once it is recorded. When the answer of the hook is lost (the
3 s bound, a stop of the call), the journal tells the running source that the contact moved, so
a retry is accepted also after the window.

Limits of this version: the gate of a composed target relies on the publication of its own
record, which a CI case covers over a DHT fixture, with a failed first publish, and nothing
covers on the public network; a target's contact without a
[fallback place](#fallback-places) is served over native QUIC only;
merging into an existing address is not offered as a feature (a plan may name a key, and the
host then serves that key); no countersignature; nothing is retired automatically; a `cancel` or `cut` between `attach` and the start of the source is
not applied to that start (the acceptance of a cancelled contact is still refused; repeat the
`cut`), and a `lift_cut` or `forget` in that window does not put a key back into its list (call
`allow_key` and `reapply` on the started source).

##### A sealed journal

The journal names the source key, the keys of the new addresses and the contacts, so it tells
which addresses belong together. A program that encrypts its own state seals it too:
`Rotator::open_sealed(path, host, seal)` takes a `JournalSeal` of the program, with
`seal(plain) -> Option<Vec<u8>>` and `open(sealed) -> Option<Vec<u8>>`. The SDK holds no key and
encrypts nothing itself. The program brings an authenticated encryption, takes a new nonce in
every `seal` and keeps the key.

- The file and the staged `<path>.new` hold a fixed mark and what `seal` made. `<path>.lock`
  holds nothing.
- `seal` adds at most 4096 bytes. `None`, or a longer result, is a failed write
  (`RotatorError::File`): nothing is recorded and no Server is told. Both calls run on a
  blocking thread and do not call the `Rotator`.
- A journal of another key, a damaged file and a plain journal are `RotatorError::Content` and
  stay as they are; so is a sealed journal given to `Rotator::open`. Nothing converts one form
  into the other.
- The seal does not hide that the journal exists or how large it is, and it does not stop
  somebody from putting an older sealed file back.

### Messenger (`Peer`)

The application performs exactly one `Server::builder(..).build()` and passes the resulting Server
to one `Peer::start`, which performs the one Server start; then `resolve` may look a key's record
up through a composed Peer's own Server, `connect` performs N opens (one lazily started lane per
distinct destination), and one `request_stop()` followed by `wait()` joins the Server and every
destination Client. Streams carry raw bytes; the optional `Framed` helper adds whole-message
framing (see [Framing messages](#framing-messages)).

A messenger connect is admitted by the REMOTE Server, which admits only the keys in its allow
list: each side must put the other side's key there, at start with `Server::builder(..).allow(..)`
or at run time with [`allow_key`](#server-control). `ServerBuilder::build` rejects the Server's own key in the allowlist with `SdkError::Setup` in both Direct and composed mode. A live `allow_key` rejects it with `AccessError::OwnKey`.

`Peer::connect` takes `&self`, so distinct destinations may be opened concurrently; a destination's
lane entry is created once per distinct key and reused. `Peer::start` holds at most `MAX_PEERS = 16`
distinct destinations; `Peer::start_with_limit` takes another limit, `1..=HARD_PEER_LIMIT` (32), and
refuses any other value with `SdkError::Setup`. A new destination beyond the limit is refused with
`SdkError::Peer(PeerError::LimitReached)` before any I/O, and a stop request refuses new opens and
`resolve` with `SdkError::Closed`. Both Direct and composed Peers accept `PeerTarget::direct`. A
composed Peer's `resolve(key)` looks the key's published record up through the Server's own
composition and returns its native candidate addresses as Direct targets in record order; dialing
them through a Direct target uses the Direct lane, with no key-directed punching, relay negotiation
or Yggdrasil standby for the dialed leg. A Direct Peer's `resolve` answers `PeerError::NotComposed`;
a key without a record answers `PeerError::NotFound`, a lookup without an answer answers
`PeerError::LookupFailed`, and a closed Server answers `SdkError::Closed`.

**By key.** A consumer builds one composed `Server`, starts it through `Peer::start`, and calls
`peer.connect(PeerTarget::by_key(key))`. A composed destination publishes its address record
under its own key. `Off` keeps the direct snapshot but excludes the NAT-observed extra address
and configured listener advertisements. `Plain` permits both; `Encrypted` also seals the record
with an address key. A Direct destination publishes no record, so a key-only dial to it
answers `PeerError::NotFound`. Only a composed Peer accepts a key-only target (a Direct
Peer answers `PeerError::NotComposed` before any destination is registered). A key-only
destination's lane resolves the key's published record once through the Peer's own Server
composition (one absolute lookup deadline of 30 s) and dials the record's native candidate
addresses through the live Server's native stack. The attached Client role uses the Client's
native dial: public addresses first, the next one started 250 ms after a silent one, 1 s for a
private or local address, 3 s per attempt, up to 6 attempts with a backoff of 500 ms to 4 s. The
lane keeps the session it found, watches it and dials a lost path again; once the attempts are spent,
or after a refusal, it dials no more until the next open.

**A peer that moved.** A lane looks the record up again when its native path
is lost and while its attempts reach nothing, so it follows a destination that published a new
address, without a `forget` or a new `Peer`. A link or an attempt that the destination denied asks
for nothing. The attempts after the answer dial the new addresses. A lane on standby keeps
attempting, so it returns to `Native` by itself; a lane without a standby stops once its attempts are
spent, and an open makes them again.

A request waits 3 s before its lookup, so that an attempt which then succeeds by a punch withdraws
it. Two lookups of one lane start at least 10 s apart. While no attempt reaches the destination the
gap doubles up to 120 s. The loss of a link that had lasted 5 s starts the gap over; a shorter link
does not. Only attempts and lost links ask: a lane that no longer dials looks nothing up.

These refresh lookups of one `Peer` run one at a time and none starts within 20 s after the one
before ended. The lanes wait for theirs in the order they asked, so every lane gets one; a lane that
reaches its destination while it waits gives its place up. A lane whose turn comes while another
lookup of the Peer runs, or while the resolver is still busy, asks again 10 s later, at the back.
Each walk is bounded by 10 s, so refresh walks hold the lookup turn at most a third of the time and
number at most 3 a minute per `Peer`, however many lanes ask. A lane therefore waits up to 30 s for
each lane ahead of it. A `connect` or `resolve` that needs the turn can wait up to 10 s behind one
walk and never waits in that order. A failed or empty lookup keeps the addresses the lane has, and the resolver refuses a
record older than one it has seen.

The 20 s bound of an open covers only the wait for a route, that is for a direct session to the
destination. It does not cover the record lookup of the first open (30 s, counted from its turn),
the wait for that turn, the wait behind earlier opens in the lane's queue, or the setup of the
stream on the session found (which has its own bound). A caller that needs one total bound sets
its own timeout around `connect`; a dropped `connect` gives its open up, queued or running.

The record lookups of one Peer (`connect` by key, `resolve`, rotation calls by key) take turns in
the order they asked, since the Server resolves one key at a time; a stop ends the running lookup
and the waiting ones with `SdkError::Closed`.

One dial of a lane holds one session slot of the Server's pool of 32, however many addresses it
tries, so 16 lanes dialing for the first time take half of the pool and leave the rest to inbound
sessions; with a destination limit of 32 the lanes can take the whole pool and leave inbound clients
none. A stream keeps its session: a lane holds up to two sessions while they are open (the
newest one and one superseded, whose paths were lost) and releases each as soon as it ends; a
third one gives up an ended session first, else the oldest, whose streams are cut. Those held
sessions come on top of the slot of a dial.

Where the Server pins no relay and runs Yggdrasil, this leg also punches.
After the direct candidates of an attempt have failed, the lane exchanges an Offer and an Answer with
the destination over Yggdrasil control datagrams and dials what answered, still a native QUIC path.
The destination must allow this key and holds a punch link for it only when this key has a place
there or the destination is dialing it by key too. The dialer need not allow the destination; it then
answers none of its offers. While the lane lives, the destination takes one of the 16 punch links of
this Server, and with all of them in use it takes that of the last place holder, which gets it back
when the lane ends. Without a standby (below) a key without a record is still `NotFound`: no lane is
built without a lookup answer.
With a punch channel (a lane, or a composed Client) a direct phase that starts with at least 2.5 s
of the attempt left gives all public addresses, a configured server address hint of public scope
included, one limit: 2 s before the end of the attempt, but at least 1 s. A private or local address
beside them ends by it too, so the punch runs in the same attempt with at least 1.5 s. A phase with
less left, as after a lookup of 1 s, is not cut. This happens once until a link is lost: a cut
address has not failed, and the next attempt that dials it gives it its usual time. With a pinned
relay, an address cut in the first attempt is not dialed with its full time while a relay-negotiated
link lives. A
punching lane also leaves the public addresses that just failed out of its next attempt and punches
in it; the attempt after that dials them again, as does the first one after a lost path.

Where the Server runs Yggdrasil in `standby`, this leg also has the Yggdrasil standby. The lane asks for the payload binding of the destination for as long as it lives, also
without a [fallback place](#fallback-places), and dials the destination over it only while the native
path is missing: after a native attempt has failed (so a first open waits for that attempt, at most
3 s) or the native link is lost. It never dials the standby beside a first native attempt. An open
then reports `StreamPath::YggdrasilStandby`. An open whose native link dies under it is made again
over the standby: the destination may then see one stream without data, and
with neither path the open waits up to its 20 s bound. Once native carries payload again (up for 5 s), new
opens report `Native`, the lane stops standing by and no open stream moves; the standby session, with
its session slot, stays until its last stream is gone. A stream that was shut down and dropped still
counts until the destination has all of it, at most 30 s; one dropped without a shutdown is reset. A
full session pool does not end a lane whose standby holds or dials a session. The destination must
allow this key, hold a binding for it (a place, or its own lane to this key) and run `standby` too.
This Server must allow the destination as well: a key that was never added gets no standby, though it
may still be dialed natively. Removing or refusing the destination takes the standby from new
streams; what already runs over it goes on until it ends, or `remove_key` with `CloseLive` closes it,
as it does every session that this Server dialed over Yggdrasil.

**Watching the path.** `peer.watch_path(key)` returns
`Option<tokio::sync::watch::Receiver<Option<StreamPath>>>`: which path a new stream to `key` would
take now, without opening one. It is `None` without a key-only lane for `key` (no lane yet, a
Direct lane, a forgotten one) and once the Peer or its Server was asked to stop; ask after a
`connect`. The value is `None` while the lane holds no route: between a lost link and its
replacement, or once the lane gave up dialing (attempts spent without a standby or with the standby
unreachable, or a refusal) until the next open, which may still dial one: waiting on the watch dials
nothing. The value can be stale while opens are in progress, for the 10 s of one stream setup and
longer while further opens wait. Do not keep what `borrow` or `wait_for` returned across an await or
a call into the Peer: the lane writes the value as it runs and would block. A lane on the standby reports `Native`, with no further
`connect`, once the direct path has returned and stayed up for 5 s. Streams already open never
move: compare the value with the path of the stream you hold and reopen if you want to. The receiver
keeps only the latest value and closes when the lane goes (`forget`, a stop); call `watch_path`
again for a new lane. Inbound streams and Direct lanes have no path information here.

```rust
if let Some(mut paths) = peer.watch_path(key) {
    // An error means the lane has gone.
    paths.wait_for(|path| *path == Some(StreamPath::Native)).await?;
}
```

**The first dial does not wait for the record.** Where the lane can stand by,
it is built at once and its lookup runs beside it, as the ordinary Client's does: the standby is
dialed beside the first native attempt, which waits for the record at most 1 s where it can punch
and 3 s otherwise. The direct path has priority: the standby carries nothing until native is up, or
an attempt that began with the answer of the lookup (the record's addresses, or none) has ended, or
7 s have passed since the open began, so that the first open still ends within 10 s where the path
is blocked, also while the DHT cannot be reached at all. Until then the standby is dialed only
while a session slot stays free beside it for the native attempt. A record that arrives after an
attempt made without it is dialed at once, not after the retry pause, and the native path takes over
as above. An open that no path answered before
the lookup has answered waits for it and, with addresses, dials once more; a denial or a full pool
is answered at once. A lookup that finds no record (`NotFound`) or ends
without an answer (`LookupFailed`) does not fail a dial that the standby serves: while its native
attempts go on, such a lane looks the record up again as one of the Peer's refresh lookups (see "A
peer that moved"), its own gap staying at 10 s until it has addresses. When the first dial of such a
lane ends without a route, the lane goes: the open answers `PeerError::NotFound` or
`PeerError::LookupFailed` as the lookup did (a denial or a full pool stays what it is), the
destination place is free again and the next open looks the record up anew. Without the standby the
dial waits for its lookup and the two errors come from it.

**Known limit: several first dials at once.** A Peer runs one record lookup at a time, while the 7 s
of each lane run from its own first open. A destination whose lookup waits for the turn can therefore
stand by over Yggdrasil although a direct path exists; its later opens go native once its record has
arrived and the direct path is up.

**The birthday trial.** When the direct candidates and the punch of an attempt have failed, an Answer
having come back, the lane offers the destination the bounded birthday trial, with the sockets, probes,
bytes and time of the Client's; the probes go to the address that the destination names. It needs
this device and the destination to have told apart which of them is the hard and which the easy side.
The attempt only exchanges the Offer and the Answer; the trial then runs on its own, and its session is
taken by the lane's next attempt, so an open reports `StreamPath::Native`.

- The probes go to the address that the destination's Answer names. Its range is checked, its ownership
  cannot be: a hostile contact can aim one capped trial (at most 4096 sockets or 256 probes, 1 MiB,
  20 s) at a third party's public address, at most once in 10 minutes per contact, one at a time.
- One Offer or trial of its own runs per `Peer` at a time, all contacts together. A contact that
  finds the slot taken offers at a later attempt.
- The hard side, which opens the many sockets, runs at most once at a time in a program: all its
  `Peer`s, `Server`s and `Client`s share this, own and answered trials together. An Offer that
  arrives meanwhile is dropped as `busy` and does not use the contact's 10 minutes. The side that
  only probes, from one socket, is not limited by this.
- A contact gets at most one trial in 10 minutes, whichever side offered it; `forget`, a rebuilt lane
  and a new `connect` do not shorten that. After 4 Offers in a row without an answer (at least 15 s
  apart) the next waits 10 minutes. The memory holds 256 contacts; when all of them are still within
  their 10 minutes, no further Offer goes out.
- When both sides offer at once, the Offer of the lower public key stands. Only that side's lane opens
  streams on the session; the other side serves them as inbound streams, and its own lane keeps the
  path it has and offers no trial to this contact for 10 minutes.
- Known limit: when both offer at once and the Answer to the lower key's Offer is lost, the pair can be
  left without a working trial for 10 minutes. No second one starts; the Yggdrasil standby, where the
  lane has one, still carries the data.
- `pause`, a stop, `forget`, and removing or refusing the destination's key end a running trial of the
  lane, and none starts while the Server is paused or does not admit the key. A trial that this Server
  runs in answer to another device's Offer is not ended by `pause`.

These cases are written and not yet run.

That leg has no relay negotiation; its dial and open
failures stay `SdkError::Forward(..)`, except a denial, which is `SdkError::AccessDenied`; it and
a full pool (`Capacity`) both answer at once;
a peer that does not answer is `PathUnavailable` when the attempts are
spent, or `Deadline` when the 20 s end first (a key mismatch at the dialed address is one of
these). A stopped Peer, a Server that has ended, a
missing attach stack, or an attached lane whose role ended answers `SdkError::Closed`. The
role's operator lines go to the Server's `LogSink`, labelled `shaar-client`. While the attached role
lives it holds one attach guard on
the live Server, and the Server's joined close waits (bounded, 2 s) for that guard to be released;
`Peer::wait` first waits until the Server is asked to stop or ends; then it joins every lane and the Server. It does not request a stop.

Each destination's lane queues at most `LANE_QUEUE = 8` pending opens; an open that
finds the queue full waits for room and ends with `SdkError::Closed` only when a stop
arrives — the caller's own timeout is the only other deadline.

**When a peer goes away.** A Direct destination that went away answers
`SdkError::Peer(PeerError::PeerDown)` and the next `connect` rebuilds that destination's lane (no
timer or background retry: one attempt per `connect`). It goes away when its first dial fails with
a timeout, connection, handshake or native-path failure, or when its established session or Client
role has ended (the peer closed it or the path was lost). An allowlist denial is never `PeerDown`:
it stays `SdkError::AccessDenied`, or `SdkError::Network(NetworkError::PeerMismatch)`. The one
exception is a lost close frame: a denied session can then show as `PeerDown`, and the next dial
gets the typed denial. A session
that was closed as denied ends the lane too, so the open that meets it and the ones queued behind
it answer the denial and the next `connect` dials again. Nor are
`LimitReached`, `NotComposed`, `NotFound`, `LookupFailed`, a stopped Peer or a closed Server
(`SdkError::Closed`) `PeerDown`. A key-only destination keeps its lane: the attached role dials a
lost path again, at the latest at the next open, and its failures stay `SdkError::Forward(..)`
or `SdkError::AccessDenied`.

**Forgetting a destination.** `peer.forget(key).await` stops and joins the lane of `key` and frees
its slot: `Ok(true)` when a lane was registered, `Ok(false)` when there was none,
`SdkError::Closed` once the Peer or its Server was asked to stop (a panicked lane task answers
`ForwardError::TaskFailure` after the slot is freed). The next `connect` builds a new lane; a
key-only lane build always looks the record up on the network, not in the lookup cache, so a
changed record is seen. **Forgetting cuts the streams already opened through the lane**, Direct and
key-only alike: the lane's QUIC connection closes, later I/O on them fails (bytes already received
may still be read) and undelivered bytes are lost. An open still waiting on that lane ends with
`SdkError::Closed`, also one whose build is in flight (`forget` waits for that build to end); a
`connect` waiting behind the build goes to a new lane. A dropped `forget` leaves the lane retired:
it takes no new opens and is asked to stop, and it may keep its slot until a later `forget` or
`connect` of that key finishes the job (`wait` joins it otherwise). Separately, dropping a
`connect` while it builds a lane frees the slot unless another call holds the same destination. A
lane that can stand by is built at once: a first open given up before its lane has a route, while
no record is known, ends that lane too, and its place is taken back when another destination needs
it.

`Peer::wait` waits for the end of the Server, joins the lanes and it, and returns the Server outcome; it does not request a stop, and while the Peer serves a dropped wait leaves it as it was. Use `Peer::request_stop` (which takes `&self`) before it for a resumable joined stop, or `Peer::shutdown` to request stop and join while consuming the handle. Destination Client outcomes
are joined but not surfaced, except that a destination control task that panicked is reported as
`SdkError::Forward(ForwardError::TaskFailure)` and replaces the Server outcome.

A stop requested through `peer.server_control().request_stop()` ends every destination lane,
Direct and key-only, as `Peer::request_stop` does: pending and later opens answer
`SdkError::Closed`, also one whose Direct lane is still starting, the lanes' streams are cut and
rotation requests are refused, so the Server's close does not wait out the bound of an attached
lane. Call `wait()` to observe the outcome.

Dropping a `Peer` without `request_stop()` and `wait()` still winds the stack down: the
dropped `RunningServer` sends its best-effort stop signal, each lane's stop sender goes
away, and every lane control task (which holds only a `Weak` lane reference) observes
the stop, stops and joins its destination Client. No outcome is observed. Prefer
`request_stop()` plus `wait()` for a joined, observable stop.

Outbound targets are never added to the inbound allowlist: a Server
admits only the keys it was built with and those added with [`allow_key`](#server-control), less
the removed and refused ones. `Peer`, `PeerTarget`, `PeerError`, `MAX_PEERS` and
`HARD_PEER_LIMIT` are root re-exports (and stay reachable at `shaar::startup::facade`). See the
`messenger` function in [`sdk-example.rs`](sdk-example.rs) for the one build/start, N connects,
one stop/join shape (it uses the Direct shape).

**A composed messenger in practice.** Build one composed `Server` with a network, start
it through `Peer::start`, and dial destinations by key alone:

```rust
// Excerpt: real signatures; not a compiled example.
// `bob` and `carol` are the `PeerKey`s of the contacts.
let server = Server::builder(identity)
    .log_sink(|line: &str| eprintln!("{line}"))
    .allow(AllowList::new([bob, carol])?)
    .network(Network::Public)
    .publish_address(PublishAddress::Plain) // `Off` by default
    .handler(|peer: PeerKey, stream: ServiceStream| async move { /* serve */ })
    .build()?;
let peer = Peer::start(server).await?;
peer.server_control().resume().await?; // waits for the record
for contact in [bob, carol] {
    let limit = Duration::from_secs(60);
    let stream = tokio::time::timeout(limit, peer.connect(PeerTarget::by_key(contact))).await??;
    // use the stream
}
tokio::signal::ctrl_c().await?; // the `tokio` feature `signal`
peer.shutdown().await?;
```

To share a `Peer` between tasks, put it in an `Arc` (`connect` and `request_stop` take `&self`; `wait` takes `&mut self`): take `peer.server_control()` first, and to stop call `request_stop()` on it, join your tasks, then get the `Peer` back with `Arc::into_inner` and call `wait()` to observe completion.

Network defaults: bootstrap entries of `network.mainline.bootstrap` may be `host:port`; the composed
roles resolve host names concurrently at start (at most four at once); the encrypted stage has a
5 s deadline, keeping the first usable IPv4 address from each successful resolution with the
configured port. Numeric entries are first and duplicates dropped. The mode is `network.bootstrap_dns`
(`auto` by default): the default resolves through the encrypted catalog and, for every name without
a verified agreement, alone retries once through the system resolver under a separate 5 s budget
(total lookup windows at most 10 s; the cold 1 s cache load and the awaited cache flush are
outside this bound),
so each successfully answered system-fallback name emits exactly one redacted line, routed to the
installed `LogSink`. Without one, file-based roles use stderr and builder roles are silent:

`shaar: bootstrap-dns-downgrade method=system
reason=<no-agreement|deadline|no-resolver> role=<role>`

and the resolved `NetworkSettings` carries the typed markers
`bootstrap_dns_downgrades() -> &[BootstrapDnsDowngrade]` (one per downgraded name, method `System`
plus that name's reason class and whether the system stage answered; a system lookup that failed is
never represented by `method=system` telemetry); an agreed answer is never replaced and a fallback
answer never enters the resolver's cache. The explicit `verified` mode is strict encrypted-only and
never calls the system resolver; only the explicit `system` mode calls the system resolver
exclusively, with no marker and no downgrade line in either. Failed names are skipped while usable
independent endpoints remain; otherwise start fails with the typed
`StartupError::BootstrapDns(BootstrapDnsFailure)`, whose `Display` and `Debug` render only the
class (`verified bootstrap DNS: <class>`; classes `NoEligibleOperators`, `Deadline`, `NoQuorum`,
`Overloaded`, `Closed`, `InvalidName`, `InvalidCatalog`) and never a host name or address. In
`auto` mode, when BOTH stages leave no usable endpoint, start fails with
`StartupError::BootstrapDnsLastResort { verified, system }`, naming each stage's redacted class
(`system bootstrap DNS: <class>`). In `system` mode `StartupError::BootstrapUnresolved` names the
field only when no usable bootstrap endpoints remain.

The wire protocol is `shaar/tcp/2` (it adds the stream-budget refusal status 3, described under `shaar::network` below). `Session::open_stream` and `Session::serve_streams` are the network-layer calls behind the facade.

### Program-wide stream budget

`ProgramBudget::install(ProgramTotals { streams: Some(NonZeroU32::new(total).unwrap()),`
`threads: None })` installs the process-wide concurrent admitted-stream total. `streams: None`
declares no stream field: it inherits any installed stream total, and means no program-wide
stream cap only when no stream total has been installed. The optional `threads` field installs
the process-wide shared-runtime thread total `T` (accepted range `4..=u32::MAX`). Two threads
are reserved for control/supervision, then `W = min(P, ceil((T-2)/2))` workers and
`B = min(512, T-2-W)` blocking slots are used (`P` is available parallelism). The
bootstrap/control runtime starts this one shared serving generation; it does not create an
extra default serving pool. Each field of `ProgramTotals` is reconciled independently and
atomically: an omitted field inherits the installed value (including merging a stream
declaration into an already-installed threads-only budget, and vice versa, before the first
role start), an equal declaration shares, and a conflicting declaration fails naming exactly
that field (`program_streams` or `program_threads`) with neither field of the rejected pair
installed. Duplicate registration and field validation follow the same transaction rules.
A new `program_threads` value cannot be installed after the first role (Client or Server)
started — the shared runtime is already sized — and fails typed with
`BudgetError::ProgramThreadsAfterStart`; a total below four fails with
`BudgetError::ProgramThreadsTooSmall`. A new
`program_streams` value cannot be installed after a Server was built without one and fails
with `BudgetError::ProgramStreamsAfterServerBuilt`, so no built Server can escape a
subsequently added stream cap. A `threads`-only total never enables the stream gate or the
stream-budget refusal, and a `streams`-only total never caps threads. With a `program_threads`
total installed, a sink-free `Server::run` fails typed with
`BudgetError::SinkFreeRunThreadsInstalled` (naming `program_threads`) before anything starts.
The returned cloneable
handle may be passed to each `ServerBuilder::budget(handle, weight)`. A Server built while a
process budget is installed automatically attaches that handle at default weight 1, unless
an explicit builder budget is supplied; `ServerBuilder::program_totals(totals)` installs the
totals through the same `ProgramBudget::install` at build time, after which the Server joins
the installed budget at default weight 1. A NEW `program_threads` total may install after a
Server build but only before the first role start; a NEW `program_streams` total installs only
before any Server was built without a stream cap, and a late stream total fails with
`BudgetError::ProgramStreamsAfterServerBuilt`. The initial weight is set on the builder with
`budget(handle, weight)`; changing it requires stopping the Server and building and starting
it again. Budget weights allocate the process total among active Server identity keys; all
active Servers sharing that handle participate in one process-wide account. No installed
`ProgramBudget` means no program-wide cap. An absent stream field (`streams: None`) inherits an
installed stream total and creates no stream gate only when no stream total is installed. The
registry reserves/rebalances quota among active keys according to their weights; stopped
Servers release their registration. Zero weights and conflicting installed totals fail with
`BudgetError`.

`ServerBuilder::program_totals(totals)` is a convenience that installs the `ProgramTotals` — the
stream total and the optional shared-runtime thread total — through the SAME
`ProgramBudget::install` at build time; it does not create a second budget, and the Server joins
the installed budget at default weight 1 unless `budget(handle, weight)` supplies one.

The SDK config-file source reaches the SDK account through `Server::from_config*`. The CLI is separate: when `program_threads` is present, legacy `shaar-server` and unified `shaar server` serve both the direct and the composed shape on a dedicated multi-thread runtime, sized by the SDK generation's configured-total layout function; the current-thread bootstrap performs async config/key/allowlist operations, then remains alive but idle while joining the serving thread. Without it they serve on one thread. For composed configuration (`network` present), the CLI constructs `ServerRole` with `RoleOptions::products()`, preserving product router mapping, and uses the SDK budget transaction; it does not start the SDK shared generation, so the weighted work gate does not apply. The SDK public hook `shaar::startup::attach_server_budget(&ServerConfig, &Identity) -> Result<Option<ServerBudget>, SdkError>` attaches direct SDK config-file serving that does not use `ServerRole::new`; it reconciles the SDK budget totals, including an accepted `program_threads` total. The optional slowdown (the file's `soft_streams`/`slow_bytes_per_second` pair, or the builder's `slow(soft_streams, slow_bytes_per_second)` option — both produce the same gate policy) rides on the registration: a configured slowdown without an account (no installed budget, or an explicit uncapped `streams: None`) fails before anything runs with ``slow_bytes_per_second needs an installed nonzero program_streams budget``; without the pair, every admitted stream stays unpaced. CI acceptance for these CLI paths is intended, not verified here; see [limits-and-evidence.md](limits-and-evidence.md).

When a new stream cannot be admitted because the account's stream quota is exhausted, the server returns wire status 3 and `connect()` or `connect_with_path()` reports `SdkError::Forward(ForwardError::LimitReached)`, on a direct and on a composed Client. A local application that uses the listener of a Client sees no typed error: the refusal closes its TCP connection.

Use `client.connect_with_path().await?` when you need to know which payload path opened **this stream**. It returns an `OpenedStream` only after the Server acknowledges stream setup. `opened.path()` is `StreamPath::Native` (`native`) or `StreamPath::YggdrasilStandby` (`ygg-standby`); Direct always reports Native. Use `opened` directly for I/O; `stream_mut()` and `into_stream()` optionally borrow or extract the `ServiceStream`. A later route switch can affect a new open without changing the path reported for an earlier stream. Discovery and signaling are not payload paths. Allow a wildcard when matching `StreamPath`, since future versions may add paths.

`connect()` is the same acknowledged open without the path: both wait for a route, capacity and stream setup, both return the same typed errors (a refused key is `SdkError::AccessDenied`, a spent stream budget `SdkError::Forward(ForwardError::LimitReached)`), and an error returns neither a stream nor a path. Successful setup is not proof that application bytes have arrived or that the stream will stay open. On the composed Client's duplex stream, a remote reset after partial data can look like EOF. Frame messages to detect truncation. Cancelling a pending `connect()` or `connect_with_path()` abandons the result; the Server may still see the open.

## Per-instance telemetry sink

`LogSink` is a public `Send + Sync + 'static` callback trait (`fn line(&self, line: &str)`), blanket-implemented for compatible closures. Set or replace it using `ServerBuilder::log_sink`, `ClientBuilder::log_sink`, `Server::with_log_sink`, or `Client::with_log_sink`. For each line, callback is synchronous and once-only on the SDK thread producing it, preserving per-thread order; separate SDK threads may call concurrently. Callbacks should be quick, nonblocking, nonpanicking, and must not call back into the same instance. Without an explicit sink, builder SDK telemetry is silent; `from_config` and file constructors default to stderr. An explicit sink replaces that default. CLI/main-thread observations, NAT diagnostics and the lines printed by the two Ygg crates are excluded; DHT tracing is no longer global: the SDK installs no global tracing subscriber and scopes the Mainline DHT actor under its own dispatcher instead, so a host application keeps its own global subscriber untouched. Successful joined `shutdown()` or `wait()` releases the sink and no callback occurs afterwards (`request_stop()` followed by a resumed `wait()` joins the same way). Dropping a running handle requests best-effort shutdown; callbacks can continue until its role ends. A sink-free `Server::run` uses the caller's runtime only and needs no `program_threads` total: with one installed it is refused typed with `BudgetError::SinkFreeRunThreadsInstalled` (its Display names `program_threads`) before anything starts — no SDK runtime, thread or generation begins, and the caller's runtime is never resized; with a sink it serves through the same shared generation as `Server::start`, awaits startup before polling, then races caller shutdown against role completion, and joins on shutdown request.

## Encrypted address publication with an in-memory key

`publish_address(Encrypted)` normally needs an `address_key_file`; both builders
also accept the key directly with `address_key(AddressKey)`. The two are mutually
exclusive (`build` refuses the combination with a fixed `SdkError::Setup` text
that names both options). The builders write no configuration text: an in-memory
key never appears in any text or filesystem path — the built `Server` config reports
`publish_address: Encrypted` with `address_key_file: None`; a `Server`
rebuilt with `Server::from_config` on a clone of that config carries no key
and fails closed on `start` with
`SdkError::Startup(StartupError::AddressKey)` before binding anything.

The key is a 32-byte secret (`shaar::identity::AddressKey`) with redacted `Debug`,
no `Clone` and zeroizing storage; the Server seals its published address record
with it and the Client opens the record with the same key. Generate it once on
the Server, store it or export it as text, and hand the text to Clients.
Sealed records use `shaar2.`; the Server and Client must use the same version.
A `shaar1.` value is refused without a legacy fallback.

```rust
use shaar::config::PublishAddress;
use shaar::identity::AddressKey;
use shaar::{Client, Network, Server};

// Server side, first run: create a fresh key file (never overwrites).
let key = AddressKey::generate();
key.store_new("address.key").await?;

// Later runs: load the same file and give it to the builder in memory.
// The composed (network) shape is what publishes and resolves the sealed
// address record; the key stays in memory and is never written into the
// configuration or any generated ktav text.
let key = AddressKey::load("address.key").await?;
let server = Server::builder(identity)
    .network(Network::Public)
    .forward_to("127.0.0.1:9000".parse().unwrap())
    .publish_address(PublishAddress::Encrypted)
    .address_key(key)
    .build()?;

// Client side: carry the exported text from the Server operator to each
// Client; the Client opens the Server's sealed address record with it.
let text = AddressKey::load("address.key").await?.export_text()?;
let key = AddressKey::import_text(text.as_str())?;
let client = Client::builder(client_identity, server.key())
    .network(Network::Public)
    .address_key(key)
    .build()?;
```

The snippet shows key configuration only: it does not set up a usable admitted pair — the Server here is built with an empty default allowlist, and a Server must be given an `allow` (or allowlist file) entry for each Client it admits.
`AddressKey::export_text` emits the ADDRESS-key kind (its own kind byte in the
checksummed body), so its text is NOT interchangeable with an `Identity` text:
importing one as the other fails with the typed `KeyKindMismatch`. Texts of the earlier
version 1 carry no kind and are refused as `InvalidKeyText`; binary key files are unchanged, so
re-export such a key from its file. It returns a
zeroizing buffer; it is the secret itself, so store it
where the identity key would be stored. A key file, when one is used, keeps the
same owner-only rules as the identity key file.

## `shaar::identity`

| Item | Behaviour |
|---|---|
| `Identity::generate() -> Identity` | New random identity in memory. |
| `Identity::from_seed([u8; 32])` | For fixtures and explicit provisioning only; never derive seeds from passwords. The by-value argument is zeroized inside the function (best effort, not compiler- or swap-proof); copies the caller made beforehand are not erased. |
| `Identity::create_new(path).await -> Result<Identity, IdentityError>` | Creates the key file exclusively; never overwrites. |
| `Identity::load(path).await` | Loads an existing file; malformed, inaccessible or insecure-permission files are errors. |
| `Identity::load_or_create(path).await` | Loads, or creates only if the file did not exist when opened; under a race the loser gets an error, not a second identity. |
| `Identity::export_text()`, `Identity::from_text(&str)` | The portable text form of the IDENTITY key: base58 of a version byte, an identity kind byte, the 32-byte seed and a checksum; `from_text` imports it in memory: no file, no runtime. Wrong characters, length, version or checksum are typed errors (`InvalidKeyText`, `KeyChecksum`) and an address-key text is refused as `KeyKindMismatch`; the errors never echo the text. The kind byte makes the text NOT interchangeable with an `AddressKey` text: keep the two secrets apart. The text is the secret itself. |
| `AddressKey::export_text()`, `AddressKey::import_text(&str)` | The portable text form of the ADDRESS key: base58 of a version byte, an address-key kind byte, the 32-byte seed and a checksum; `import_text` imports it in memory. Wrong characters, length, version or checksum are typed errors and an identity-key text is refused as `KeyKindMismatch`; the errors never echo the text. The kind byte makes the text NOT interchangeable with an `Identity` text. The text is the secret itself and is returned in a zeroizing buffer. |
| `public_key_bytes() -> [u8; 32]` | Ed25519 public key. |
| `peer_id_bytes() -> [u8; 38]` | libp2p PeerId bytes. |
| `ygg_address() -> Ipv6Addr` | Key-derived Yggdrasil address (one-way). |

`IdentityError`: `AlreadyExists`, `Io(std::io::Error)` (its text may contain the path), `InvalidFormat`, `InsecurePermissions`, `NotARegularFile`, plus the text variants `InvalidKeyText`, `KeyChecksum`, `KeyKindMismatch` and the password variants `PasswordRequired`, `WrongPassword`, `PasswordMismatch`, `PasswordTooLong` (a new password, or one read from a file or the standard input, over 1024 bytes), `PasswordFileInsecurePermissions` (password file permissions are not owner-only), `PasswordFileInvalidUtf8` (password file is not UTF-8), and `InvalidNewPassword` (leading BOM, embedded CR or LF, or whitespace at either edge of a new password). `Identity::load_with_password(path, password)` opens an encrypted key file. `Identity::import_text(path, text).await` creates a new key file from an identity-key text and never overwrites. `Debug` output of `Identity` is redacted and there is no seed accessor. A complete key-creation program is [`examples/keygen.rs`](examples/keygen.rs).

## `shaar::identity::provision`

The first-run layer of the binaries; much of it is re-exported at `shaar::identity` (`pub use provision::{...}`, including `client_config_text` but not `server_config_text`, which is available as `shaar::identity::provision::server_config_text`). Source: `crates/shaar/src/identity/provision/`. Items:

- `Role`: `Server` or `Client`.
- `ProvisionPaths`: the resolved `dir`, `config`, `key` and (server only) `allowlist` paths.
- `FileState`: `Created` or `Kept` (an existing file or directory was left untouched).
- `ProvisionReport`: per-file `FileState` values plus `ProvisionPaths`.
- `Provisioned`: the loaded or created `Identity` and its `ProvisionReport`.
- `ProvisionError`: `Io { context, source }`, `PathNotUtf8`, `PathControlChars`, `MissingEnv(&'static str)`, `Key(IdentityError)`, `Config(ConfigError)`, `PlainKeyExists` and `NewKeyPassword(IdentityError)`; no variant ever carries key material.
- `role_dir(base, role)`: `<base>/server/` or `<base>/client/`.
- `resolve_data_dir(env)`: resolves the per-user data directory from an **injected** environment accessor, so it is testable without the process environment; Windows uses `LOCALAPPDATA`, Unix uses `XDG_DATA_HOME` (only when non-empty and absolute) or `HOME`. `default_data_dir()` is the convenience wrapper over the real process environment. Errors on no usable variable.
- `path_as_config_value(path)`: validates that a path can be embedded in a ktav config as a `::` literal-string value.
- `provision(role, base, server_key, server_address).await -> Result<Provisioned, ProvisionError>` is the direct-only template; `provision_with(role, base, server_key, server_address, network)` takes a `NetworkChoice`: `Public` appends the public `network` object for a new config, while `Private` stays direct-only (no `network` object). The two validate the embedded paths before any filesystem write, create the role directory (`0o700` on Unix, recursive; an **existing** directory is kept without chmod; on Windows `create_dir_all` inherits the per-user profile ACL), load or create the identity key via `Identity::load_or_create`, and write the config (and, for the server, the comment-only allowlist template) only when missing. **Never overwrites** an existing file. For the client, the optional `server_key` / `server_address` strings are embedded as `server::` / `server_address::` lines at first generation only. For `Role::Client`, each supplied `server_key`/`server_address` is validated with the same parse rules as client configuration before any filesystem side effect, and a rejected value yields a redacted `ProvisionError::Config` naming only the field, never the input. For `Role::Server`, these optional values are ignored: they are neither validated nor written.
- `provision_encrypted(role, base, server_key, server_address, network, sources).await` is `provision_with` for a key file that must be encrypted: a new one is written only in the encrypted form, under a password from `sources` (asked before anything is created); an existing encrypted one is kept and opened with `sources`; an existing plain one is `ProvisionError::PlainKeyExists`, and a password that was not obtained is `ProvisionError::NewKeyPassword`. `import_key_encrypted(key_file, text, sources).await` does the same for a key made from its text.
- `export_key(key_file, out, plain, sources).await` writes the encrypted export (`plain == false`, `out` required; an encrypted key file is opened and resealed under its existing password with a fresh salt at `DEFAULT_KEY_COST`, a plain one is sealed under a new password) or, with `plain`, the unencrypted text. `import_key_export(key_file, bytes, form, sources).await` recognizes the content form; imports that stay encrypted and are below the 19,456 KiB / 2-pass floor are resealed with a fresh salt at `DEFAULT_KEY_COST`, under the same existing password. This also applies when an accepted existing password is longer than 1024 bytes. `ImportForm` is `AsExported`, `Encrypted` or `Plain`, and `read_key_export(from, line_only).await` reads the bytes. `import_key(key_file, text)` takes a plain text only.
- `server_config_text(paths) -> Result<String, ConfigError>`, `client_config_text(paths, server_key, server_address) -> Result<String, ConfigError>`, `allowlist_template_text()`: the exact generated file texts (see [configuration.md](configuration.md#generated-first-run-files)); the generated configs are direct-only (no `network` object). The first two are fallible: unrepresentable key/allowlist paths fail as redacted `ConfigError::Validation { kind: UnrepresentablePath }` and a missing server allowlist as `MissingRequired`; `ProvisionError::Config` wraps these (field-preserving, path-redacted) from `provision_with`. Provisioning an existing encrypted key file falls back to the installed password sources (first install wins) when `load_or_create` reports `PasswordRequired`.
- `first_run_summary_lines(role, report, identity)`: the human-readable summary lines printed by the binaries (`first run data directory: <dir> (created|reused)`, one `created:`/`kept:` line per file, `public_key=<64 lowercase hex>`); no trailing newlines.

The binaries wire this into their zero-configuration first runs; the stdout contract and what the first run deliberately does not do are described in [operations.md](operations.md#first-run).

## `shaar::config`

`ServerConfig::from_text(&str, &ServerOverrides)` and `ClientConfig::from_text(&str, &ClientOverrides)` parse and validate ktav text; `ServerConfig::from_text_with_endpoint_overrides` and `ClientConfig::from_text_with_endpoint_overrides` are additional in-memory parsing methods that apply endpoint overrides before validation; `load_server`/`load_client` read a file with a bounded asynchronous read, and the file-reading variants `load_server_with_endpoint_overrides`/`load_client_with_endpoint_overrides` do the same with endpoint overrides. Getters: `ServerConfig::{forward_target, bind, identity_key_file, allowlist_file, publish_address, address_key_file, fallback, network, program_streams, program_threads, weight, soft_streams, slow_bytes_per_second}`, `ClientConfig::{server_key_bytes, listen, server_address, key_file, identity_key_file, address_key_file, fallback, network}`. `NetworkSettings` exposes `mainline()`, `signaling()` and `ygg()` (`MainlineNetwork`, `SignalingNetwork`, `YggNetwork`). `SignalingNetwork::relay()` returns `Option<&(RelayPeerId, SocketAddr)>`; `RelayPeerId` is an owned wrapper (`FromStr`, `Display`, fixed-text `RelayPeerIdError`) with the same base58 text as the ktav field. `Fallback::{Signal, Standby}` (default `Standby`). `ConfigError::{Loading, Parsing, Validation}` with `ValidationKind`; its `Display` and `Debug` are identical and redacted. `MAX_CONFIG_BYTES` is 1 MiB. Override structs let a caller (for example a CLI) replace file values before validation; a typed override can repair an invalid file value. Fields and messages: [configuration.md](configuration.md).

## `shaar::network` (direct native layer)

This layer is a supported lower-layer choice for embedding without the facade. Its items below are the supported surface; other public paths of the crate (the CLI commands, diagnostic formatters and NAT/port-measurement helpers) are not part of the supported embedding surface.

- `ALPN = b"shaar/tcp/2"`.
- `Limits::new(sessions: usize)`: 1 to 32, else `NetworkError::InvalidLimits`; `Limits::default()` is 32. The slots are shared by outbound handshakes and returned sessions. The same limit is the per-endpoint cap for concurrently driven inbound handshakes before authentication; parked handshakes hold no slots. From half of that cap a native dial from a source that has not proven its address costs one extra round trip (QUIC Retry).
- `Allowlist::new(&[PeerKey])`: at most 256 input entries (`AllowlistTooLarge`), sorted and deduplicated; `Allowlist::default()` is empty and denies everyone.
- `Endpoint::bind(&Identity, SocketAddr, Allowlist, Limits).await`: one native socket, no n0 services, no port mapping; bind addresses may be wildcard (for example `0.0.0.0:port`); the usable-unicast, non-wildcard rule applies to dial destinations (`connect`). `id() -> PeerKey`, `local_addr()`.
- `Endpoint::connect(peer: PeerKey, SocketAddr).await -> Result<Session, NetworkError>`: pins the exact server key; success proves the TLS identity, not that a later TCP request will be accepted.
- `Endpoint::accept(&mut self).await -> Result<Session, NetworkError>`: returns only fully handshaken, allowlisted peers. Inbound handshakes are driven concurrently in a pending set capped at the configured session limit, separate from the slot pool: a parked (silent or unauthenticated) Initial holds no slot, though a full pending set refuses the next arrival; from half of the set upward an unproven IP source is answered with a QUIC Retry and takes no place, and one proven IP source holds a few places at most (see [Bounds](#bounds)), so that neither forged packets nor one address can fill the set; attempts beyond the cap are refused, and so are attempts that arrive while the session pool is saturated (`Capacity`); a peer that authenticates after the pool filled up meanwhile is closed with `Capacity`. Each handshake has a 10 s deadline. `accept` is cancel-safe: dropping the future parks in-flight attempts in the endpoint and a later call completes them.
- `Endpoint::close(self).await`: waits for backend shutdown; sessions may still exist.
- `Session::peer_id() -> PeerKey`, `closed().await`, `close(self)`.
- `Session::forward(&self, TcpStream).await -> Result<ForwardStats, ForwardError>`: client side. One local TCP socket and one QUIC stream; at most 16 concurrent calls (`ForwardError::Capacity` otherwise, no queue). No application byte is read before the server status succeeded.
- `Session::serve(&mut self, target: SocketAddr, stop: impl Future).await -> Result<ServeReport, ForwardError>`: server side. `target` must be loopback with a nonzero port (`InvalidTarget`); a peer can never choose host or port. At most 16 workers; `stop` closes the session, aborts and joins the workers.
- `ForwardStats { to_peer, from_peer }`, `ServeReport { completed, failed, cancelled, bytes_in, bytes_out }` (counters saturate; the byte sums cover fully completed streams only).
- `NetworkError`: `InvalidLimits`, `AllowlistTooLarge`, `InvalidAddress`, `Capacity`, `Closed`, `Deadline`, `AccessDenied`, `PeerMismatch`, `Protocol`, `Bind`, `Connect`, `Handshake`, `Signaling`, `SignalingOperation`, `NativePath`. `ForwardError`: `InvalidTarget`, `Capacity`, `AccessDenied`, `PathUnavailable`, `TargetUnavailable`, `Protocol`, `Deadline`, `StreamReset`, `TaskFailure`, `PeerClosed`, `LimitReached`, `Io(std::io::ErrorKind)`. The `Bind`, `Connect`, `Handshake`, `Signaling`, `SignalingOperation` and `NativePath` `NetworkError` variants carry `{ kind: FailureKind }`, a non-exhaustive owned classification; match it instead of parsing display text. Peer text is never parsed into a type.
- `SignaledEndpoint`, `bind_signaling`, `bind_signaling_with_discovery`, `DiscoveryConfig`, `DiscoveredRelay` are crate-private building blocks of the signaling layer (not external API); the composed roles below remain the supported way to use the signaling layer.

Wire protocol `shaar/tcp/2`: the client writes request byte 1, the server answers one status byte (0 target connected, 1 target unavailable, 2 invalid request, 3 limit reached — status 3 carries no body: the server sends the status byte and then finishes its send direction with FIN, and the client maps it to `ForwardError::LimitReached`), unknown values fail closed, setup is bounded by 10 s. Status 0 means admitted: with a handler service the server opens no TCP connection at all, so "target connected" describes the TCP-target shape only. Application and worker stream limits are 16; the QUIC transport advertises 18 bidirectional-stream credits (16 plus margin), so a freed stream can trail its credit briefly. No unidirectional streams, no datagrams, 768 KiB per-stream and 1 MiB per-connection receive windows. TCP half-close is propagated per direction.

Server-side stream gating: a configured process budget installs a `StreamGate` (the Server identity's weighted budget account plus the local service-slot semaphore). Under a gate every admitted stream takes one of 16 local service slots, held by its worker for as long as the worker runs, and one budget charge, held by the stream (a `ServiceStream` handle kept outside its callback keeps the charge until it is dropped, also after the connection has ended: drop handles whose reads or writes fail); a finite budget affects only newly admitted streams, never streams already admitted. While all 16 slots are busy, the accept loop admits at most one additional bounded setup-only OPEN: it reads the request, is refused with status 3 at once if the budget has no room (a read-only probe, never a provisional charge), and otherwise waits inside its setup deadline for a free slot and charges at the actual admission, so a full local slot set never produces a false quota response (status 3). That extra worker never becomes a seventeenth concurrent service worker. On the Client side such a refusal propagates through the facade as `SdkError::Forward(ForwardError::LimitReached)`.

## Stream and connection windows

One stream may have 768 KiB in flight, so one forwarded connection moves at most about
126 Mbit/s at 50 ms round trip, 63 at 100 ms and 31 at 200 ms. All 16 streams of a session
share a connection window of 1 MiB. A stream whose local reader stops keeps what it has
received, up to 768 KiB, and that much of the shared window. One such stream leaves 256 KiB
to all the others together. Two leave nothing: every stream of the session waits, and a new
open ends at its setup deadline, until one reader goes on or its stream is closed. A stream
slowed by the policy below reads slowly and holds window in the same way.

## Optional stream slowdown

Slowdown is an optional policy on a constructed forwarding gate. With no policy, forwarding is unchanged. Configured admissions below the soft share are unpaced; streams admitted from the soft threshold up to (but below) the hard quota receive a shared per-stream aggregate byte-rate limiter; admissions at the hard quota receive status 3. Existing streams are not re-paced. Slowdown is a token bucket: after an idle period a stream may burst up to 8 KiB immediately, then continues at the configured rate, and the soft and hard thresholds compare the key's live streams before the new one is admitted. Policy is wired on the SDK builder as `ServerBuilder::slow(soft_streams, slow_bytes_per_second)` and in ktav configuration as the equivalent `soft_streams`/`slow_bytes_per_second` field pair; both require a budget account to be installed or attached for the Server, and configuring the pair without one is refused (`BudgetError::SlowPolicyNeedsBudget`).

## Connection settings (Direct endpoint and SDK)

`shaar::ConnectionSettings` is the shared, public settings value for Client and Server connection timing and failover. It is `#[non_exhaustive]`; use its `with_*` setters or `Default` rather than a struct literal. `Default` preserves the existing timings. The five retry values (`loss_grace_ms`, `retry_base_ms`, `retry_cap_ms`, `maintenance_cap_ms`, `max_attempts`) are `Option`s: `None` is the default of the way the role connects, with a network or Direct. A Direct Client and a Direct `Peer` refuse `loss_grace_ms` and `maintenance_cap_ms` as `NotApplicable`, because they have no second path. The constraints and defaults are in the [configuration reference](configuration.md#connection-settings-both-roles).

```rust
let settings = shaar::ConnectionSettings::default()
    .with_check_interval_ms(3_000)
    .with_path_idle_ms(7_000)
    .with_idle_ms(9_000)
    .with_loss_grace_ms(2_000)
    .with_slow_failover(true);
```

`ConnectionSettings::economical()` is a ready set for a pair that is idle for long: checks every 2.5 s instead of 1.5 s, about 40% fewer packets when both ends use it, and the same 8500 budget for the way to a payload standby, so it needs no `slow_failover`. It is for roles with a network: its grace is refused by the Direct shape, where the three intervals alone do the same. Its values are `check_interval_ms: 2500`, `path_idle_ms: 5100`, `idle_ms: 5300` and `loss_grace_ms: 700`; a configuration file can hold the same.

Pass this value to `Endpoint::bind_with_settings` after its existing bind arguments, or to a `ClientBuilder` or `ServerBuilder` with `.connection(settings)`. A `Peer` receives its settings through the Server builder before `Peer::start`. See the complete direct-server ktav example, [`server-direct.ktav`](examples/server-direct.ktav).

For a contact-specific retry override, start with `ContactRetry::default()` and use its `with_*` setters before `Peer::set_contact_retry(key, Some(retry))`; `None` gives it those of the Peer back. A value that is not set stays that of the Peer. For a contact that a Peer with a network dials at a given address, `loss_grace_ms` and `maintenance_cap_ms` have no effect. `ContactRetry` holds `loss_grace_ms`, `retry_base_ms`, `retry_cap_ms`, `maintenance_cap_ms` and `max_attempts`, with the limits below; a refused value is named by its field, and the 8500 limit holds for every contact of a Peer that has a payload standby. The values take effect with the next lane of the contact, not on a lane that stands. They last until they are cleared or the contact is forgotten, and at most 32 contacts have them. `check_interval_ms`, `path_idle_ms`, `idle_ms` and `slow_failover` stay values of the role: a Server learns which contact it speaks to only after the handshake. A Server dials nobody, so it has no retry values.

`check_interval_ms` accepts 500..=5000; iroh ignores higher checks. `path_idle_ms` must be greater than twice `check_interval_ms` and no more than 15000; iroh clamps higher path-idle settings. `idle_ms` must be greater than `path_idle_ms` and no more than 60000. Both communicating ends must set a slower `check_interval_ms` to reduce periodic checks and save traffic; each sends checks on its own schedule, so a default end keeps sending faster checks. Slower checks, or higher idle and loss-grace settings, can mean a longer interruption before a dead direct path is detected. The nominal 8500 limit applies only to payload standby: `idle_ms + check_interval_ms + loss_grace_ms` above 8500 requires `slow_failover: true`. Both ends need compatible settings and must opt in to accept that longer interruption. Direct-only roles have no payload standby budget. Settings do not change stream migration: open streams do not move to another path.

## `shaar::startup` (composed roles)

This layer is a supported lower-layer choice for embedding the composed roles directly; the signature companions `StreamHandler`, `YggStartFailure` and `PolicyConfig` are supported because they occur in the public signatures here.

`ServerRole::new(ServerConfig, &Identity, Allowlist, Limits, RoleOptions) -> Result<ServerRole, StartupError>` validates options, performs no I/O, and attaches the validated budget fields of the configuration itself. It reconciles or installs `program_streams` and `program_threads` using the same atomic transaction rules as `ProgramTotals`, registers the identity at the configured `weight`, and applies any slowdown pair to that registration; an attachment failure is returned as `StartupError::Budget(BudgetError)`. For this composed lower-level role, use `ServerRole::new` without a second attachment. The public hook is for the separate direct/config-file serving path; SDK facade and CLI builder paths that already attach use an internal constructor to avoid doing the attachment twice. `ClientRole::new(ClientConfig, &Identity, Limits, RoleOptions)` performs no budget attachment. Then, on either role:

1. `start().await`: preflight (needs the `network` object), Mainline/signaling/Yggdrasil/native startup; resumable if cancelled; a failed start keeps what it acquired so `shutdown()` can roll it back.
2. `run(&mut Pin<&mut impl Future<Output = ()>>).await`: serves until the supplied shutdown future completes (`Ok`) or a terminal error occurs (`Err(StartupError)`).
3. `shutdown().await`: joined, ordered close; call it after `run` returns on every path, including errors. Dropping a role is only a best-effort fallback.

`RoleOptions::default()` sets `policy` to `None`: each ClientRole and ServerRole derives policy fields from its own connection settings. The field type is `Option<shaar::startup::PolicyConfig>`. Setting `policy: Some(policy)` replaces those policy fields exactly, even when `policy` is `PolicyConfig::default()`; it is not treated as an omitted/default sentinel. Both choices are subject to the same policy field limits and role connection-setting validation. For a role with payload standby, validation also enforces the nominal 8500 ms interruption budget using that role's `idle_ms` and `check_interval_ms` plus the selected policy's `loss_grace`; `slow_failover` opts into exceeding the budget. The 8500 ms budget does not apply when the role has no payload standby. See [operations.md](operations.md#path-modes) for path-policy behavior. The roles are not `Send`. `ServerRole::with_stream_budget(budget)` returns `Result<Self, BudgetError>` and checks that the opaque registration belongs to this Server's identity immediately; a registration for another identity returns `BudgetError::IdentityMismatch` before start I/O. A role built by `ServerRole::new` already attaches the configuration budget and does not need this method. The public `attach_server_budget` hook is for the separate direct/config-file serving path, not an additional step for `ServerRole::new`; matching same-identity, same-weight registrations do not inherently conflict, while a conflicting live weight does. See [Program-wide stream budget](#program-wide-stream-budget) for the SDK builder and config-file attachment paths. Server `Limits` of 32 and a client `Limits` of 1 mirror the binaries. `StartupError` variants are listed with their messages in [operations.md](operations.md#error-messages-and-recovery); most errors name stages and fields, never values (`TooManyAppPeers` includes the numeric count), and the table is not an exhaustive enum reference (it also omits, for example, `InvalidPolicy`, `BootstrapUnresolved` and `BootstrapDns`). `TooManyAppPeers` reports the raw entries supplied to preflight (`raw application-peer entries: <N> exceeds the composed startup bound of 256`); the facade deduplicates peer lists before preflight, and its allowlist builder accepts at most 256 inputs before deduplication, so a facade Server does not reach this bound. Of the allowed keys at most 16 hold a [fallback place](#fallback-places). A Yggdrasil key-in-use failure is also reported; the binaries append `; joined close failed: <error>` when the shutdown that follows a primary error also fails (the facade returns the primary error alone). Exact display texts of the startup errors include `path policy configuration rejected` (`InvalidPolicy`), ``no bootstrap host of `network.mainline.bootstrap` could be resolved`` (`BootstrapUnresolved`), and `Yggdrasil start failed: key already in use by a live transport` (`Ygg(YggStartFailure::KeyInUse)`).

Multi-instance use from one process is verified by the in-crate fixtures: two composed Servers with keys, allowlists, services and handles of their own run in one process against a shared bootstrap, and a second composed role with a live key is refused. Through this layer the refusal reads `Yggdrasil start failed: key already in use by a live transport`; the facade answers `SdkError::Address(AddressError::KeyInUse)`. The fixtures do not prove detached composed or key-only discovery across processes.

The binaries wire exactly this sequence, plus signal handling and error printing, in each binary's `src/cli/lib.rs` (`main.rs` delegates to it). **Verified**: the real binaries in CI. **Unverified**: use of the composed roles from a third-party crate. See the detached-consumer recipe above for the narrower Direct loopback facade path covered by the CI acceptance case; composed roles from a third-party crate remain unverified.

### The state of a connection

`watch_connection` gives a view of the connection to one contact, and `connection_snapshot` one sample of it: on a `RunningClient` for its Server, on a `RunningServer` and on a `Peer` for a key. A view follows the contact from path to path and over reconnects. On a `Peer` it shows the lane that this side opened and, while that has no open link, the session that the other side opened.

| Field | Meaning |
|---|---|
| `state` | `Open`: a link is up. `Waiting`: none is up now, one may come. `Ended`: the connection or its role is gone for good. |
| `path` | The path in use. On the side that opens streams it is the path of the next stream. A Server does not choose it: there it is the direct path while a direct session of the key is open, else the standby. |
| `last_close_reason` | `None` while open. Otherwise, the last nonempty printable ASCII prefix observed in a **remote** QUIC application close, up to 64 bytes, stopping at the first nonprintable byte. A local close or transport failure supplies no text. Treat retained text as untrusted; it may describe an earlier disconnect. |
| `usable_paths` | The paths that have an open link. |
| `rtt` | The round trip of the path in use. |
| `tx_datagrams`, `rx_datagrams` | Datagrams sent and received on that link since it was opened. |
| `silence` | How long ago a sample last saw the received counter move. It is as exact as the samples are frequent, and it grows when the other side is cut off. |

A value that is not known is absent, and no address is shown. `changed().await` returns when anything but the growing silence changes, and at once when the view has ended.

A view keeps no connection alive. Reading it costs no traffic and starts no task, because it only reads counters that the transport keeps anyway; `changed()` reads them four times a second while it is awaited, since the transport tells nobody when they move.

### Connection actions

The action methods on a `Peer` are async and return `Result<(), shaar::ConnectionActionError>`. They route to an existing outbound destination lane (Direct or key-only) and never create one. A missing or ended lane gives `NotConnected`; `Ended` means that this Peer or its Server was asked to stop or has ended. `RunningClient` exposes the same actions without the leading key.

- `try_direct(key)` requests a new native attempt. It starts the search over: a configured `server_address` that an earlier failure or loss set aside is dialed again. Success means the request was accepted, not that the link came up. Watch the connection for the result. An existing native link gives `AlreadyDirect`. Each Client role (Direct or composed) and each Peer destination lane accepts at most four requests in a rolling 60 seconds, at least one second apart (`RateLimited`).
- `prefer(key, path)` favors `StreamPath::Native` or `StreamPath::YggdrasilStandby` for future streams; `prefer_automatic(key)` clears the preference. Existing streams do not move. `GenericBackup` and standby without standby support give `UnsupportedPath`. Native and automatic preference on a Direct lane are accepted as no-ops.

`pause_contact(key)`, `resume_contact(key)` and `is_contact_paused(key)` on a `RunningServer`, a `ServerControl` and a `Peer` are synchronous and pause one contact:

- New sessions and control connections of the key are refused as those of an unknown key. A session that is up and its streams go on until they end or the program closes them with `close`.
- The key keeps its access, its place and its rotation, and other keys see nothing. The pause is not saved: it ends with the Server and with the removal of the key.
- A `Peer` does not dial the contact either. `connect` answers `SdkError::Peer(PeerError::ContactPaused)` at once and builds no lane, and an open that still waits ends the same way. A key-only lane whose link ends in the pause dials again after the resume.
- Pausing twice is a success. A key that is not in the allowlist gives `AccessError::UnknownKey`; the query answers `false` for it.

`close(key, reason)` on a Peer attempts to close its live inbound session and, when a destination lane exists, sends the same action to that lane. On a Direct lane this closes the live Direct session; on a key-only lane it closes its outbound route owner. If one side has no connection but the other closes successfully, the Peer action succeeds. With neither live, it returns `NotConnected`. A dial under way on that lane ends too, which is a success. This is not `forget` or a ban; a later open can reconnect.

| Handle | What closes and what can reconnect |
|---|---|
| Direct `RunningClient` | Closes the session, or ends a dial under way, but keeps the Client and observer alive (`Waiting`); with neither the answer is `NotConnected`. The next stream open or accepted local TCP connection triggers a redial. `try_direct()` requests one immediately. A failed redial ends the Client. |
| Composed `RunningClient` | Releases the current routes but keeps the dialers. It can reconnect automatically, without another open. Use `request_stop()` to stop it. |
| `RunningServer` | Closes registered inbound sessions for that key only. Admission is unchanged, so the contact can reconnect. A key without a registered inbound session gives `NotConnected`. |
| `Peer` | Attempts the Server close and, when a destination lane exists, closes its outbound Direct session or key-only route owner. Either side alone can suffice. The next open can rebuild the owner. This is not `forget` or a ban. |

The reason must be 0–64 printable ASCII bytes (space through `~`), otherwise `InvalidReason`. Connected paths, including composed outbound paths, send it as a QUIC application close reason. Over a punched path the socket stays open for the close for at most one second, and a Client or Server that stops waits for that. Success does not confirm remote delivery. A local `close()` does not set your own `last_close_reason`.

A Client `close()` interrupts pending `connect()` and `connect_with_path()` calls with `SdkError::Closed`. A key-only lane handles actions even while waiting for a route or stream setup. Preference changes and `try_direct` do not restart that open. A Peer `close()` ends every open of that key that still waits, for its lane, its route or its record, with `SdkError::Closed`, and none of them is tried again; a later open is served as usual. The lane keeps its preference and `try_direct` request history across owner replacement, including after `close()`.

`Busy` can mean a full action queue or a native attempt in progress. `NotConnected` means that the role runs and there is no connection to act on; a later open can bring one. `Ended` means that the role has ended or was asked to stop.

## Bounds

The bounds an embedding program can meet, in this one table. "Setting" names what changes a bound; "—" means it is fixed.

| Bound | Value | Setting | At the bound |
|---|---|---|---|
| Destinations of a `Peer` | 16, at most 32 | `Peer::start_with_limit` | `PeerError::LimitReached { limit }` |
| Live addresses of an `AddressRegistry` | 8, at most 32 | `with_live_limit` | `AddressError::LiveLimit` |
| Ended registry entries kept | 32 | — | the lowest ids are dropped |
| Live Servers of one key in a process | 1 | — | `AddressError::KeyInUse` |
| Live composed roles of one key in a process | 1 | — | `AddressError::KeyInUse` |
| Allow list, built or read from a file | 256 entries (`AllowList::MAX_ENTRIES`), 16,896 bytes | — | `AllowListError::TooMany` or `TooLarge` |
| Live key table of a running Server | 256 keys | — | `AccessError::KeyLimit` |
| [Fallback places](#fallback-places) (punch, Yggdrasil standby, relay carrier) | 16 | `fallback_priority` names who holds them | the other keys: native QUIC and control channel only, no typed refusal |
| Live data sessions of a Server, inbound and by-key outbound | 32 | — (a lower-level `ServerRole`: 1 to 32) | refused; a by-key dial answers `ForwardError::Capacity` |
| Pending inbound handshakes; parked hit resumes | the session limit, each (at least 8 for the handshakes of the native endpoint: a failed or refused attempt keeps its place until the engine lets the connection go, a few seconds); from half of it an unproven IP source gets a QUIC Retry and no place, and one proven IPv4 address or IPv6 /64 holds at most a quarter of it, at least 2 and less than all (8 of 32) | — | refused; dropped |
| Live data sessions of one client key | 8 (`MAX_SESSIONS_PER_KEY`), [details](#per-key-session-limit) | — | closed after the handshake, without the denial code |
| Live sessions of one Client endpoint | 1 | — | a composed Client's native and standby sessions are on two endpoints |
| Streams per session, and handler calls of a session at once | 16 | — | refused, no queue |
| QUIC windows | receive 768 KiB per stream and 1 MiB per connection; send 1 MiB | — | backpressure; [stopped readers](#stream-and-connection-windows) |
| Native idle timeout; keepalive; handshake; stream setup | 5 s; 1.5 s; 10 s; 10 s | — | the session or the open fails |
| Control connections | 4 per Server, 1 per contact | — | closed for capacity; a Client asks up to 4 times |
| Queued connection actions | 8 per Client role or Peer destination lane, separate from opens | — | `Busy` |
| Accepted `try_direct` requests | 4 per rolling 60 s per Client role or key-only Peer lane, at least 1 s apart | — | `RateLimited` |
| `close` reason | 0–64 printable ASCII bytes | — | `InvalidReason` |
| Queued opens of one `Peer` lane | 8 | — | the open waits |
| Held sessions of one by-key lane | 2, the standby included | — | the oldest is given up and its streams are cut |
| Rotation requests of one `Peer` at once | 4 | — | the request waits |
| Rotation request by key with a Yggdrasil standby: native path alone; end of the standby | 10 s; 20 s | the caller's own timeout around the call | Yggdrasil starts beside the native path, which keeps its own bounds; the lookup's `PeerError` if the lookup gave no candidate and Yggdrasil reached nobody |
| By-key record lookup; route wait; Direct connect | 30 s; 20 s; 3 attempts of 12 s | the caller's own timeout around the call | `PeerError::LookupFailed`; `ForwardError::Deadline`; a `Peer` answers `PeerDown` |
| Local forwards and queued opens of a `RunningClient` | 16; 8 | — | waits |
| Server event channel | 16 | — | `Lagged`; `state()` stays right |
| Contacts and groups of one rotation plan | 64 and 32, at most 256 and 32 | `RotationRequest::bounds` | `PlanError` |
| Rotation journal | 64 rotations, 2048 entries, 32 groups and 256 contacts per rotation, 1 MiB (a sealed file: the mark and 4096 bytes more); 64 queued calls | — | `RotatorError::Limit`; `Busy` for the queue |
| Rotation window | at most 30 days, no default | the `window` of `begin` | `RotatorError::Window` |
| Rotation proof validity | 5 minutes, from 1 second to 1 hour | `rotation_proof_validity` | `build` refuses another value |
| Confirmation hook; target future; publish gate | 3 s; 60 s; 60 s | — | refusal, the offer stays; asked again later; a `GroupFailure` |
| [Program totals](#program-wide-stream-budget) of streams and threads; weights; slowdown | no cap unless installed; a thread total is at least 4 | `ProgramBudget`, `budget`, `slow` | `ForwardError::LimitReached`; `BudgetError` |
| Work accounts; work tasks | 64 Server keys and one Client class; 16,384 | — | refused |
| Framed message | 1 MiB (`DEFAULT_MAX_FRAME`) | `Framed::with_max` | `FrameError::TooLarge` |
| Composed network | 1 to 4 bootstrap entries, 1 to 4 Yggdrasil peers (none is valid for a Server that listens), 4 addresses per record, configuration file 1 MiB | `NetworkSpec`, configuration file | configuration error |

## Appendix: detached Direct consumer checkout

Read [step 0](#step-0-set-up-the-build) first: it names what this recipe changes. The recipe assumes the product checkout is at `../shaar-stack`, with its [source trees prepared](#prepare-the-sources) under `target/` (CI does it with the prepare-sources action), and an independent consumer application is at `../shaar-sdk-consumer`. The consumer has its own workspace and lockfile; it is not a member of the product workspace. The consumer manifest is not hand-written: the product root `Cargo.toml` owns the `[patch.crates-io]` table that redirects crates-io dependencies to the prepared source trees under `target/`, and the consumer workspace must carry the same patch entries rebased to its own location, plus a `shaar` path dependency on the product's `crates/shaar` and a `tokio` requirement declaration (the compatible-range floor described in [step 0](#step-0-set-up-the-build)). Generate it by running, from the product checkout root:

```sh
python -I .github/actions/prepare-sources/sdk-consumer/render_consumer_manifest.py Cargo.toml ../shaar-sdk-consumer/Cargo.toml
```

The helper reads the product root manifest and writes the consumer `Cargo.toml` with every `[patch.crates-io]` entry rebased to a forward-slash path. It fails with a nonzero status, and writes nothing, when the table is missing or empty, when an entry or another patch source carries more than a plain `path` (the helper cannot copy it faithfully), or when a patch target is absent: the message names the missing path and says that the product sources must be prepared first. It never falls back to the crates.io registry. It also never overwrites: when the output file already exists it fails and leaves that file byte-for-byte unchanged, so for an existing application use [the steps for it](#add-the-sdk-to-an-existing-application) instead. CI runs this recipe on every change of the fixture, in a consumer directory whose name contains a space and which is not the checked-in fixture directory. Use a binary root beginning with `#![forbid(unsafe_code)]`. To demonstrate the bounded public API path, copy `../shaar-stack/.github/actions/prepare-sources/sdk-consumer/src/main.rs` to `src/main.rs`. It starts an in-process handler Server and a Client explicitly configured for `Network::Direct`, exchanges and compares 300,000 exact binary bytes, reports a nonzero mismatch error, then shuts down Client before Server. With the product sources prepared, from the consumer application directory generate and verify its lock without hand-writing it:

```sh
set -e
cp ../shaar-stack/Cargo.lock Cargo.lock
cargo metadata --format-version 1 >/dev/null
python -I ../shaar-stack/.github/scripts/tests/notice_tests/sdk_consumer_lock.py --product-lock ../shaar-stack/Cargo.lock --consumer-lock Cargo.lock --root-package shaar-sdk-consumer
cargo build --locked
cargo run --locked
```

The metadata step resolves the complete consumer graph and updates the copied lock without compiling. The checker then requires every non-root consumer package to match the product lock's name, version, source and checksum, and confirms the root depends on `shaar`; the consumer-only root is ignored. If it fails, stop and resolve the lock before building. The first build is therefore locked and runs only after the graph passes. It accepts only this bare application: any other dependency fails it. **CI acceptance scope:** the program above covers only public-facade Direct loopback with an in-process handler and an exact byte exchange. It does not verify composed networking, discovery, external service forwarding, or publication/install from a registry; the composed example of the next paragraph is a separate case of the same fixture. The fixture's lockfile is CI-generated and is not checked in.

The runnable example [`examples/composed.rs`](../../.github/actions/prepare-sources/sdk-consumer/examples/composed.rs) of the CI fixture, together with its product-side driver, is designed to verify composed discovery: that a detached application using the public facade can discover and reach its in-process handler through a controlled Mainline record. Evidence is claimed only for a candidate whose CI run prints the exact receipt `SDK_CONSUMER_COMPOSED_OK` on BOTH Ubuntu and Windows; CI run 51108188583 (source `d0a5beb3`) printed it on both. The same composed example also exercises `connect_with_path()` and, after a verified exact exchange, reports the payload path on the exact line `SDK_CONSUMER_COMPOSED_PATH=native` (this fixture's Client uses `Fallback::Signal`, so the only possible path is native). Raw `ServerRole`/`ClientRole` use from a third-party crate remains unverified.

## Appendix: root declarations

```text
shaar-root-declarations
module config
module identity
module network
module startup
export identity::Identity
export network::ConnectionActionError
export network::ConnectionObserver
export network::ConnectionSnapshot
export network::ConnectionState
export network::DEFAULT_MAX_FRAME
export network::FrameError
export network::FrameReader
export network::FrameWriter
export network::Framed
export network::SendStart
export network::ServiceStream
export startup::facade::AccessError
export startup::facade::AddressError
export startup::facade::AddressId
export startup::facade::AddressInfo
export startup::facade::AddressRegistry
export startup::facade::AllowAction hidden
export startup::facade::AllowList
export startup::facade::AllowListError
export startup::facade::BudgetError
export startup::facade::Client
export startup::facade::ClientBuilder
export startup::facade::ClientStatus
export startup::facade::ConnectionSettings
export startup::facade::Contact
export startup::facade::ContactProgress
export startup::facade::ContactRetry
export startup::facade::ContactState
export startup::facade::ControlError
export startup::facade::DEFAULT_LIVE_LIMIT
export startup::facade::Domain
export startup::facade::GroupFailure
export startup::facade::GroupStatus
export startup::facade::Grouping
export startup::facade::HARD_LIVE_LIMIT
export startup::facade::HARD_PEER_LIMIT
export startup::facade::Handler
export startup::facade::JournalSeal
export startup::facade::KeyAccess
export startup::facade::KeyError
export startup::facade::KeyRotationProof
export startup::facade::ListenerState
export startup::facade::LogSink
export startup::facade::MAX_PEERS
export startup::facade::Network
export startup::facade::NetworkSpec
export startup::facade::NodeStatus
export startup::facade::OpenedStream
export startup::facade::Peer
export startup::facade::PeerError
export startup::facade::PeerKey
export startup::facade::PeerTarget
export startup::facade::PlanError
export startup::facade::ProgramBudget
export startup::facade::ProgramTotals
export startup::facade::PublicationFailure
export startup::facade::PublicationOutcome
export startup::facade::RelayHandle
export startup::facade::RelayLimits
export startup::facade::RelayService
export startup::facade::RelayStatus
export startup::facade::RotationBounds
export startup::facade::RotationConfirm
export startup::facade::RotationError
export startup::facade::RotationFailure
export startup::facade::RotationGroup
export startup::facade::RotationHost
export startup::facade::RotationNotice
export startup::facade::RotationOffer
export startup::facade::RotationOfferError
export startup::facade::RotationPhase
export startup::facade::RotationPlan
export startup::facade::RotationRequest
export startup::facade::RotationStage
export startup::facade::RotationStatus
export startup::facade::RotationTarget
export startup::facade::RotationView
export startup::facade::Rotator
export startup::facade::RotatorError
export startup::facade::RunningClient
export startup::facade::RunningServer
export startup::facade::SdkError
export startup::facade::Server
export startup::facade::ServerBudget
export startup::facade::ServerBuilder
export startup::facade::ServerControl
export startup::facade::ServerEvent
export startup::facade::Service
export startup::facade::ServingState
export startup::facade::SessionClose
export startup::facade::ShareCodeError
export startup::facade::Signature
export startup::facade::StreamPath
export startup::facade::TargetFailure
export startup::facade::TargetRequest
export startup::facade::TargetServer
export startup::facade::VerifiedRotation
export startup::facade::allowlist_command hidden
export startup::facade::plan_rotation
```
