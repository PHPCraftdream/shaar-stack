#![forbid(unsafe_code)]
//! Programs that hold their own key and contacts, on the public SDK only, in the Direct
//! shape on loopback. An owner with the contacts Bob and Carol moves Bob, and only Bob, to
//! a new key; then every program stops and comes back from its state directory.
//!
//! Run it with a directory that does not exist yet:
//! `cargo run --example contacts -- contacts-state`. The tests of `shaar` run it too
//! (`startup::facade::tests::guide`).
//!
//! The key files here are NOT encrypted. `shaar::identity::provision::encrypt_key`
//! encrypts one, and `Identity::load_with_password` opens it.

use std::collections::HashMap;
use std::error::Error;
use std::future::Future;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use shaar::identity::Identity;
use shaar::network::{ForwardError, NetworkError};
use shaar::{
    AllowList, Contact, ContactProgress, ContactState, Framed, Grouping, Peer, PeerKey, PeerTarget,
    RotationBounds, RotationHost, RotationNotice, RotationRequest, RotationStage, RotationTarget,
    Rotator, RunningServer, SdkError, Server, ServerBuilder, ServerControl, ServiceStream,
    TargetFailure, TargetRequest, TargetServer, plan_rotation,
};
use tokio::io::AsyncWriteExt;

type Failure = Box<dyn Error + Send + Sync>;

/// How long the contacts have to accept a move.
const WINDOW: Duration = Duration::from_secs(60 * 60);
/// The one bound of the whole run.
const BOUND: Duration = Duration::from_secs(90);

/// Runs everything in the state directory `root`, which must not exist yet.
pub async fn run(root: PathBuf) -> Result<(), Failure> {
    let story = async {
        let made = root.clone();
        blocking(move || std::fs::create_dir(made)).await?;
        first_run(&root).await?;
        restart(&root).await
    };
    tokio::time::timeout(BOUND, story).await?
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let root = std::env::args_os()
        .nth(1)
        .ok_or("usage: contacts <new state directory>")?;
    run(root.into()).await?;
    println!("SDK_CONTACTS_OK");
    Ok(())
}

/// Makes the keys and contact files, talks, and moves Bob to a new key.
async fn first_run(root: &Path) -> Result<(), Failure> {
    let owner_dir = root.join("owner");
    let bob_dir = root.join("bob");
    let carol_dir = root.join("carol");
    let owner_code = new_program(owner_dir.clone()).await?;
    let bob_code = new_program(bob_dir.clone()).await?;
    let carol_code = new_program(carol_dir.clone()).await?;
    // Share codes are what one program shows and another one reads.
    add_contact(&owner_dir, &bob_code).await?;
    add_contact(&owner_dir, &carol_code).await?;
    add_contact(&bob_dir, &owner_code).await?;
    add_contact(&carol_dir, &owner_code).await?;

    let directory = Directory::default();
    let owner = OwnerProgram::start(owner_dir, &directory).await?;
    // Each contact dials the key it read from its own file.
    let (bob, bob_knows) = contact_program(&bob_dir, &directory).await?;
    let (carol, carol_knows) = contact_program(&carol_dir, &directory).await?;
    greet(&bob, directory.target(bob_knows)?).await?;
    greet(&carol, directory.target(carol_knows)?).await?;
    greet(&owner.home, directory.target(bob.address())?).await?;

    let id = offer_move(&owner, bob.address(), carol.address()).await?;
    accept_move(&bob, bob_knows, &bob_dir, &directory).await?;
    // The owner's view follows the acceptance.
    let moved = [(bob.address(), ContactProgress::Moved)];
    let mut view = owner.rotator.watch();
    view.wait_for(|view| {
        view.rotations.iter().any(|rotation| {
            rotation.id == id
                && rotation.stage == RotationStage::Finished
                && rotation.groups.iter().all(|group| group.contacts == moved)
        })
    })
    .await?;
    let notice = carol.ask_rotation(directory.target(carol_knows)?).await?;
    check(notice == RotationNotice::NotOffered, "Carol gets no offer")?;

    stop(bob).await?;
    stop(carol).await?;
    owner.stop().await
}

/// Comes back from the state directories alone: Bob is on the new key, Carol on the old one.
async fn restart(root: &Path) -> Result<(), Failure> {
    // Every port is new, so the address table starts empty.
    let directory = Directory::default();
    let owner = OwnerProgram::start(root.join("owner"), &directory).await?;
    let bob_dir = root.join("bob");
    let (bob, old) = contact_program(&bob_dir, &directory).await?;
    let (carol, carol_knows) = contact_program(&root.join("carol"), &directory).await?;
    let new = PeerKey::from_share_code(load(bob_dir.join("moved-to.txt")).await?.trim())?;

    greet(&bob, directory.target(new)?).await?;
    greet(&carol, directory.target(carol_knows)?).await?;
    refused(&bob, directory.target(old)?).await?;

    stop(bob).await?;
    stop(carol).await?;
    owner.stop().await
}

/// Where a key is dialed. The Direct shape has no lookup, so an application keeps this
/// table itself, and the ports change at every start.
#[derive(Clone, Default)]
struct Directory(Arc<Mutex<HashMap<PeerKey, SocketAddr>>>);

impl Directory {
    fn enter(&self, key: PeerKey, address: Option<SocketAddr>) -> Result<(), Failure> {
        let address = address.ok_or("a started Server has no address")?;
        lock(&self.0).insert(key, address);
        Ok(())
    }

    fn target(&self, key: PeerKey) -> Result<PeerTarget, Failure> {
        let address = lock(&self.0).get(&key).copied();
        let address = address.ok_or("no address is known for the key")?;
        Ok(PeerTarget::direct(key, address))
    }
}

/// What the owner's [`Rotator`] asks about, and where it gets the Servers of new keys.
struct Owner {
    dir: PathBuf,
    directory: Directory,
    /// Every running address of the owner.
    running: Mutex<HashMap<PeerKey, ServerControl>>,
    /// The Servers of new keys: started for the rotator, stopped by the owner.
    targets: Mutex<Vec<RunningServer>>,
}

impl Owner {
    fn control(&self, key: PeerKey) -> Option<ServerControl> {
        lock(&self.running).get(&key).cloned()
    }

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
            return Ok(TargetServer { key, control });
        }
        let allow = AllowList::new(request.contacts)?;
        let server = echo(identity, allow).build()?.start().await?;
        self.directory.enter(key, server.local_addr())?;
        let control = server.control();
        lock(&self.running).insert(key, control.clone());
        lock(&self.targets).push(server);
        Ok(TargetServer { key, control })
    }
}

struct Host(Arc<Owner>);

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

/// The owner's program from one start to its stop.
struct OwnerProgram {
    owner: Arc<Owner>,
    rotator: Rotator,
    /// The first address, which the contacts know.
    home: Peer,
}

impl OwnerProgram {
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
        lock(&owner.running).insert(home.address(), home.server_control());
        for &id in &pending {
            rotator.advance(id).await?;
        }
        Ok(Self {
            owner,
            rotator,
            home,
        })
    }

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
}

/// The rotations to advance after a start: unfinished, or with a moved contact.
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
    let plan = plan_rotation(&RotationRequest {
        source: owner.home.address(),
        contacts: &contacts,
        chosen: &[bob],
        grouping: Grouping::PerContact,
        targets: &[RotationTarget::Fresh],
        bounds: RotationBounds::DEFAULT,
    })?;
    let id = owner.rotator.begin(plan, WINDOW).await?;
    // Starts the Server of the new key, admits Bob on it, then records and gives the offer.
    owner.rotator.advance(id).await?;
    Ok(id)
}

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

/// A Server that admits `allow` and sends every framed message back.
fn echo(identity: Identity, allow: AllowList) -> ServerBuilder {
    Server::builder(identity)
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

async fn start(builder: ServerBuilder, directory: &Directory) -> Result<Peer, Failure> {
    let peer = Peer::start(builder.build()?).await?;
    directory.enter(peer.address(), peer.local_addr())?;
    Ok(peer)
}

async fn stop(mut peer: Peer) -> Result<(), Failure> {
    peer.request_stop();
    peer.wait().await?;
    Ok(())
}

/// Bob or Carol from its state directory, and the key of its one contact, the owner.
async fn contact_program(dir: &Path, directory: &Directory) -> Result<(Peer, PeerKey), Failure> {
    let identity = Identity::load(dir.join("key")).await?;
    let contacts = AllowList::read(dir.join("contacts.txt")).await?;
    let owner = *contacts.keys().first().ok_or("the contact file is empty")?;
    let peer = start(echo(identity, contacts), directory).await?;
    Ok((peer, owner))
}

/// One message to the Server at `to`, which sends it back.
async fn greet(from: &Peer, to: PeerTarget) -> Result<(), Failure> {
    let mut framed = Framed::new(from.connect(to).await?.into_stream());
    framed.send(b"hello").await?;
    let mut reply = Vec::new();
    let answered = framed.recv_into(&mut reply).await?;
    check(answered && reply == b"hello", "the message is not echoed")?;
    framed.into_inner().shutdown().await?;
    Ok(())
}

/// A moved contact gets no data session on the old key.
async fn refused(from: &Peer, to: PeerTarget) -> Result<(), Failure> {
    match from.connect(to).await {
        Err(
            SdkError::Network(NetworkError::AccessDenied)
            | SdkError::Forward(ForwardError::AccessDenied),
        ) => Ok(()),
        Err(other) => Err(other.into()),
        Ok(_) => Err("the old key still serves a moved contact".into()),
    }
}

/// A new state directory with its own key; gives the share code of that key.
async fn new_program(dir: PathBuf) -> Result<String, Failure> {
    let made = dir.clone();
    blocking(move || std::fs::create_dir(made)).await?;
    let identity = Identity::load_or_create(dir.join("key")).await?;
    Ok(PeerKey::of(&identity).to_share_code())
}

/// Adds the key behind `code` to the contact file of `dir`, in the allowlist format.
async fn add_contact(dir: &Path, code: &str) -> Result<(), Failure> {
    let key = PeerKey::from_share_code(code)?;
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

async fn load(path: PathBuf) -> Result<String, Failure> {
    blocking(move || std::fs::read_to_string(path)).await
}

/// Writes a state file so that a crash leaves the old content or the new one.
async fn save(path: PathBuf, text: String) -> Result<(), Failure> {
    blocking(move || {
        let staged = path.with_extension("new");
        let mut file = std::fs::File::create(&staged)?;
        std::io::Write::write_all(&mut file, text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&staged, &path)
    })
    .await
}

/// File work, off the async threads.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T, Failure> {
    Ok(tokio::task::spawn_blocking(work).await??)
}

fn check(holds: bool, failure: &'static str) -> Result<(), Failure> {
    if holds { Ok(()) } else { Err(failure.into()) }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
