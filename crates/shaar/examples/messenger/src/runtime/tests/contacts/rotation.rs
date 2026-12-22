//! The rotation seam on the SDK's loopback network, over the sealed journal of a real state
//! folder.

use std::fs::{self, OpenOptions};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::time::Duration;

use shaar::identity::KeyCost;
use shaar::network::{ForwardError, NetworkError};
use shaar::{
    AllowList, Contact, ContactState, Grouping, JournalSeal, Peer, PeerKey, PeerTarget,
    RotationBounds, RotationNotice, RotationPlan, RotationRequest, RotationTarget, RotatorError,
    SdkError, Server, ServiceStream, ServingState, plan_rotation,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use super::super::{App, QUEUE, identity, key, launch, lock, start, within};
use super::{named, page_address};
use crate::bridge::{Action, AddressState, ErrorCode, EventBody, decode_event};
use crate::runtime::data::{
    Journal, MemoryClock, MemoryPicker, Record, Revision, Saved, StoreError,
};
use crate::runtime::net::{
    Directory, Host, KeyGroup, Net, Progress, RotationId, Rotations, SdkNet,
};
use crate::runtime::{Runtime, RuntimeHandle};
use crate::store::Store;
use crate::store::disk::RealDisk;
use crate::store::journal::FileJournal;

pub(super) const WINDOW: Duration = Duration::from_secs(7 * 24 * 60 * 60);
pub(super) const COST: KeyCost = KeyCost {
    memory_kib: 8,
    passes: 1,
    lanes: 1,
};

/// A folder of one case, removed at its end.
pub(super) struct Folder(pub(super) PathBuf);

impl Folder {
    pub(super) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("shaar-messenger-rotation-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("a new temporary folder");
        Self(path)
    }

    pub(super) fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    pub(super) fn made(&self) -> Store<RealDisk> {
        Store::create(RealDisk::new(self.state()), None, COST).expect("the store is made")
    }

    pub(super) fn reopened(&self) -> Store<RealDisk> {
        Store::unlock(RealDisk::new(self.state()), None).expect("the state folder is free")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A network with the rotation journal of `store`, and the journal's file.
pub(super) fn net_over(store: &Store<RealDisk>, directory: &Directory) -> (SdkNet, PathBuf) {
    let (file, seal) = store.rotation_journal().expect("the state folder is there");
    let net = SdkNet::direct(directory.clone()).with_rotations(file.clone(), seal);
    (net, file)
}

pub(super) async fn opened(net: &SdkNet) -> Rotations {
    within(net.open_rotations())
        .await
        .expect("the network keeps a journal")
        .expect("the journal opens")
}

/// A contact of its own: a raw SDK `Peer`, not a host of the application.
pub(super) async fn raw_peer(case: u8, index: u8, knows: PeerKey) -> Peer {
    let server = Server::builder(identity(case, index))
        .allow(AllowList::new([knows]).expect("the list is valid"))
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .handler(|_: PeerKey, _: ServiceStream| std::future::ready(()))
        .build()
        .expect("the Server builds");
    within(Peer::start(server)).await.expect("the Peer starts")
}

pub(super) async fn gone(mut peer: Peer) {
    peer.request_stop();
    within(peer.wait()).await.expect("the Peer stops");
}

pub(super) fn dialed(directory: &Directory, key: PeerKey) -> PeerTarget {
    let address = directory.get(key).expect("a started host has an address");
    PeerTarget::direct(key, address)
}

/// `contact` moves from `source` to the new key `target`.
pub(super) fn plan(source: PeerKey, contact: PeerKey, target: PeerKey) -> RotationPlan {
    let contacts = [Contact {
        key: contact,
        state: ContactState::Active,
    }];
    plan_rotation(&RotationRequest {
        source,
        contacts: &contacts,
        chosen: &[contact],
        grouping: Grouping::OneNewKey,
        targets: &[RotationTarget::Key(target)],
        bounds: RotationBounds::DEFAULT,
    })
    .expect("the plan is valid")
}

/// Where the contacts of the one rotation stand.
fn progress(rotations: &Rotations) -> Vec<Progress> {
    rotations.view()[0].groups[0]
        .contacts
        .iter()
        .map(|&(_, progress)| progress)
        .collect()
}

pub(super) fn holds(bytes: &[u8], word: &[u8]) -> bool {
    bytes.windows(word.len()).any(|held| held == word)
}

#[tokio::test]
async fn a_contact_moves_through_the_seam_and_a_reopen_shows_the_same() {
    let folder = Folder::new();
    let store = folder.made();
    let directory = Directory::default();
    let (net, file) = net_over(&store, &directory);
    let rotations = opened(&net).await;
    let contact = key(95, 3);
    let source = start(&net, 95, 1, &[contact]).await;
    let target = launch(&net, 95, 2, &[contact], true, QUEUE).await;
    within(target.host.resume()).await.expect("the resume");
    let peer = raw_peer(95, 3, source.key).await;

    let plan = plan(source.key, contact, target.key);
    let id = within(rotations.begin(plan, WINDOW)).await.expect("begun");
    within(rotations.advance(id)).await.expect("advanced");
    assert_eq!(progress(&rotations), [Progress::Offered]);

    let old = dialed(&directory, source.key);
    let notice = within(peer.ask_rotation(old)).await.expect("asked");
    let RotationNotice::Offered(offer) = notice else {
        panic!("the contact is offered no move");
    };
    assert_eq!(offer.target(), target.key);
    let new = dialed(&directory, target.key);
    within(peer.accept_rotation(&offer, old, new))
        .await
        .expect("accepted");

    let view = rotations.view();
    assert_eq!(view.len(), 1);
    assert_eq!((view[0].id, view[0].source), (id, source.key));
    assert!(view[0].finished && !view[0].source_down);
    let moved = KeyGroup {
        target: Some(target.key),
        target_down: false,
        failed: false,
        contacts: vec![(contact, Progress::Moved)],
    };
    assert_eq!(view[0].groups, [moved]);
    let written = fs::read(&file).expect("the journal");
    for own in [source.key, target.key, contact] {
        let hex: String = own
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(!holds(&written, hex.as_bytes()), "a key is readable");
        assert!(!holds(&written, own.as_bytes()), "a key is readable");
    }

    gone(peer).await;
    source.join().await;
    target.join().await;
    within(rotations.close()).await;
    drop(store);

    // The closed journal has let the store go.
    let store = folder.reopened();
    let directory = Directory::default();
    let (net, _) = net_over(&store, &directory);
    let rotations = opened(&net).await;
    let source = start(&net, 95, 1, &[contact]).await;
    let mut target = start(&net, 95, 2, &[contact]).await;
    assert_eq!(rotations.view(), view);

    // The start restored the move: the old key gives the contact no session.
    let peer = raw_peer(95, 3, source.key).await;
    let refused = within(peer.connect(dialed(&directory, source.key))).await;
    assert!(matches!(
        refused,
        Err(SdkError::Network(NetworkError::AccessDenied)
            | SdkError::Forward(ForwardError::AccessDenied))
    ));
    let session = within(peer.connect(dialed(&directory, target.key)))
        .await
        .expect("the new key admits the contact");
    assert_eq!(target.admitted().await.peer, contact);

    drop(session);
    gone(peer).await;
    source.join().await;
    target.join().await;
    within(rotations.close()).await;
}

#[tokio::test]
async fn an_advance_never_opens_a_paused_target() {
    let folder = Folder::new();
    let store = folder.made();
    let directory = Directory::default();
    let (net, _) = net_over(&store, &directory);
    let rotations = opened(&net).await;
    let contact = key(96, 3);
    let source = start(&net, 96, 1, &[contact]).await;
    let target = launch(&net, 96, 2, &[contact], true, QUEUE).await;
    let peer = raw_peer(96, 3, source.key).await;
    let status = target.host.status();
    let plan = plan(source.key, contact, target.key);
    let id = within(rotations.begin(plan, WINDOW)).await.expect("begun");

    // Started paused and never resumed.
    let advanced = within(rotations.advance(id)).await;
    assert_eq!(advanced, Err(RotatorError::Targets));
    assert_eq!(*status.borrow(), ServingState::Paused);
    assert!(rotations.view()[0].groups[0].failed);
    assert_eq!(progress(&rotations), [Progress::Planned]);
    let old = dialed(&directory, source.key);
    let notice = within(peer.ask_rotation(old)).await.expect("asked");
    assert!(matches!(notice, RotationNotice::NotOffered));

    within(target.host.resume()).await.expect("the resume");
    within(rotations.advance(id)).await.expect("advanced");
    assert_eq!(progress(&rotations), [Progress::Offered]);

    // Paused by the user after the offer.
    within(target.host.pause()).await.expect("the pause");
    let advanced = within(rotations.advance(id)).await;
    assert_eq!(advanced, Err(RotatorError::Targets));
    assert_eq!(*status.borrow(), ServingState::Paused);

    gone(peer).await;
    source.join().await;
    target.join().await;
    within(rotations.close()).await;
}

/// A seal whose write waits until the case drops its end.
struct Held {
    entered: mpsc::UnboundedSender<()>,
    release: Mutex<std_mpsc::Receiver<()>>,
}

impl JournalSeal for Held {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let _ = self.entered.send(());
        let _ = lock(&self.release).recv();
        Some(plain.to_vec())
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        Some(sealed.to_vec())
    }
}

#[tokio::test]
async fn a_stop_ends_the_wait_of_a_call_in_flight() {
    let folder = Folder::new();
    let (entered, mut writing) = mpsc::unbounded_channel();
    let (release, released) = std_mpsc::channel::<()>();
    let seal = Held {
        entered,
        release: Mutex::new(released),
    };
    let file = folder.0.join("rotations");
    let net = SdkNet::direct(Directory::default()).with_rotations(file, seal);
    let rotations = opened(&net).await;
    let plan = plan(key(97, 1), key(97, 3), key(97, 2));

    let call = tokio::spawn({
        let (rotations, plan) = (rotations.clone(), plan.clone());
        async move { rotations.begin(plan, WINDOW).await }
    });
    within(writing.recv()).await.expect("the write began");
    rotations.stop();
    let ended = within(call).await.expect("the call ends");
    assert_eq!(ended, Err(RotatorError::Closed));
    // A later call is not made.
    let later = within(rotations.begin(plan, WINDOW)).await;
    assert_eq!(later, Err(RotatorError::Closed));

    drop(release);
    within(rotations.close()).await;
}

/// Polls `future` once: `true` when it still waits after that.
async fn waits(future: impl Future + Unpin) -> bool {
    tokio::select! {
        biased;
        _ = future => false,
        () = std::future::ready(()) => true,
    }
}

/// Holds the owner of the journal in the write of a new rotation and fills its queue of 64
/// commands with calls that nobody waits for; gives the call that writes.
async fn full_queue(
    rotations: &Rotations,
    writing: &mut mpsc::UnboundedReceiver<()>,
    contact: u8,
) -> JoinHandle<Result<RotationId, RotatorError>> {
    let plan = plan(key(140, 1), key(140, contact), key(140, contact + 10));
    let call = tokio::spawn({
        let rotations = rotations.clone();
        async move { rotations.begin(plan, WINDOW).await }
    });
    within(writing.recv()).await.expect("the write began");
    for _ in 0..64 {
        assert!(waits(pin!(rotations.reapply(key(140, 1), &[]))).await);
    }
    call
}

#[tokio::test]
async fn a_reapply_waits_for_room_in_the_journal_and_a_stop_ends_the_wait() {
    let folder = Folder::new();
    let (entered, mut writing) = mpsc::unbounded_channel();
    let (release, released) = std_mpsc::channel::<()>();
    let seal = Held {
        entered,
        release: Mutex::new(released),
    };
    let file = folder.0.join("rotations");
    let net = SdkNet::direct(Directory::default()).with_rotations(file, seal);
    let rotations = opened(&net).await;

    let call = full_queue(&rotations, &mut writing, 3).await;
    let mut retried = Box::pin(rotations.reapply(key(140, 1), &[]));
    assert!(waits(retried.as_mut()).await, "a full queue is no answer");
    // One write is let through.
    release.send(()).expect("the write waits");
    assert_eq!(within(retried).await, Ok(()));
    within(call).await.expect("the call ran").expect("begun");

    let call = full_queue(&rotations, &mut writing, 4).await;
    let mut retried = Box::pin(rotations.reapply(key(140, 1), &[]));
    assert!(waits(retried.as_mut()).await);
    rotations.stop();
    assert_eq!(within(retried).await, Err(RotatorError::Closed));
    let ended = within(call).await.expect("the call ran");
    assert_eq!(ended, Err(RotatorError::Closed));

    drop(release);
    within(rotations.close()).await;
}

/// A runtime on `net`; `App` speaks to it, its key store and journal are not these.
pub(super) fn app_of(handle: RuntimeHandle) -> App {
    App {
        handle,
        keys: Arc::default(),
        journal: Arc::default(),
        sent: 0,
    }
}

/// Every event up to the first that satisfies `wanted`.
pub(super) async fn upto(app: &mut App, wanted: impl Fn(&EventBody) -> bool) -> Vec<EventBody> {
    within(async {
        let mut seen = Vec::new();
        loop {
            let text = app.handle.recv().await.expect("the runtime is up");
            let body = decode_event(&text).expect("a bridge event").body;
            let found = wanted(&body);
            seen.push(body);
            if found {
                return seen;
            }
        }
    })
    .await
}

pub(super) fn serving(body: &EventBody) -> bool {
    matches!(body, EventBody::Addresses(view) if !view.addresses.is_empty()
        && view.addresses.iter().all(|found| found.state == AddressState::Serving))
}

/// Makes and starts one address, and gives every event until it serves and for a quiet
/// second after.
pub(super) async fn served(app: &mut App) -> Vec<EventBody> {
    app.send(Action::PageReady);
    app.send(Action::AddressCreate {
        name: named("Home"),
    });
    let listed =
        |body: &EventBody| matches!(body, EventBody::Addresses(view) if !view.addresses.is_empty());
    let mut seen = upto(app, listed).await;
    app.send(Action::AddressStart {
        address_id: page_address(1),
    });
    seen.extend(upto(app, serving).await);
    seen.extend(app.quiet().await.into_iter().map(|event| event.body));
    seen
}

pub(super) fn errors(seen: &[EventBody]) -> Vec<ErrorCode> {
    seen.iter()
        .filter_map(|body| match body {
            EventBody::Error(code) => Some(*code),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_damaged_rotation_file_is_reported_once_and_addresses_start_as_before() {
    let folder = Folder::new();
    let store = folder.made();
    let damaged = b"not a rotation journal";
    let file = folder.state().join("rotations");
    fs::write(&file, damaged).expect("the damaged file");
    let (net, _) = net_over(&store, &Directory::default());
    let handle = Runtime::start(
        net,
        store.keys(),
        store.journal().expect("the journal opens"),
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    let mut app = app_of(handle);

    let seen = served(&mut app).await;
    assert_eq!(errors(&seen), [ErrorCode::Internal]);
    within(app.handle.shutdown()).await;
    assert_eq!(fs::read(&file).expect("the file stays"), damaged);

    let plain = SdkNet::direct(Directory::default());
    assert!(plain.open_rotations().await.is_none());
}

/// The store's seal, with a marker that lives as long as the seal is held.
struct Marked<S> {
    seal: S,
    _marker: Arc<()>,
}

impl<S: JournalSeal> JournalSeal for Marked<S> {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.seal.seal(plain)
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        self.seal.open(sealed)
    }
}

/// Whether the lock file of a rotation journal can be taken.
pub(super) fn free(lock_file: &Path) -> bool {
    OpenOptions::new()
        .write(true)
        .open(lock_file)
        .is_ok_and(|file| file.try_lock().is_ok())
}

/// The store's journal, which notes at its end what the rotation journal still holds.
struct Ordered {
    journal: FileJournal,
    lock_file: PathBuf,
    /// Shared with the seal only.
    marker: Arc<()>,
    /// Whether the lock was free and the seal gone.
    found: Arc<Mutex<Option<(bool, bool)>>>,
}

impl Journal for Ordered {
    async fn load(&self) -> Result<Saved, StoreError> {
        self.journal.load().await
    }

    fn append(&self, records: Vec<Record>) -> Revision {
        self.journal.append(records)
    }

    fn durable(&self) -> watch::Receiver<Revision> {
        self.journal.durable()
    }

    async fn finish(self) {
        // Before any wait: the rotation journal has ended by now, not in its own time.
        let gone = Arc::strong_count(&self.marker) == 1;
        *lock(&self.found) = Some((free(&self.lock_file), gone));
        self.journal.finish().await;
    }
}

#[tokio::test]
async fn a_shutdown_ends_the_rotation_journal_before_the_stores_journal() {
    let folder = Folder::new();
    let store = folder.made();
    let (file, seal) = store.rotation_journal().expect("the state folder is there");
    let lock_file = file.with_file_name("rotations.lock");
    let marker = Arc::new(());
    let counted = Arc::downgrade(&marker);
    let seal = Marked {
        seal,
        _marker: Arc::clone(&marker),
    };
    let net = SdkNet::direct(Directory::default()).with_rotations(file, seal);
    let found = Arc::new(Mutex::new(None));
    let journal = Ordered {
        journal: store.journal().expect("the journal opens"),
        lock_file: lock_file.clone(),
        marker,
        found: Arc::clone(&found),
    };
    let handle = Runtime::start(
        net,
        store.keys(),
        journal,
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    drop(store);
    let mut app = app_of(handle);

    let seen = served(&mut app).await;
    assert!(errors(&seen).is_empty(), "{seen:?}");
    // While it runs, the lock is taken and the seal is held: the look can tell.
    assert!(!free(&lock_file));
    assert_eq!(counted.strong_count(), 2);
    within(app.handle.shutdown()).await;
    assert_eq!(*lock(&found), Some((true, true)));
    // The state folder is free too.
    drop(folder.reopened());
}
