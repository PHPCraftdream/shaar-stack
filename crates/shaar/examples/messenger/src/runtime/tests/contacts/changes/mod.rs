//! Key changes by bridge texts on the SDK's loopback network; the contacts are raw SDK
//! `Peer`s, which ask and accept as a program of their own would. `moves` covers the change,
//! `retire` what ends part of it, `presence` pauses, stops and removals, `crashes` what a run
//! finds after one that broke off, and `stale` a walk that a change supersedes.

mod crashes;
mod moves;
mod presence;
mod retire;
mod stale;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};

use shaar::identity::Identity;
use shaar::{
    AllowList, JournalSeal, Peer, PeerKey, PeerTarget, RotationNotice, SdkError, ServiceStream,
};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use super::super::{App, TestJournal, TestKeys, key, lock, within};
use super::rotation::{Folder, app_of, dialed, gone, net_over, raw_peer};
use super::{accept, add, named, page_address, page_contact, put};
use crate::bridge::{
    Action, AddressId, AddressState, ContactId, ContactState, ErrorCode, Event, EventBody,
    Grouping, RequestId, RotationId, RotationProgress, decode_event,
};
use crate::core::contacts::{self, TrustState};
use crate::core::state::{self, Model, RunState};
use crate::runtime::Runtime;
use crate::runtime::data::{Journal, KeyStore, MemoryClock, MemoryPicker, Record};
use crate::runtime::net::{Directory, Inbox, Net, SdkHost, SdkNet};

/// A journal seal that keeps the bytes as they are.
struct Plain;

impl JournalSeal for Plain {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        Some(plain.to_vec())
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        Some(sealed.to_vec())
    }
}

/// A journal seal that holds every write after the first `passing` ones until the case drops
/// the sender it got.
struct Gate {
    writes: AtomicU64,
    passing: u64,
    entered: mpsc::UnboundedSender<()>,
    release: Mutex<std_mpsc::Receiver<()>>,
}

impl Gate {
    /// The seal, the word that a write is held and the sender that lets all go.
    fn new(passing: u64) -> (Self, mpsc::UnboundedReceiver<()>, std_mpsc::Sender<()>) {
        let (entered, writing) = mpsc::unbounded_channel();
        let (release, released) = std_mpsc::channel();
        let gate = Self {
            writes: AtomicU64::new(0),
            passing,
            entered,
            release: Mutex::new(released),
        };
        (gate, writing, release)
    }
}

impl JournalSeal for Gate {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        if self.writes.fetch_add(1, SeqCst) >= self.passing {
            let _ = self.entered.send(());
            let _ = lock(&self.release).recv();
        }
        Some(plain.to_vec())
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        Some(sealed.to_vec())
    }
}

/// The runtime over the store of `folder`, which it keeps open.
fn boot(folder: &Folder, new: bool, directory: &Directory) -> App {
    let store = if new {
        folder.made()
    } else {
        folder.reopened()
    };
    let (net, _) = net_over(&store, directory);
    app_of(Runtime::start(
        net,
        store.keys(),
        store.journal().expect("the journal opens"),
        MemoryPicker::default(),
        MemoryClock::default(),
    ))
}

/// Takes events, none of them an error, until `done` has what it waits for.
async fn until(app: &mut App, mut done: impl FnMut(&EventBody) -> bool) {
    within(async {
        loop {
            let text = app.handle.recv().await.expect("the runtime is up");
            let body = decode_event(&text).expect("a bridge event").body;
            assert!(!matches!(body, EventBody::Error(_)), "{body:?}");
            if done(&body) {
                return;
            }
        }
    })
    .await;
}

/// Whether the list holds `count` addresses, all of them serving.
fn all_serving(body: &EventBody, count: usize) -> bool {
    matches!(body, EventBody::Addresses(view) if view.addresses.len() == count
        && view.addresses.iter().all(|found| found.state == AddressState::Serving))
}

/// A data session of `peer` that the runtime serves: it sends its Hello.
async fn served_by(peer: &Peer, to: PeerTarget) -> ServiceStream {
    let opened = within(peer.connect(to)).await.expect("admitted");
    let mut stream = opened.into_stream();
    let mut byte = [0];
    let read = within(stream.read(&mut byte)).await.expect("read");
    assert!(read > 0, "the runtime serves no session");
    stream
}

async fn refused_by(peer: &Peer, to: PeerTarget) {
    // Opt-in denial diagnostics: the events reach the message only if this assertion fails.
    let probe = shaar::network::refusal_probe::watch(peer.key(), to.key());
    let refused = within(peer.connect(to))
        .await
        .map(|_| "a stream was opened");
    assert!(
        matches!(refused, Err(SdkError::AccessDenied)),
        "not refused: {refused:?} {probe:?}"
    );
}

/// The contact accepts the move that `source` offers it; gives the new key.
async fn accept_move(peer: &Peer, directory: &Directory, source: PeerKey) -> PeerKey {
    let old = dialed(directory, source);
    let notice = within(peer.ask_rotation(old)).await.expect("asked");
    let RotationNotice::Offered(offer) = notice else {
        panic!("no move is offered");
    };
    let new = dialed(directory, offer.target());
    within(peer.accept_rotation(&offer, old, new))
        .await
        .expect("accepted");
    offer.target()
}

fn rotation_start(chosen: &[u64], grouping: Grouping) -> Action {
    Action::RotationStart {
        address_id: page_address(1),
        chosen: chosen.iter().copied().map(page_contact).collect(),
        grouping,
    }
}

/// The contacts with an open offer, each with its new address, and the change they are of.
struct Offers {
    id: RotationId,
    targets: HashMap<ContactId, AddressId>,
}

/// Waits until `count` contacts have an open offer.
async fn offered(app: &mut App, count: usize) -> Offers {
    let mut id = None;
    let mut targets = HashMap::new();
    until(app, |body| {
        let EventBody::Rotations(view) = body else {
            return false;
        };
        for item in &view.items {
            for group in &item.groups {
                let open = group.contacts.iter();
                for member in open.filter(|member| member.progress == RotationProgress::Offered) {
                    id = Some(item.rotation_id.clone());
                    targets.insert(member.contact_id.clone(), group.address_id.clone());
                }
            }
        }
        targets.len() == count
    })
    .await;
    let id = id.expect("an offer was waited for");
    Offers { id, targets }
}

/// Waits until `count` contacts have moved away from address 1; gives where each is.
async fn moved(app: &mut App, count: usize) -> HashMap<ContactId, AddressId> {
    let mut moved = HashMap::new();
    until(app, |body| {
        if let EventBody::ContactMoved(view) = body {
            assert_eq!(view.from_address_id, page_address(1));
            moved.insert(view.contact_id.clone(), view.to_address_id.clone());
        }
        moved.len() == count
    })
    .await;
    moved
}

/// A runtime over a real store with one serving address and four accepted contacts.
struct Scene {
    case: u8,
    folder: Folder,
    directory: Directory,
    app: App,
    source: PeerKey,
    peers: Vec<Peer>,
}

/// Contacts "1" to "4" are the peers of the indexes 11 to 14.
const CONTACTS: u8 = 4;

impl Scene {
    async fn new(case: u8) -> Self {
        let folder = Folder::new();
        let directory = Directory::default();
        let mut app = boot(&folder, true, &directory);
        app.send(Action::PageReady);
        app.send(Action::AddressCreate {
            name: named("Home"),
        });
        until(
            &mut app,
            |body| matches!(body, EventBody::Addresses(view) if view.addresses.len() == 1),
        )
        .await;
        app.send(Action::ShareExport {
            address_id: page_address(1),
        });
        let mut source = None;
        until(&mut app, |body| {
            if let EventBody::ShareCode(view) = body {
                source = PeerKey::from_share_code(view.code.as_str()).ok();
            }
            source.is_some()
        })
        .await;
        let source = source.expect("the code was waited for");
        app.send(Action::AddressStart {
            address_id: page_address(1),
        });
        until(&mut app, |body| all_serving(body, 1)).await;
        for index in 1..=CONTACTS {
            app.send(add(1, key(case, 10 + index), "Bob"));
            app.send(accept(1, u64::from(index)));
        }
        until(&mut app, |body| {
            matches!(body, EventBody::Contacts(view)
                if view.contacts.len() == usize::from(CONTACTS)
                    && view.contacts.iter().all(|found| found.state == ContactState::Active))
        })
        .await;
        let mut peers = Vec::new();
        for index in 1..=CONTACTS {
            peers.push(raw_peer(case, 10 + index, source).await);
        }
        Self {
            case,
            folder,
            directory,
            app,
            source,
            peers,
        }
    }

    fn peer(&self, contact: u64) -> &Peer {
        &self.peers[contact as usize - 1]
    }

    /// Starts a key change of address 1 and lets every chosen contact accept it; gives the
    /// new key and address of each.
    async fn change(
        &mut self,
        chosen: &[u64],
        grouping: Grouping,
    ) -> HashMap<u64, (PeerKey, AddressId)> {
        self.app.send(rotation_start(chosen, grouping));
        let targets = offered(&mut self.app, chosen.len()).await.targets;
        let mut keys = Vec::new();
        for &contact in chosen {
            let peer = self.peer(contact);
            keys.push(accept_move(peer, &self.directory, self.source).await);
        }
        let now = moved(&mut self.app, chosen.len()).await;
        assert_eq!(now, targets, "each is where it was offered to go");
        let found = chosen.iter().zip(keys);
        found
            .map(|(&contact, key)| (contact, (key, now[&page_contact(contact)].clone())))
            .collect()
    }

    /// Who moved is served by its new key only, who stayed by the old one.
    async fn check(&self, keys: &HashMap<u64, (PeerKey, AddressId)>, skip: &[u64]) {
        for contact in 1..=u64::from(CONTACTS) {
            let peer = self.peer(contact);
            let old = dialed(&self.directory, self.source);
            match keys.get(&contact) {
                Some(&(key, _)) => {
                    refused_by(peer, old).await;
                    if !skip.contains(&contact) {
                        drop(served_by(peer, dialed(&self.directory, key)).await);
                    }
                }
                None => drop(served_by(peer, old).await),
            }
        }
    }

    /// Shuts everything down and starts it again over the same folder.
    async fn restart(self) -> Self {
        let Self {
            case,
            folder,
            app,
            source,
            peers,
            ..
        } = self;
        within(app.handle.shutdown()).await;
        for peer in peers {
            gone(peer).await;
        }
        let directory = Directory::default();
        let mut app = boot(&folder, false, &directory);
        app.send(Action::PageReady);
        let mut peers = Vec::new();
        for index in 1..=CONTACTS {
            peers.push(raw_peer(case, 10 + index, source).await);
        }
        Self {
            case,
            folder,
            directory,
            app,
            source,
            peers,
        }
    }

    async fn end(self) {
        within(self.app.handle.shutdown()).await;
        for peer in self.peers {
            gone(peer).await;
        }
    }
}

fn page(address: &AddressId, contact: u64) -> Action {
    Action::ConversationPage {
        address_id: address.clone(),
        contact_id: page_contact(contact),
        before: None,
    }
}

/// Records that address `id` is wanted up.
fn running(model: &mut Model, id: u64) {
    let command = state::Command::SetWanted {
        address: state::AddressId::new(id),
        wanted: RunState::Running,
    };
    model.apply(command).expect("the address is wanted");
}

/// Contact 1 is chosen for a change that has not moved it, and a journal is expected.
fn redirecting(model: &mut Model) {
    let contact = contacts::ContactId::new(1);
    for command in [
        state::Command::BeginRedirect { contact },
        state::Command::ExpectRotations,
    ] {
        model.apply(command).expect("the command applies");
    }
}

/// Makes a store with `addresses` wanted up, contact 1 of the first one accepted, and what
/// `shape` adds; gives the identities of the addresses.
async fn left(
    folder: &Folder,
    addresses: u64,
    contact: PeerKey,
    shape: impl FnOnce(&mut Model),
) -> Vec<Identity> {
    let store = folder.made();
    let keys = store.keys();
    let mut model = Model::empty();
    let mut identities = Vec::new();
    for id in 1..=addresses {
        let (key_label, identity) = keys.create().await.expect("the key is made");
        let command = state::Command::AddAddress {
            id: state::AddressId::new(id),
            label: named("Home"),
            key: PeerKey::of(&identity),
            key_label,
        };
        model.apply(command).expect("the address is added");
        running(&mut model, id);
        identities.push(identity);
    }
    put(&mut model, 1, contact, TrustState::Accepted);
    shape(&mut model);
    let journal = store.journal().expect("the journal opens");
    let revision = journal.append(vec![Record::Model(model.snapshot())]);
    let mut durable = journal.durable();
    within(durable.wait_for(|saved| *saved >= revision))
        .await
        .expect("the model is saved");
    within(journal.finish()).await;
    identities
}

/// A running host of an address, as the broken run had it.
async fn host(net: &SdkNet, identity: &Identity, contact: PeerKey) -> SdkHost {
    let (sender, _) = mpsc::channel(1);
    let inbox = Inbox::new(state::AddressId::new(1), sender);
    let allow = AllowList::new([contact]).expect("the list is valid");
    within(net.start(identity.clone(), allow, Vec::new(), false, false, inbox))
        .await
        .expect("the host starts")
}

/// The run that found the folder, its page loaded.
fn again(folder: &Folder, directory: &Directory) -> App {
    let mut app = boot(folder, false, directory);
    app.send(Action::PageReady);
    app
}

/// Sends a command and takes events up to its answer.
async fn answer_of(app: &mut App, action: Action) -> EventBody {
    let request = app.send(action);
    answer_to(app, request).await
}

/// Takes events up to the answer of a command that was sent.
async fn answer_to(app: &mut App, request: RequestId) -> EventBody {
    within(async {
        loop {
            let text = app.handle.recv().await.expect("the runtime is up");
            let event: Event = decode_event(&text).expect("a bridge event");
            if event.request_id.as_ref() == Some(&request) {
                return event.body;
            }
        }
    })
    .await
}

/// A command that is done: its answer is no error.
async fn done(app: &mut App, action: Action) -> EventBody {
    let body = answer_of(app, action).await;
    assert!(!matches!(body, EventBody::Error(_)), "{body:?}");
    body
}

async fn refusal(app: &mut App, action: Action) -> ErrorCode {
    match answer_of(app, action).await {
        EventBody::Error(code) => code,
        other => panic!("not refused: {other:?}"),
    }
}

/// The new key that `source` offers the contact.
async fn offer_to(peer: &Peer, directory: &Directory, source: PeerKey) -> PeerKey {
    let notice = within(peer.ask_rotation(dialed(directory, source)))
        .await
        .expect("asked");
    let RotationNotice::Offered(offer) = notice else {
        panic!("no move is offered");
    };
    offer.target()
}

/// A runtime on the loopback network with the journal of `folder` and memory stores.
fn run_over(
    folder: &Folder,
    directory: &Directory,
    keys: &Arc<TestKeys>,
    journal: &Arc<TestJournal>,
) -> App {
    run_with(folder, directory, keys, journal, Plain)
}

/// [`run_over`] with a seal of the case's own.
fn run_with(
    folder: &Folder,
    directory: &Directory,
    keys: &Arc<TestKeys>,
    journal: &Arc<TestJournal>,
    seal: impl JournalSeal,
) -> App {
    let net = SdkNet::direct(directory.clone()).with_rotations(folder.0.join("rotations"), seal);
    let handle = Runtime::start(
        net,
        Arc::clone(keys),
        Arc::clone(journal),
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    App {
        handle,
        keys: Arc::clone(keys),
        journal: Arc::clone(journal),
        sent: 0,
    }
}
