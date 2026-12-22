//! A key change of the running program, by bridge texts, on the SDK's loopback network. The
//! contacts are raw SDK `Peer`s: they ask and accept as a program of their own would.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};

use shaar::network::{ForwardError, NetworkError};
use shaar::{JournalSeal, Peer, PeerKey, PeerTarget, RotationNotice, SdkError, ServiceStream};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use super::super::{App, Node, TestJournal, TestKeys, identity, key, lock, start, within};
use super::rotation::{
    Folder, WINDOW, app_of, dialed, free, gone, net_over, opened, plan, raw_peer,
};
use super::{accept, add, decoded, named, page_address, page_contact, put, saved};
use crate::bridge::{
    self, Action, AddressId, AddressState, Command, ContactId, ContactState, ErrorCode, EventBody,
    Grouping, MessageState, RequestId, RotationProgress, decode_event, encode_command,
};
use crate::core::DisplayName;
use crate::core::contacts::{self, KeyLabel, TrustState};
use crate::core::proto::{self, Conversation, ConversationEvent, DriverCommand, drive};
use crate::core::state::{self, Model, RunState};
use crate::runtime::Runtime;
use crate::runtime::data::{Journal, MemoryClock, MemoryPicker, Record};
use crate::runtime::net::{Directory, SdkNet};
use crate::runtime::owner::probe::Bench;

/// A journal seal that keeps the bytes as they are.
pub(super) struct Plain;

impl JournalSeal for Plain {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        Some(plain.to_vec())
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        Some(sealed.to_vec())
    }
}

/// The runtime over the store of `folder`, which it keeps open.
pub(super) fn boot(folder: &Folder, new: bool, directory: &Directory) -> App {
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
pub(super) async fn until(app: &mut App, mut done: impl FnMut(&EventBody) -> bool) {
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
pub(super) fn all_serving(body: &EventBody, count: usize) -> bool {
    matches!(body, EventBody::Addresses(view) if view.addresses.len() == count
        && view.addresses.iter().all(|found| found.state == AddressState::Serving))
}

/// A data session of `peer` that the runtime serves: it sends its Hello.
pub(super) async fn served_by(peer: &Peer, to: PeerTarget) -> ServiceStream {
    let opened = within(peer.connect(to)).await.expect("admitted");
    let mut stream = opened.into_stream();
    let mut byte = [0];
    let read = within(stream.read(&mut byte)).await.expect("read");
    assert!(read > 0, "the runtime serves no session");
    stream
}

pub(super) async fn refused_by(peer: &Peer, to: PeerTarget) {
    let refused = within(peer.connect(to)).await;
    assert!(matches!(
        refused,
        Err(SdkError::Network(NetworkError::AccessDenied)
            | SdkError::Forward(ForwardError::AccessDenied))
    ));
}

/// The contact accepts the move that `source` offers it; gives the new key.
pub(super) async fn accept_move(peer: &Peer, directory: &Directory, source: PeerKey) -> PeerKey {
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

/// Waits until `count` contacts have an open offer; gives the new address of each.
pub(super) async fn offered(app: &mut App, count: usize) -> HashMap<ContactId, AddressId> {
    let mut targets = HashMap::new();
    until(app, |body| {
        let EventBody::Rotations(view) = body else {
            return false;
        };
        for group in view.items.iter().flat_map(|item| &item.groups) {
            let open = group.contacts.iter();
            for member in open.filter(|member| member.progress == RotationProgress::Offered) {
                targets.insert(member.contact_id.clone(), group.address_id.clone());
            }
        }
        targets.len() == count
    })
    .await;
    targets
}

/// Waits until `count` contacts have moved away from address 1; gives where each is.
pub(super) async fn moved(app: &mut App, count: usize) -> HashMap<ContactId, AddressId> {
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
        let targets = offered(&mut self.app, chosen.len()).await;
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

#[tokio::test]
async fn two_of_four_contacts_move_to_keys_of_their_own_and_a_restart_keeps_it() {
    let mut scene = Scene::new(101).await;
    let text = proto::MessageId::from_bytes([7; 16]);
    let message: bridge::MessageId = text.into();
    // It waits: the contact has no session.
    scene.app.send(Action::SendText {
        address_id: page_address(1),
        contact_id: page_contact(1),
        message_id: message.clone(),
        text: bridge::MessageText::new("waiting").expect("the text is valid"),
    });
    until(
        &mut scene.app,
        |body| matches!(body, EventBody::Conversation(page) if page.messages.len() == 1),
    )
    .await;

    // The second one has a live session on the old address when it moves.
    let to_source = dialed(&scene.directory, scene.source);
    let mut old = served_by(scene.peer(2), to_source).await;

    let keys = scene.change(&[1, 2], Grouping::PerContact).await;
    within(async {
        let mut rest = [0; 64];
        while matches!(old.read(&mut rest).await, Ok(count) if count > 0) {}
    })
    .await;
    drop(old);
    let forgotten = within(scene.peer(2).forget(scene.source)).await;
    forgotten.expect("the old lane is released");
    let (first, at_first) = keys[&1].clone();
    let (second, at_second) = keys[&2].clone();
    assert_ne!(first, second);
    assert_ne!(at_first, at_second);
    assert!(![first, second].contains(&scene.source));

    // The conversation went with the contact, and so did its waiting text.
    scene.app.send(page(&at_first, 1));
    until(&mut scene.app, |body| {
        matches!(body, EventBody::Conversation(held) if held.address_id == at_first
            && held.messages.iter().any(|view| view.id == message))
    })
    .await;
    let to = dialed(&scene.directory, first);
    let opened = within(scene.peer(1).connect(to)).await.expect("admitted");
    let own = identity(scene.case, 11);
    let name = DisplayName::new("Raw").expect("the name is valid");
    let mut conversation = Conversation::new(&own, name, first);
    let (commands, mut inbox) = mpsc::channel(4);
    let (events, mut reported) = mpsc::channel(4);
    let session = tokio::spawn(async move {
        let stream = opened.into_stream();
        // It ends with the runtime.
        let _ = drive(&mut conversation, stream, &mut inbox, &events).await;
    });
    within(async {
        loop {
            let event = reported.recv().await.expect("the session goes on");
            if let ConversationEvent::Text(got) = event {
                assert_eq!(got.id(), text);
                return;
            }
        }
    })
    .await;
    let stored = DriverCommand::Stored(text);
    commands.send(stored).await.expect("the session takes it");
    until(&mut scene.app, |body| match body {
        EventBody::MessageState(view) => {
            view.address_id == at_first
                && view.message_id == message
                && view.state == MessageState::Delivered
        }
        _ => false,
    })
    .await;
    scene.check(&keys, &[1]).await;

    // The same after a restart over the same folder, without the raw session.
    session.abort();
    let _ = within(session).await;
    drop((commands, reported));
    let mut scene = scene.restart().await;
    let (mut serving, mut listed) = (false, false);
    until(&mut scene.app, |body| {
        serving |= all_serving(body, 3);
        if let EventBody::Rotations(view) = body {
            let groups = view.items.iter().flat_map(|item| &item.groups);
            let members: Vec<_> = groups.flat_map(|group| &group.contacts).collect();
            listed |= members.len() == 2
                && members
                    .iter()
                    .all(|member| member.progress == RotationProgress::Moved);
        }
        serving && listed
    })
    .await;
    scene.app.send(page(&at_first, 1));
    until(&mut scene.app, |body| {
        matches!(body, EventBody::Conversation(held)
            if held.messages.iter().any(|view| view.id == message
                && view.state == MessageState::Delivered))
    })
    .await;
    scene.check(&keys, &[]).await;
    scene.end().await;
}

#[tokio::test]
async fn contacts_of_one_group_share_a_new_key() {
    let mut scene = Scene::new(102).await;
    let keys = scene.change(&[1, 2], Grouping::OneNewKey).await;
    assert_eq!(keys[&1], keys[&2]);
    assert_ne!(keys[&1].0, scene.source);
    scene.check(&keys, &[]).await;
    scene.end().await;
}

#[tokio::test]
async fn a_partition_makes_one_key_for_each_of_its_groups() {
    let mut scene = Scene::new(103).await;
    let groups = vec![
        vec![page_contact(1), page_contact(2)],
        vec![page_contact(3)],
    ];
    let keys = scene.change(&[1, 2, 3], Grouping::Partition(groups)).await;
    assert_eq!(keys[&1], keys[&2]);
    assert_ne!(keys[&1].0, keys[&3].0);
    assert_ne!(keys[&1].1, keys[&3].1);
    scene.check(&keys, &[]).await;
    scene.end().await;
}

#[tokio::test]
async fn a_change_without_room_makes_no_key() {
    let folder = Folder::new();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    saved(&keys, &journal, 1, |model| {
        for index in 1..=8 {
            put(model, index, key(104, index as u8), TrustState::Accepted);
        }
        running(model, 1);
    })
    .await;
    let net =
        SdkNet::direct(Directory::default()).with_rotations(folder.0.join("rotations"), Plain);
    let handle = Runtime::start(
        net,
        Arc::clone(&keys),
        Arc::clone(&journal),
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    let mut app = App {
        handle,
        keys: Arc::clone(&keys),
        journal: Arc::clone(&journal),
        sent: 0,
    };
    app.send(Action::PageReady);
    until(&mut app, |body| all_serving(body, 1)).await;
    let revision = journal.revision();
    // Eight new addresses beside the one that runs.
    let chosen: Vec<u64> = (1..=8).collect();
    let request = app.send(rotation_start(&chosen, Grouping::PerContact));
    let events = app.quiet().await;
    let refused = events
        .iter()
        .find(|event| event.request_id.as_ref() == Some(&request));
    let body = refused.map(|event| &event.body);
    assert_eq!(body, Some(&EventBody::Error(ErrorCode::TooManyRunning)));
    assert_eq!(keys.created.load(SeqCst), 0);
    assert_eq!(journal.revision(), revision, "nothing changed");
    within(app.handle.shutdown()).await;
}

/// Records that address `id` is wanted up.
pub(super) fn running(model: &mut Model, id: u64) {
    let command = state::Command::SetWanted {
        address: state::AddressId::new(id),
        wanted: RunState::Running,
    };
    model.apply(command).expect("the address is wanted");
}

/// Contact 1 is chosen for a change that has not moved it, and a journal is expected.
pub(super) fn redirecting(model: &mut Model) {
    let contact = contacts::ContactId::new(1);
    for command in [
        state::Command::BeginRedirect { contact },
        state::Command::ExpectRotations,
    ] {
        model.apply(command).expect("the command applies");
    }
}

#[tokio::test]
async fn a_contact_that_dials_before_its_move_is_applied_is_not_turned_away() {
    let folder = Folder::new();
    let directory = Directory::default();
    let file = folder.0.join("rotations");
    let net = SdkNet::direct(directory.clone()).with_rotations(file, Plain);
    let rotations = opened(&net).await;
    let contact = key(105, 11);
    let source = start(&net, 105, 1, &[contact]).await;
    let target = start(&net, 105, 2, &[contact]).await;
    let peer = raw_peer(105, 11, source.key).await;
    let change = plan(source.key, contact, target.key);
    let id = within(rotations.begin(change, WINDOW))
        .await
        .expect("begun");
    within(rotations.advance(id)).await.expect("advanced");
    let new = accept_move(&peer, &directory, source.key).await;
    assert_eq!(new, target.key);

    // The model as it is before the owner has seen the move.
    let mut model = Model::empty();
    for (number, held) in [(1, source.key), (2, target.key)] {
        let command = state::Command::AddAddress {
            id: state::AddressId::new(number),
            label: named("Home"),
            key: held,
            key_label: KeyLabel::new(&format!("key-{number}")).expect("the label is valid"),
        };
        model.apply(command).expect("the address is added");
    }
    put(&mut model, 1, contact, TrustState::Accepted);
    redirecting(&mut model);
    let journal = Arc::<TestJournal>::default();
    journal.memory.append(vec![Record::Model(model.snapshot())]);
    let keys = Arc::<TestKeys>::default();
    let mut bench = Bench::load(net.clone(), keys, journal).await;
    bench.rotations(rotations.clone());
    let Node {
        key: at,
        host,
        mut inbound,
        ..
    } = target;
    let address = state::AddressId::new(2);
    bench.identity(address, identity(105, 2));
    bench.host(address, host);
    let ready = Command {
        request_id: RequestId::new("r1").expect("the id is valid"),
        action: Action::PageReady,
    };
    bench.send(&encode_command(&ready).expect("the command is valid"));

    let opened = within(peer.connect(dialed(&directory, at))).await;
    let mut stream = opened.expect("admitted").into_stream();
    let arrived = within(inbound.recv()).await.expect("handed over");
    let events = decoded(bench.admit(arrived));
    assert!(events.iter().any(|event| matches!(&event.body,
        EventBody::ContactMoved(view) if view.contact_id == page_contact(1)
            && view.from_address_id == page_address(1)
            && view.to_address_id == page_address(2))));
    let mut byte = [0];
    let read = within(stream.read(&mut byte)).await.expect("read");
    assert!(read > 0, "the session was turned away");

    drop(stream);
    drop(bench);
    gone(peer).await;
    source.join().await;
    within(rotations.close()).await;
}

/// Holds every write after the first until the case drops the other end.
struct Gate {
    writes: AtomicU64,
    entered: mpsc::UnboundedSender<()>,
    release: Mutex<std_mpsc::Receiver<()>>,
}

impl JournalSeal for Gate {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        if self.writes.fetch_add(1, SeqCst) > 0 {
            let _ = self.entered.send(());
            let _ = lock(&self.release).recv();
        }
        Some(plain.to_vec())
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        Some(sealed.to_vec())
    }
}

#[tokio::test]
async fn a_shutdown_during_an_advance_ends_cleanly() {
    let folder = Folder::new();
    let directory = Directory::default();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let contact = key(106, 11);
    let own = saved(&keys, &journal, 1, |model| {
        put(model, 1, contact, TrustState::Accepted);
        running(model, 1);
    })
    .await;
    let source = PeerKey::of(&own[0]);
    let (entered, mut writing) = mpsc::unbounded_channel();
    let (release, released) = std_mpsc::channel::<()>();
    let gate = Gate {
        writes: AtomicU64::new(0),
        entered,
        release: Mutex::new(released),
    };
    let file = folder.0.join("rotations");
    let lock_file = file.with_file_name("rotations.lock");
    let net = SdkNet::direct(directory.clone()).with_rotations(file, gate);
    let handle = Runtime::start(
        net,
        Arc::clone(&keys),
        Arc::clone(&journal),
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    let mut app = App {
        handle,
        keys,
        journal,
        sent: 0,
    };
    app.send(Action::PageReady);
    until(&mut app, |body| all_serving(body, 1)).await;
    let peer = raw_peer(106, 11, source).await;
    let mut session = served_by(&peer, dialed(&directory, source)).await;
    app.send(rotation_start(&[1], Grouping::PerContact));
    // The advance writes its offers.
    within(writing.recv()).await.expect("the write began");

    let shutdown = tokio::spawn(app.handle.shutdown());
    // The hosts stop although the advance has not returned from its write.
    within(async {
        let mut rest = [0; 64];
        while matches!(session.read(&mut rest).await, Ok(count) if count > 0) {}
    })
    .await;
    drop(release);
    within(shutdown).await.expect("the shutdown ends");
    assert!(free(&lock_file), "the rotation journal is closed");
    gone(peer).await;
}
