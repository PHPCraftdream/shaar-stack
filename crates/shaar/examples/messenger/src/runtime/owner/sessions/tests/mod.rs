//! The hand-over to a session, on an owner without its loop and with the channel of the
//! session's task in the case's hands. `acks` covers the confirmations, `panics` the calls
//! that panic, `room` which session gives its lane away.

mod acks;
mod panics;
mod room;

use std::sync::Arc;

use shaar::identity::Identity;
use shaar::network::{ForwardError, NetworkError};
use shaar::startup::facade::PeerError;
use shaar::{AllowList, FrameWriter, SdkError, ServingState};
use tokio::sync::{Semaphore, watch};

use super::dial::{Verdict, verdict};
use super::*;
use crate::bridge::{self, Action, Command as PageCommand, RequestId, encode_command};
use crate::core::contacts::{ConversationId, KeyLabel};
use crate::core::proto::{Frame, MAX_FRAME_BYTES, MessageText, TextMessage};
use crate::core::state::{Command, Model, RunState};
use crate::runtime::QrKeys;
use crate::runtime::data::{
    History, Journal, MemoryClock, MemoryJournal, MemoryKeys, MemoryPicker, Record,
};
use crate::runtime::net::{Directory, Inbox, SdkNet};

type Seams = (SdkNet, MemoryKeys, MemoryJournal, MemoryPicker, MemoryClock);

const HOME: AddressId = AddressId::new(1);
/// Accepted; its conversation has the same number.
const BOB: ContactId = ContactId::new(1);
const TALK: ConversationId = ConversationId::new(1);

async fn bounded<T>(step: impl Future<Output = T>) -> T {
    let step = tokio::time::timeout(std::time::Duration::from_secs(20), step);
    step.await.expect("the step ends in time")
}

fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn mid(number: u64) -> MessageId {
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&number.to_be_bytes());
    MessageId::from_bytes(bytes)
}

fn body() -> MessageText {
    MessageText::new("hi").expect("the text is valid")
}

/// The command that hands a text of the clock's zero over.
fn text(number: u64) -> DriverCommand {
    DriverCommand::Text {
        id: mid(number),
        time: TimestampHint::from_unix_seconds(0),
        text: body(),
    }
}

/// One stopped address with Bob on it, accepted.
fn model() -> Model {
    let mut model = Model::empty();
    let name = DisplayName::new("name").expect("the name is valid");
    let commands = [
        Command::AddAddress {
            id: HOME,
            label: name.clone(),
            key: PeerKey::of(&identity(0x71)),
            key_label: KeyLabel::new("key").expect("the label is valid"),
        },
        Command::AddContact {
            id: BOB,
            address: HOME,
            conversation: TALK,
            name,
            key: PeerKey::of(&identity(0x72)),
        },
        Command::SetTrust {
            contact: BOB,
            trust: TrustState::Accepted,
        },
    ];
    for command in commands {
        model.apply(command).expect("the command applies");
    }
    model
}

/// An owner with that model and Bob's saved `history`.
async fn owner_with(history: Vec<Record>) -> Owner<Seams> {
    owner_of(model(), history).await
}

async fn owner_of(model: Model, history: Vec<Record>) -> Owner<Seams> {
    let journal = MemoryJournal::default();
    journal.append(vec![Record::Model(model.snapshot())]);
    journal.append(history);
    let saved = journal.load().await;
    let (inbound, _) = mpsc::channel(1);
    let (notes, _) = mpsc::channel(1);
    let (qr, _) = watch::channel(QrKeys::new());
    let seams = (
        SdkNet::direct(Directory::default()),
        MemoryKeys::default(),
        journal,
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    let mut owner = Owner::new(seams, inbound, notes, qr);
    owner.load(saved);
    owner
}

/// Gives Bob a live session whose channel holds `room` commands.
fn session(owner: &mut Owner<Seams>, room: usize) -> mpsc::Receiver<DriverCommand> {
    let (commands, inbox) = mpsc::channel(room);
    owner.sessions.talk(BOB, HOME).session = Some(Session {
        epoch: 1,
        address: HOME,
        commands,
        cut: None,
        peer: PeerKey::of(&identity(0x72)),
        dialed: false,
        ending: false,
        greeted: false,
        parted: false,
        used: tokio::time::Instant::now(),
        handed: HashSet::new(),
        backlog: false,
    });
    inbox
}

fn report(owner: &mut Owner<Seams>, event: ConversationEvent) {
    let id = SessionId {
        contact: BOB,
        epoch: 1,
    };
    owner.on_note(Note::Event(id, event));
}

/// A gate with `room` places for the contact and as many for all.
fn gate(hold: watch::Receiver<bool>, room: usize) -> Gate {
    Gate {
        hold,
        places: places(room),
    }
}

fn places(room: usize) -> Places {
    Places {
        contact: Arc::new(Semaphore::new(room)),
        all: Arc::new(Semaphore::new(room)),
    }
}

/// What the session's task finds in its channel.
fn taken(inbox: &mut mpsc::Receiver<DriverCommand>) -> Vec<DriverCommand> {
    std::iter::from_fn(|| inbox.try_recv().ok()).collect()
}

/// Runs a page command and what waited for the journal, which saves at once.
fn command(owner: &mut Owner<Seams>, action: Action) {
    let request_id = RequestId::new("r").expect("the id is valid");
    let command = PageCommand { request_id, action };
    owner.command(&encode_command(&command).expect("the command is valid"));
    let durable = owner.journal.durable();
    let saved = *durable.borrow();
    owner.release_gate(saved);
}

/// Bob's conversation with our address, attached once, which received text `number`.
fn received(number: u64) -> Box<Conversation> {
    let (us, them) = (identity(0x71), identity(0x72));
    let name = DisplayName::new("name").expect("the name is valid");
    let mut held = Conversation::new(&us, name.clone(), PeerKey::of(&them));
    held.connect().expect("it was offline");
    for frame in [hello(), arrived(number)] {
        held.receive(frame).expect("the frame is allowed");
    }
    held.disconnect();
    Box::new(held)
}

/// Bob's Hello for our address.
fn hello() -> Frame {
    let name = DisplayName::new("name").expect("the name is valid");
    let theirs = Conversation::new(&identity(0x72), name, PeerKey::of(&identity(0x71)));
    Frame::Hello(theirs.local_hello().clone())
}

fn message(number: u64) -> TextMessage {
    TextMessage::new(mid(number), TimestampHint::from_unix_seconds(0), body())
}

fn arrived(number: u64) -> Frame {
    Frame::Text(message(number))
}

fn send(owner: &mut Owner<Seams>, number: u64) {
    let action = Action::SendText {
        address_id: HOME.into(),
        contact_id: BOB.into(),
        message_id: mid(number).into(),
        text: bridge::MessageText::new("hi").expect("the text is valid"),
    };
    command(owner, action);
}

#[tokio::test]
async fn each_send_hands_over_its_own_text_and_what_did_not_fit_follows() {
    let mut owner = owner_with(Vec::new()).await;
    let mut inbox = session(&mut owner, 1);
    send(&mut owner, 1);
    assert_eq!(taken(&mut inbox), [text(1)]);

    send(&mut owner, 2);
    send(&mut owner, 3);
    assert_eq!(taken(&mut inbox), [text(2)], "there was room for one");
    // A later send goes behind the one that waits.
    send(&mut owner, 4);
    assert_eq!(taken(&mut inbox), [text(3)]);
    report(&mut owner, ConversationEvent::Received(mid(1)));
    assert_eq!(taken(&mut inbox), [text(4)]);
    report(&mut owner, ConversationEvent::Received(mid(2)));
    assert!(taken(&mut inbox).is_empty(), "nothing waits");
}

#[tokio::test]
async fn a_refused_text_is_offered_again_at_the_next_event() {
    let mut owner = owner_with(Vec::new()).await;
    let mut inbox = session(&mut owner, 8);
    send(&mut owner, 1);
    send(&mut owner, 2);
    assert_eq!(taken(&mut inbox), [text(1), text(2)]);

    let refused = ConversationEvent::NotQueued {
        id: mid(2),
        error: ConversationError::Backpressure,
    };
    report(&mut owner, refused);
    assert!(taken(&mut inbox).is_empty(), "not at once");
    report(&mut owner, ConversationEvent::Read(mid(9)));
    assert_eq!(taken(&mut inbox), [text(2)]);
}

#[tokio::test]
async fn a_read_mark_is_taken_only_for_a_free_place() {
    let mut history = History::default();
    let records = (1..=3)
        .filter_map(|number| history.insert_incoming(TALK, mid(number), 0, body()))
        .collect();
    let mut owner = owner_with(records).await;
    let mut inbox = session(&mut owner, 1);
    let read = Action::ConversationRead {
        address_id: HOME.into(),
        contact_id: BOB.into(),
        message_id: mid(3).into(),
    };
    command(&mut owner, read);
    assert_eq!(taken(&mut inbox), [DriverCommand::MarkRead(mid(1))]);

    // The session refuses one: it waits for another event, ahead of the others.
    report(&mut owner, ConversationEvent::Read(mid(9)));
    assert_eq!(taken(&mut inbox), [DriverCommand::MarkRead(mid(2))]);
    let refused = ConversationEvent::NotQueued {
        id: mid(2),
        error: ConversationError::Backpressure,
    };
    report(&mut owner, refused);
    assert!(taken(&mut inbox).is_empty(), "not at once");
    for number in [2, 3] {
        report(&mut owner, ConversationEvent::Read(mid(9)));
        assert_eq!(taken(&mut inbox), [DriverCommand::MarkRead(mid(number))]);
    }
    report(&mut owner, ConversationEvent::Read(mid(9)));
    assert!(taken(&mut inbox).is_empty());
}

#[tokio::test]
async fn a_note_of_an_earlier_session_is_ignored() {
    let mut owner = owner_with(Vec::new()).await;
    let _inbox = session(&mut owner, 1);
    let message = message(1);
    let earlier = SessionId {
        contact: BOB,
        epoch: 0,
    };
    owner.on_note(Note::Event(
        earlier,
        ConversationEvent::Text(message.clone()),
    ));
    assert!(owner.history.entry(TALK, mid(1)).is_none());
    report(&mut owner, ConversationEvent::Text(message));
    assert!(owner.history.entry(TALK, mid(1)).is_some());
}

#[tokio::test]
async fn what_the_driver_never_took_goes_to_the_next_stream() {
    let held = received(1);
    let (commands, inbox) = mpsc::channel(2);
    let place = commands.clone().try_reserve_owned().expect("there is room");
    commands
        .try_send(DriverCommand::Stored(mid(1)))
        .expect("there is room");
    let (cut, cut_signal) = oneshot::channel();
    drop(cut);
    let (notes, mut reported) = mpsc::channel(4);
    let (stream, _far) = tokio::io::duplex(64);
    let id = SessionId {
        contact: BOB,
        epoch: 1,
    };
    let gate = gate(watch::channel(false).1, 8);
    let task = tokio::spawn(link::run(id, held, stream, inbox, cut_signal, gate, notes));
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished(), "a reserved place is waited for");
    drop(place.send(DriverCommand::MarkRead(mid(1))));
    bounded(task).await.expect("the session ends");

    let Some(Note::Ended(ended, mut back, broke)) = bounded(reported.recv()).await else {
        panic!("the session reports its end");
    };
    assert_eq!(ended, id);
    assert!(!broke);
    back.connect().expect("it is offline again");
    assert!(matches!(back.next_outbound(), Some(Frame::Hello(_))));
    assert!(matches!(back.next_outbound(), Some(Frame::Read(read)) if read == mid(1)));
}

#[tokio::test(start_paused = true)]
async fn a_held_session_passes_nothing_on_and_leaves_its_texts_to_be_sent_again() {
    let (us, them) = (identity(0x71), identity(0x72));
    let name = DisplayName::new("name").expect("the name is valid");
    let conversation = Box::new(Conversation::new(&us, name, PeerKey::of(&them)));
    let (_commands, inbox) = mpsc::channel(2);
    let (_cut, cut_signal) = oneshot::channel();
    let (notes, mut reported) = mpsc::channel(4);
    let (hold, held) = watch::channel(true);
    let (stream, far) = tokio::io::duplex(1024);
    let id = SessionId {
        contact: BOB,
        epoch: 1,
    };
    let task = link::run(
        id,
        conversation,
        stream,
        inbox,
        cut_signal,
        gate(held, 8),
        notes,
    );
    let task = tokio::spawn(task);
    let mut peer = FrameWriter::with_max(far, MAX_FRAME_BYTES);
    let idle = || tokio::time::sleep(std::time::Duration::from_millis(1));
    let hello_frame = hello().encode().expect("the hello encodes");
    bounded(peer.send(&hello_frame))
        .await
        .expect("it is written");
    idle().await;
    assert!(reported.try_recv().is_err(), "nothing is passed on");

    hold.send_replace(false);
    let first = bounded(reported.recv()).await;
    assert!(matches!(
        first,
        Some(Note::Event(_, ConversationEvent::PeerHello(_)))
    ));

    hold.send_replace(true);
    idle().await;
    let text_frame = arrived(1).encode().expect("the text encodes");
    bounded(peer.send(&text_frame))
        .await
        .expect("it is written");
    idle().await;
    assert!(reported.try_recv().is_err(), "nothing is passed on");

    drop(peer);
    bounded(task).await.expect("the session ends");
    let Some(Note::Ended(_, mut back, _)) = bounded(reported.recv()).await else {
        panic!("the text is not passed on at the end either");
    };
    back.connect().expect("it is offline again");
    back.receive(hello()).expect("the hello is allowed");
    let again = back.receive(arrived(1)).expect("the text is allowed");
    assert!(matches!(again, Some(ConversationEvent::Text(_))));
}

#[tokio::test]
async fn a_start_in_flight_is_not_dialed_from_and_a_pause_left_behind_is() {
    let mut owner = owner_with(Vec::new()).await;
    let apply = |owner: &mut Owner<Seams>, command| {
        owner.model.apply(command).expect("the command applies");
    };
    let wanted = Command::SetWanted {
        address: HOME,
        wanted: RunState::Running,
    };
    apply(&mut owner, wanted);
    let serving = |serving| Command::ObserveServing {
        address: HOME,
        serving,
    };
    apply(&mut owner, serving(ServingState::Starting));
    let (sender, _inbound) = mpsc::channel(1);
    let inbox = Inbox::new(HOME, sender);
    let net = Arc::clone(&owner.lifecycle.net);
    let started = bounded(net.start(
        identity(0x75),
        AllowList::empty(),
        Vec::new(),
        true,
        false,
        inbox,
    ))
    .await;
    let host = Arc::new(started.expect("the host starts"));
    owner.lifecycle.hosts.insert(HOME, host);

    owner.wake_address(HOME);
    assert!(owner.calls.is_empty(), "the start is in flight");
    // A resume that failed: still wanted running, and paused.
    apply(&mut owner, serving(ServingState::Paused));
    owner.wake_address(HOME);
    assert_eq!(owner.calls.len(), 1, "one walk");
}

fn shape(peer: PeerKey, rank: usize, dialed: bool) -> Shape {
    Shape { peer, rank, dialed }
}

#[test]
fn both_ends_keep_the_same_stream_in_either_order() {
    let key = |seed| PeerKey::of(&identity(seed));
    let mut keys = [key(0x76), key(0x77)];
    keys.sort_unstable();
    let [small, large] = keys;
    // Each end sees the stream the smaller key dialed and the one the larger key dialed.
    for (own, of_small, of_large) in [
        (small, shape(large, 0, true), shape(large, 0, false)),
        (large, shape(small, 0, false), shape(small, 0, true)),
    ] {
        assert!(replaces(own, of_small, of_large));
        assert!(!replaces(own, of_large, of_small));
    }
    // One side dialing twice: the newer.
    for dialed in [false, true] {
        let stream = shape(large, 0, dialed);
        assert!(replaces(small, stream, stream));
    }
}

#[test]
fn under_several_keys_every_arrival_order_keeps_the_same_stream() {
    let key = |seed| PeerKey::of(&identity(seed));
    let (own, current, other) = (key(0x76), key(0x77), key(0x78));
    let streams = [
        shape(current, 0, true),
        shape(current, 0, false),
        shape(other, 1, own < other),
    ];
    let kept = (current, own < current);
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let [first, second, third] = order.map(|index: usize| streams[index]);
        let mut held = first;
        for next in [second, third] {
            if replaces(own, next, held) {
                held = next;
            }
        }
        assert_eq!((held.peer, held.dialed), kept, "{order:?}");
    }
}

#[test]
fn a_key_ranks_by_its_place_in_the_order_of_dialing() {
    let key = |seed| PeerKey::of(&identity(seed));
    let mut model = model();
    for seed in [0x78, 0x79] {
        let added = Command::AddKey {
            contact: BOB,
            key: key(seed),
        };
        model.apply(added).expect("the key is added");
    }
    let keys = model.contact(BOB).expect("Bob is there").keys();
    for (place, key) in keys.dial_order().into_iter().enumerate() {
        assert_eq!(rank(keys, key), place);
    }
}

#[test]
fn each_failure_says_what_a_retry_can_do() {
    for (error, expected) in [
        (
            SdkError::Network(NetworkError::AccessDenied),
            Verdict::Refused,
        ),
        (
            SdkError::Forward(ForwardError::AccessDenied),
            Verdict::Refused,
        ),
        (
            SdkError::Forward(ForwardError::InvalidTarget),
            Verdict::Never,
        ),
        (
            SdkError::Network(NetworkError::InvalidAddress),
            Verdict::Never,
        ),
        (SdkError::Peer(PeerError::NotComposed), Verdict::Never),
        (SdkError::Setup("missing"), Verdict::Never),
        (SdkError::Peer(PeerError::NotFound), Verdict::Retry),
        (SdkError::Peer(PeerError::PeerDown), Verdict::Retry),
        (SdkError::Peer(PeerError::LookupFailed), Verdict::Retry),
        (
            SdkError::Network(NetworkError::PeerMismatch),
            Verdict::Retry,
        ),
        (
            SdkError::Forward(ForwardError::LimitReached),
            Verdict::Retry,
        ),
        (SdkError::Closed, Verdict::Retry),
    ] {
        assert_eq!(verdict(&error), expected, "{error}");
    }
}
