//! Sessions of owners on one scripted network, driven by bridge texts only. A raw peer is a
//! scripted host whose side of a stream the case drives itself. `acks` covers what is told
//! to a sender only once the text is saved, `follow` and `follow_asked` how a contact goes
//! over to a changed key, `network` two owners that find each other by key alone, `path` the
//! mark of how a live session runs.

mod acks;
mod follow;
mod follow_asked;
mod network;
mod path;
mod policy;

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use shaar::PeerKey;
use shaar::identity::Identity;
use tokio::sync::mpsc;

use super::scripted::{Call, Dial, ScriptNet};
use super::{App, TestJournal, TestKeys, ended, identity, settle, start, within};
use crate::bridge::{
    Action, AddressId, ContactId, DisplayName, Event, EventBody, MessageDirection, MessageId,
    MessageState, MessageText, MessageView, ShareCodeText,
};
use crate::core::contacts::{self, ConversationId};
use crate::core::proto::{
    self, Conversation, ConversationEvent, RETRY_FIRST, TimestampHint, drive,
};
use crate::core::state::{self, Model};
use crate::runtime::Runtime;
use crate::runtime::data::{Journal, MemoryClock, MemoryPicker, Record};
use crate::runtime::net::Wire;

use MessageDirection::{Incoming, Outgoing};
use MessageState::{Delivered, Queued, Read};

/// One owner with one started address, "1"; its contact "1" is the other side.
struct Side {
    app: App,
    key: PeerKey,
    code: ShareCodeText,
}

fn address() -> AddressId {
    AddressId::new("1").expect("the id is valid")
}

fn contact() -> ContactId {
    ContactId::new("1").expect("the id is valid")
}

fn named(name: &str) -> DisplayName {
    DisplayName::new(name).expect("the name is valid")
}

fn core_id(number: u64) -> proto::MessageId {
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&number.to_be_bytes());
    proto::MessageId::from_bytes(bytes)
}

fn message(number: u64) -> MessageId {
    core_id(number).into()
}

fn add(code: &ShareCodeText) -> Action {
    Action::ContactAdd {
        address_id: address(),
        code: code.clone(),
        name: named("Peer"),
    }
}

fn accept() -> Action {
    Action::ContactAccept {
        address_id: address(),
        contact_id: contact(),
    }
}

fn block() -> Action {
    Action::ContactBlock {
        address_id: address(),
        contact_id: contact(),
    }
}

fn remove() -> Action {
    Action::ContactRemove {
        address_id: address(),
        contact_id: contact(),
    }
}

fn open() -> Action {
    Action::ConversationPage {
        address_id: address(),
        contact_id: contact(),
        before: None,
    }
}

fn read(number: u64) -> Action {
    Action::ConversationRead {
        address_id: address(),
        contact_id: contact(),
        message_id: message(number),
    }
}

fn send(number: u64) -> Action {
    Action::SendText {
        address_id: address(),
        contact_id: contact(),
        message_id: message(number),
        text: MessageText::new(&format!("text {number}")).expect("the text is valid"),
    }
}

fn view(number: u64, direction: MessageDirection, state: MessageState) -> MessageView {
    MessageView {
        id: message(number),
        direction,
        text: MessageText::new(&format!("text {number}")).expect("the text is valid"),
        state,
    }
}

/// The state pushes among `events`.
fn states(events: &[Event]) -> Vec<(MessageId, MessageState)> {
    events
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::MessageState(view) => Some((view.message_id.clone(), view.state)),
            _ => None,
        })
        .collect()
}

/// Exactly these states were pushed, each once, in whatever order.
fn pushed(events: &[Event], expected: &[(u64, MessageState)]) {
    let got = states(events);
    assert_eq!(got.len(), expected.len(), "{got:?}");
    for &(number, state) in expected {
        assert!(got.contains(&(message(number), state)), "{number}: {got:?}");
    }
}

/// The newest page as the owner shows it now.
async fn shown(app: &mut App) -> Vec<MessageView> {
    let (request, events) = app.ask(open()).await;
    let answer = events
        .into_iter()
        .find(|event| event.request_id.as_ref() == Some(&request));
    match answer.expect("the page is answered").body {
        EventBody::Conversation(page) => page.messages,
        other => panic!("not a page: {other:?}"),
    }
}

/// How many dials the network has seen.
fn opens(net: &ScriptNet) -> usize {
    net.calls()
        .iter()
        .filter(|call| matches!(call, Call::Open { .. }))
        .count()
}

fn boot(net: &ScriptNet, keys: Arc<TestKeys>, journal: Arc<TestJournal>) -> App {
    let handle = Runtime::start(
        net.clone(),
        Arc::clone(&keys),
        Arc::clone(&journal),
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    App {
        handle,
        keys,
        journal,
        sent: 0,
    }
}

/// `side` started again with a saved contact "1", pending, that holds `key`: an added one is
/// accepted at once, a loaded one still waits.
async fn with_pending(net: &ScriptNet, side: Side, key: PeerKey) -> Side {
    let App {
        handle,
        keys,
        journal,
        ..
    } = side.app;
    within(handle.shutdown()).await;
    let saved = journal.saved().await.model.expect("a model is saved");
    let mut model = Model::from_snapshot(saved).expect("the model is valid");
    model
        .apply(state::Command::AddContact {
            id: contacts::ContactId::new(1),
            address: state::AddressId::new(1),
            conversation: ConversationId::new(1),
            name: named("Peer"),
            key,
        })
        .expect("the command applies");
    journal.memory.append(vec![Record::Model(model.snapshot())]);
    let mut app = boot(net, keys, journal);
    app.ask(Action::PageReady).await;
    Side { app, ..side }
}

async fn started(net: &ScriptNet) -> Side {
    let mut app = boot(net, Arc::default(), Arc::default());
    app.ask(Action::PageReady).await;
    app.ask(Action::AddressCreate {
        name: named("Home"),
    })
    .await;
    let (_, events) = app
        .ask(Action::ShareExport {
            address_id: address(),
        })
        .await;
    let code = match &events[0].body {
        EventBody::ShareCode(view) => view.code.clone(),
        other => panic!("not a code: {other:?}"),
    };
    app.ask(Action::AddressStart {
        address_id: address(),
    })
    .await;
    let model = app.journal.saved().await.model.expect("a model is saved");
    let key = model.addresses[0].key;
    Side { app, key, code }
}

/// Two owners who accepted each other, with one session between them and both
/// conversations open.
async fn friends() -> (ScriptNet, Side, Side) {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let mut b = started(&net).await;
    a.app.ask(add(&b.code)).await;
    // The first dial is refused; the later side dials in.
    b.app.ask(add(&a.code)).await;
    a.app.ask(open()).await;
    b.app.ask(open()).await;
    (net, a, b)
}

#[tokio::test(start_paused = true)]
async fn texts_and_read_marks_go_both_ways() {
    let (_net, mut a, mut b) = friends().await;

    let (_, events) = a.app.ask(send(1)).await;
    pushed(&events, &[(1, Delivered)]);
    b.app.quiet().await;
    let (_, events) = b.app.ask(send(2)).await;
    pushed(&events, &[(2, Delivered)]);
    a.app.quiet().await;

    assert_eq!(
        shown(&mut a.app).await,
        [view(1, Outgoing, Delivered), view(2, Incoming, Delivered)]
    );
    assert_eq!(
        shown(&mut b.app).await,
        [view(1, Incoming, Delivered), view(2, Outgoing, Delivered)]
    );

    // Nothing else happens on the stream: the read alone makes the mark go out.
    b.app.ask(read(1)).await;
    pushed(&a.app.quiet().await, &[(1, Read)]);
}

#[tokio::test(start_paused = true)]
async fn a_lost_stream_is_dialed_again_and_nothing_is_lost_or_doubled() {
    let (net, mut a, mut b) = friends().await;
    a.app.ask(send(1)).await;
    b.app.quiet().await;

    net.sever();
    a.app.quiet().await;
    b.app.quiet().await;
    let dialed = opens(&net);
    a.app.ask(send(2)).await;
    a.app.ask(send(3)).await;
    b.app.ask(send(4)).await;
    assert_eq!(opens(&net), dialed, "a send does not hasten the retry");
    assert_eq!(
        shown(&mut a.app).await,
        [
            view(1, Outgoing, Delivered),
            view(2, Outgoing, Queued),
            view(3, Outgoing, Queued),
        ]
    );

    // Both sides dial at once; they settle on one stream.
    tokio::time::sleep(RETRY_FIRST).await;
    pushed(&a.app.quiet().await, &[(2, Delivered), (3, Delivered)]);
    pushed(&b.app.quiet().await, &[(4, Delivered)]);
    assert_eq!(
        shown(&mut a.app).await,
        [
            view(1, Outgoing, Delivered),
            view(2, Outgoing, Delivered),
            view(3, Outgoing, Delivered),
            view(4, Incoming, Delivered),
        ]
    );
    assert_eq!(
        shown(&mut b.app).await,
        [
            view(1, Incoming, Delivered),
            view(4, Outgoing, Delivered),
            view(2, Incoming, Delivered),
            view(3, Incoming, Delivered),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_read_made_while_the_link_is_down_arrives_with_the_next_stream() {
    let (net, mut a, mut b) = friends().await;
    a.app.ask(send(1)).await;
    b.app.quiet().await;
    net.sever();
    a.app.quiet().await;
    b.app.quiet().await;

    let dialed = opens(&net);
    b.app.ask(read(1)).await;
    assert_eq!(opens(&net), dialed, "a read mark dials nobody");

    // The one dial of a lost session brings it back.
    tokio::time::sleep(RETRY_FIRST).await;
    pushed(&a.app.quiet().await, &[(1, Read)]);
    assert_eq!(shown(&mut a.app).await, [view(1, Outgoing, Read)]);
}

#[tokio::test(start_paused = true)]
async fn a_stopped_peer_gets_the_texts_after_its_start() {
    let (net, mut a, mut b) = friends().await;
    let (_, events) = b
        .app
        .ask(Action::AddressStop {
            address_id: address(),
        })
        .await;
    assert!(
        matches!(events.last(), Some(Event { body: EventBody::Addresses(view), .. })
            if view.addresses[0].state == crate::bridge::AddressState::Stopped),
        "{events:?}"
    );
    let calls = net.calls();
    let at = |wanted: Call| calls.iter().position(|call| *call == wanted);
    assert!(at(Call::Stop(b.key)).is_some());
    assert!(at(Call::Stop(b.key)) < at(Call::Join(b.key)));

    a.app.quiet().await;
    a.app.ask(send(1)).await;
    tokio::time::sleep(RETRY_FIRST).await;
    a.app.quiet().await;
    assert_eq!(shown(&mut a.app).await, [view(1, Outgoing, Queued)]);

    b.app
        .ask(Action::AddressStart {
            address_id: address(),
        })
        .await;
    pushed(&a.app.quiet().await, &[(1, Delivered)]);
}

#[tokio::test(start_paused = true)]
async fn a_text_sent_while_the_address_is_down_goes_out_at_its_start() {
    let (net, mut a, mut b) = friends().await;
    a.app
        .ask(Action::AddressStop {
            address_id: address(),
        })
        .await;
    b.app.quiet().await;
    let dialed = opens(&net);
    a.app.ask(send(1)).await;
    assert_eq!(opens(&net), dialed, "a stopped address dials nobody");

    let (_, events) = a
        .app
        .ask(Action::AddressStart {
            address_id: address(),
        })
        .await;
    pushed(&events, &[(1, Delivered)]);
    assert_eq!(shown(&mut b.app).await, [view(1, Incoming, Delivered)]);
}

#[tokio::test(start_paused = true)]
async fn pending_texts_go_out_after_a_restart() {
    let (net, mut a, mut b) = friends().await;
    b.app
        .ask(Action::AddressStop {
            address_id: address(),
        })
        .await;
    a.app.quiet().await;
    a.app.ask(send(1)).await;
    let App {
        handle,
        keys,
        journal,
        ..
    } = a.app;
    within(handle.shutdown()).await;
    b.app
        .ask(Action::AddressStart {
            address_id: address(),
        })
        .await;

    let mut again = boot(&net, keys, journal);
    again.ask(Action::PageReady).await;
    assert_eq!(shown(&mut again).await, [view(1, Outgoing, Delivered)]);
    assert_eq!(shown(&mut b.app).await, [view(1, Incoming, Delivered)]);
}

#[tokio::test(start_paused = true)]
async fn a_shutdown_ends_a_live_session() {
    let (net, a, mut b) = friends().await;
    within(a.app.handle.shutdown()).await;
    let calls = net.calls();
    let at = |wanted: Call| calls.iter().position(|call| *call == wanted);
    assert!(at(Call::Stop(a.key)).is_some());
    assert!(at(Call::Stop(a.key)) < at(Call::Join(a.key)));

    b.app.quiet().await;
    b.app.ask(send(1)).await;
    assert_eq!(shown(&mut b.app).await, [view(1, Outgoing, Queued)]);
}

#[tokio::test(start_paused = true)]
async fn a_shutdown_cancels_a_walk_in_flight() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let b = started(&net).await;
    net.script_dial(b.key, Dial::Hang);
    a.app.ask(add(&b.code)).await;

    within(a.app.handle.shutdown()).await;
    let release = Call::Release {
        host: a.key,
        key: b.key,
    };
    assert!(net.calls().contains(&release));
}

#[tokio::test(start_paused = true)]
async fn only_an_accepted_contact_is_dialed() {
    let net = ScriptNet::default();
    let a = started(&net).await;
    let b = started(&net).await;
    let mut a = with_pending(&net, a, b.key).await;
    a.app.ask(open()).await;
    assert_eq!(opens(&net), 0, "a pending contact");

    a.app.ask(accept()).await;
    assert_eq!(opens(&net), 1);
    tokio::time::sleep(RETRY_FIRST).await;
    a.app.ask(block()).await;
    a.app.ask(open()).await;
    assert_eq!(opens(&net), 1, "a blocked contact");

    a.app.ask(remove()).await;
    a.app.ask(open()).await;
    assert_eq!(opens(&net), 1, "a removed contact");
}

#[tokio::test(start_paused = true)]
async fn an_accept_that_is_saved_during_the_shutdown_dials_nobody() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let b = started(&net).await;
    a.app.journal.held.store(true, SeqCst);
    a.app.ask(add(&b.code)).await;

    let App {
        handle, journal, ..
    } = a.app;
    let shutdown = tokio::spawn(handle.shutdown());
    settle().await;
    journal.release();
    within(shutdown).await.expect("the shutdown ends");
    assert_eq!(opens(&net), 0);
}

#[tokio::test(start_paused = true)]
async fn a_stream_of_a_pending_or_blocked_contact_is_dropped() {
    let net = ScriptNet::default();
    let a = started(&net).await;
    let raw = start(&net, 60, 1, &[a.key]).await;
    let mut a = with_pending(&net, a, raw.key).await;

    net.force_allow(a.key, raw.key);
    let mut stream = raw.dial(a.key).await;
    ended(&mut stream).await;
    raw.release(a.key).await;

    a.app.ask(accept()).await;
    a.app.ask(block()).await;
    net.force_allow(a.key, raw.key);
    let mut stream = raw.dial(a.key).await;
    ended(&mut stream).await;
    raw.join().await;
}

#[tokio::test(start_paused = true)]
async fn a_contact_whose_accept_is_not_saved_is_neither_dialed_nor_served() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let raw = start(&net, 62, 1, &[a.key]).await;
    let code = ShareCodeText::new(&raw.key.to_share_code()).expect("the code is valid");
    a.app.journal.held.store(true, SeqCst);
    a.app.ask(add(&code)).await;
    a.app.ask(open()).await;
    let dial = Call::Open {
        host: a.key,
        key: raw.key,
    };
    assert!(!net.calls().contains(&dial));
    net.force_allow(a.key, raw.key);
    let mut stream = raw.dial(a.key).await;
    ended(&mut stream).await;
    raw.release(a.key).await;

    a.app.journal.release();
    a.app.quiet().await;
    assert!(net.calls().contains(&dial));
    raw.join().await;
}

/// The raw peer's side of one stream: sends one text, waits for its acknowledgement and
/// drops the stream.
async fn deliver<S: Wire>(own: Identity, to: PeerKey, stream: S, number: u64) {
    let mut conversation = Conversation::new(&own, named("Raw"), to);
    let text = proto::MessageText::new(&format!("text {number}")).expect("the text is valid");
    let time = TimestampHint::from_unix_seconds(0);
    conversation
        .enqueue_text(core_id(number), time, text)
        .expect("there is room");
    let (_commands, mut inbox) = mpsc::channel(1);
    let (events, mut reported) = mpsc::channel(8);
    let driver = drive(&mut conversation, stream, &mut inbox, &events);
    let acknowledged = async {
        while let Some(event) = reported.recv().await {
            if event == ConversationEvent::Received(core_id(number)) {
                return;
            }
        }
        panic!("no acknowledgement came");
    };
    within(async {
        tokio::select! {
            () = acknowledged => {}
            end = driver => panic!("the stream ended: {end:?}"),
        }
    })
    .await;
}

/// The number of new pages, and the last unread count told. The start and the end of a session
/// tell the contacts too.
fn pages_and_unread(events: &[Event]) -> (usize, Option<u64>) {
    let mut told = (0, None);
    for event in events {
        match &event.body {
            EventBody::Conversation(_) => told.0 += 1,
            EventBody::Contacts(view) => told.1 = view.contacts.first().map(|found| found.unread),
            other => panic!("unexpected: {other:?}"),
        }
    }
    told
}

#[tokio::test(start_paused = true)]
async fn a_text_sent_again_on_a_new_stream_is_shown_once() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let mut raw = start(&net, 61, 1, &[a.key]).await;
    let code = ShareCodeText::new(&raw.key.to_share_code()).expect("the code is valid");
    a.app.ask(add(&code)).await;
    a.app.ask(open()).await;

    let dialed = raw.admitted().await;
    deliver(identity(61, 1), a.key, dialed.stream, 7).await;
    let events = a.app.quiet().await;
    assert_eq!(pages_and_unread(&events), (1, Some(1)), "{events:?}");

    let again = raw.dial(a.key).await;
    deliver(identity(61, 1), a.key, again, 7).await;
    let events = a.app.quiet().await;
    assert_eq!(pages_and_unread(&events), (0, Some(1)), "{events:?}");
    assert_eq!(shown(&mut a.app).await, [view(7, Incoming, Delivered)]);
    raw.join().await;
}
