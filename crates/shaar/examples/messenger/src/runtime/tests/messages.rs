//! The messages as the page sees them: sending, pages and read marks, by bridge texts over a
//! saved state. What a session reports is covered beside the functions it calls.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use shaar::PeerKey;
use shaar::identity::Identity;

use super::{App, TestJournal, settle, within};
use crate::bridge::{
    Action, AddressId, ContactId, ConversationPage, ErrorCode, Event, EventBody, MessageDirection,
    MessageId, MessageState, MessageStateView, MessageText, MessageView, RequestId,
};
use crate::core::contacts::{self, ConversationId, KeyLabel, TrustState};
use crate::core::state::{self, Command, Model};
use crate::core::{DisplayName, proto};
use crate::runtime::MAX_UNSAVED;
use crate::runtime::data::{DeliveryState, History, Journal, Record};

/// The conversation of contact 1, the accepted one of address 1.
const TALK: ConversationId = ConversationId::new(1);

fn address(id: &str) -> AddressId {
    AddressId::new(id).expect("the id is valid")
}

fn contact(id: &str) -> ContactId {
    ContactId::new(id).expect("the id is valid")
}

fn core_id(number: u64) -> proto::MessageId {
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&number.to_be_bytes());
    proto::MessageId::from_bytes(bytes)
}

fn message(number: u64) -> MessageId {
    core_id(number).into()
}

fn body(text: &str) -> proto::MessageText {
    proto::MessageText::new(text).expect("the text is valid")
}

fn send_to(address_id: &str, contact_id: &str, message_id: MessageId, text: &str) -> Action {
    Action::SendText {
        address_id: address(address_id),
        contact_id: contact(contact_id),
        message_id,
        text: MessageText::new(text).expect("the text is valid"),
    }
}

fn send(number: u64, text: &str) -> Action {
    send_to("1", "1", message(number), text)
}

fn page_of(address_id: &str, contact_id: &str, before: Option<MessageId>) -> Action {
    Action::ConversationPage {
        address_id: address(address_id),
        contact_id: contact(contact_id),
        before,
    }
}

fn page(before: Option<u64>) -> Action {
    page_of("1", "1", before.map(message))
}

fn read_of(address_id: &str, contact_id: &str, message_id: MessageId) -> Action {
    Action::ConversationRead {
        address_id: address(address_id),
        contact_id: contact(contact_id),
        message_id,
    }
}

fn read(number: u64) -> Action {
    read_of("1", "1", message(number))
}

fn outgoing(number: u64, text: &str) -> MessageView {
    MessageView {
        id: message(number),
        direction: MessageDirection::Outgoing,
        text: MessageText::new(text).expect("the text is valid"),
        state: MessageState::Queued,
    }
}

fn answered(request_id: RequestId, messages: Vec<MessageView>) -> Event {
    let page = ConversationPage {
        address_id: address("1"),
        contact_id: contact("1"),
        messages,
        has_more: false,
    };
    Event::answer(request_id, EventBody::Conversation(page))
}

fn refused(request_id: RequestId, code: ErrorCode) -> Event {
    Event::answer_error(request_id, code)
}

fn state_push(number: u64, state: MessageState) -> Event {
    Event::push(EventBody::MessageState(MessageStateView {
        address_id: address("1"),
        contact_id: contact("1"),
        message_id: message(number),
        state,
    }))
}

/// The unread count of contact 1 in each contact list of address 1 among `events`, and the
/// other events.
fn split_counts(events: Vec<Event>) -> (Vec<u64>, Vec<Event>) {
    let mut counts = Vec::new();
    let mut others = Vec::new();
    for event in events {
        match &event.body {
            EventBody::Contacts(view) => counts.push(view.contacts[0].unread),
            _ => others.push(event),
        }
    }
    (counts, others)
}

/// The page that alone answers `request_id`.
fn only_page(request_id: &RequestId, events: Vec<Event>) -> ConversationPage {
    let [event] = <[Event; 1]>::try_from(events).expect("one event");
    assert_eq!(event.request_id.as_ref(), Some(request_id));
    match event.body {
        EventBody::Conversation(page) => page,
        other => panic!("not a page: {other:?}"),
    }
}

fn ids(page: &ConversationPage) -> Vec<MessageId> {
    page.messages.iter().map(|view| view.id.clone()).collect()
}

fn numbered(numbers: impl Iterator<Item = u64>) -> Vec<MessageId> {
    numbers.map(message).collect()
}

/// Two addresses: on the first, contact 1 is accepted, 2 pending and 3 blocked; contact 4 is
/// accepted on the second.
fn model() -> Model {
    let mut model = Model::empty();
    let name = DisplayName::new("name").expect("the name is valid");
    let key = |seed| PeerKey::of(&Identity::from_seed([seed; 32]));
    let mut apply = |command| {
        model.apply(command).expect("the command applies");
    };
    for id in [1, 2] {
        apply(Command::AddAddress {
            id: state::AddressId::new(id),
            label: name.clone(),
            key: key(id as u8),
            key_label: KeyLabel::new(&format!("key-{id}")).expect("the label is valid"),
        });
    }
    for (id, on, trust) in [
        (1, 1, Some(TrustState::Accepted)),
        (2, 1, None),
        (3, 1, Some(TrustState::Blocked)),
        (4, 2, Some(TrustState::Accepted)),
    ] {
        let found = contacts::ContactId::new(id);
        apply(Command::AddContact {
            id: found,
            address: state::AddressId::new(on),
            conversation: ConversationId::new(id),
            name: name.clone(),
            key: key(10 + id as u8),
        });
        if let Some(trust) = trust {
            apply(Command::SetTrust {
                contact: found,
                trust,
            });
        }
    }
    model
}

/// An app over the saved model and `history`, with a loaded page.
async fn ready(history: Vec<Record>) -> App {
    let journal = Arc::<TestJournal>::default();
    journal
        .memory
        .append(vec![Record::Model(model().snapshot())]);
    journal.memory.append(history);
    // What is loaded is durable; else it would count against the unsaved bound.
    journal.release();
    let mut app = App::start(Arc::default(), journal);
    app.ask(Action::PageReady).await;
    app
}

#[tokio::test(start_paused = true)]
async fn a_sent_text_is_answered_with_the_newest_page_and_a_repeat_adds_nothing() {
    let mut app = ready(Vec::new()).await;
    let (id, events) = app.ask(page(None)).await;
    assert_eq!(events, [answered(id, Vec::new())]);

    let (id, events) = app.ask(send(1, "one")).await;
    assert_eq!(events, [answered(id, vec![outgoing(1, "one")])]);
    let revision = app.journal.revision();
    let (id, events) = app.ask(send(1, "one")).await;
    assert_eq!(events, [answered(id, vec![outgoing(1, "one")])]);
    let (id, events) = app.ask(send(1, "another")).await;
    assert_eq!(events, [refused(id, ErrorCode::InvalidField)]);
    assert_eq!(app.journal.revision(), revision, "nothing was added");

    // The address is stopped: its texts stay queued.
    let both = vec![outgoing(1, "one"), outgoing(2, "two")];
    let (id, events) = app.ask(send(2, "two")).await;
    assert_eq!(events, [answered(id, both.clone())]);
    let (id, events) = app.ask(page(None)).await;
    assert_eq!(events, [answered(id, both)]);
    assert_eq!(app.journal.saved().await.history.entries(TALK).count(), 2);
}

#[tokio::test(start_paused = true)]
async fn only_an_accepted_contact_of_the_address_takes_a_text() {
    let mut app = ready(Vec::new()).await;
    let revision = app.journal.revision();
    for (on, to, code) in [
        ("1", "2", ErrorCode::ContactNotAccepted),
        ("1", "3", ErrorCode::ContactNotAccepted),
        ("1", "4", ErrorCode::UnknownContact),
        ("1", "9", ErrorCode::UnknownContact),
        ("1", "x", ErrorCode::UnknownContact),
        ("9", "1", ErrorCode::UnknownAddress),
    ] {
        let (id, events) = app.ask(send_to(on, to, message(1), "hi")).await;
        assert_eq!(events, [refused(id, code)], "{on} {to}");
        // The history of a contact that exists can be read whatever its trust.
        let (id, events) = app.ask(page_of(on, to, None)).await;
        if code == ErrorCode::ContactNotAccepted {
            assert!(only_page(&id, events).messages.is_empty());
            let (_, events) = app.ask(read_of(on, to, message(1))).await;
            assert!(events.is_empty());
        } else {
            assert_eq!(events, [refused(id, code)], "{on} {to}");
            let (id, events) = app.ask(read_of(on, to, message(1))).await;
            assert_eq!(events, [refused(id, code)], "{on} {to}");
        }
    }
    assert_eq!(app.journal.revision(), revision);
}

#[tokio::test(start_paused = true)]
async fn sending_stops_at_the_pending_bound_of_a_conversation() {
    let mut history = History::default();
    let records = (1..=256)
        .flat_map(|number| history.insert_outgoing(TALK, core_id(number), 0, body("x")))
        .flatten()
        .collect();
    let mut app = ready(records).await;
    let revision = app.journal.revision();
    let (id, events) = app.ask(send(257, "x")).await;
    assert_eq!(events, [refused(id, ErrorCode::LimitExceeded)]);
    let (id, events) = app.ask(send(1, "x")).await;
    let newest = only_page(&id, events);
    assert_eq!(ids(&newest), numbered(157..=256));
    assert!(newest.has_more);
    assert_eq!(app.journal.revision(), revision);
    // Another conversation has a bound of its own.
    let (id, events) = app.ask(send_to("2", "4", message(1), "x")).await;
    assert_eq!(only_page(&id, events).messages.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_sent_text_is_answered_only_after_it_is_durable() {
    let mut app = ready(Vec::new()).await;
    app.journal.held.store(true, SeqCst);
    let first = app.send(send(1, "one"));
    // A repeat of an unsaved text waits for the same record.
    let again = app.send(send(1, "one"));
    assert!(app.quiet().await.is_empty());

    app.journal.release();
    let one = vec![outgoing(1, "one")];
    assert_eq!(
        app.quiet().await,
        [answered(first, one.clone()), answered(again, one)]
    );
}

/// Sends that wait for a held journal do not stop the input; at the bound the next one is
/// refused. `text_of` numbers the text of each send.
async fn sends_wait_then_are_refused(text_of: fn(u64) -> u64) {
    let mut app = ready(Vec::new()).await;
    app.journal.held.store(true, SeqCst);
    let mut waiting = Vec::new();
    for number in 1..=MAX_UNSAVED {
        waiting.push(app.send(send(text_of(number), "one")));
        settle().await;
    }
    assert!(app.quiet().await.is_empty());
    let (id, events) = app.ask(send(MAX_UNSAVED + 1, "more")).await;
    assert_eq!(events, [refused(id, ErrorCode::LimitExceeded)]);

    app.journal.release();
    let answers = app.quiet().await;
    let answered: Vec<RequestId> = answers
        .iter()
        .filter_map(|event| event.request_id.clone())
        .collect();
    assert_eq!(answered, waiting);
}

#[tokio::test(start_paused = true)]
async fn unsaved_texts_are_bounded() {
    sends_wait_then_are_refused(|number| number).await;
}

#[tokio::test(start_paused = true)]
async fn answers_that_wait_for_one_record_are_bounded() {
    // Only the first of them adds to the journal: the bound on what is gated holds.
    sends_wait_then_are_refused(|_| 1).await;
}

#[tokio::test(start_paused = true)]
async fn a_lost_journal_fails_what_is_not_saved() {
    let mut app = ready(Vec::new()).await;
    app.ask(page(None)).await;
    app.ask(send(1, "kept")).await;
    app.journal.held.store(true, SeqCst);
    let lost = app.send(send(2, "lost"));
    // A repeat of a saved text waits behind the unsaved one.
    let again = app.send(send(1, "kept"));
    assert!(app.quiet().await.is_empty());

    app.journal.lose();
    assert_eq!(
        app.quiet().await,
        [
            refused(lost, ErrorCode::Internal),
            refused(again, ErrorCode::Internal),
            state_push(2, MessageState::Failed),
            Event::push_error(ErrorCode::Internal),
        ]
    );
    for action in [send(2, "lost"), send(3, "new")] {
        let (id, events) = app.ask(action).await;
        assert_eq!(events, [refused(id, ErrorCode::Internal)]);
    }
    let failed = MessageView {
        state: MessageState::Failed,
        ..outgoing(2, "lost")
    };
    let (id, events) = app.ask(page(None)).await;
    assert_eq!(events, [answered(id, vec![outgoing(1, "kept"), failed])]);
    within(app.handle.shutdown()).await;
}

#[tokio::test(start_paused = true)]
async fn a_long_conversation_is_paged_without_a_gap_or_a_repeat() {
    let mut history = History::default();
    let mut records = Vec::new();
    for number in 1..=250 {
        let id = core_id(number);
        if number % 2 == 0 {
            let sent = history.insert_outgoing(TALK, id, 0, body("out"));
            records.extend(sent.expect("there is room"));
            records.extend(history.advance(TALK, id, DeliveryState::Delivered));
        } else {
            records.extend(history.insert_incoming(TALK, id, 0, body("in")));
        }
    }
    let mut app = ready(records).await;
    // Each page holds the messages from `first` up to, not with, `end`.
    for (before, first, end, more) in [
        (None, 151, 251, true),
        (Some(151), 51, 151, true),
        (Some(51), 1, 51, false),
        (Some(1), 1, 1, false),
    ] {
        let (id, events) = app.ask(page(before)).await;
        let shown = only_page(&id, events);
        assert_eq!(ids(&shown), numbered(first..end), "{before:?}");
        assert_eq!(shown.has_more, more, "{before:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_page_before_an_evicted_or_unknown_message_is_empty() {
    let mut history = History::default();
    let records = (1..=1001)
        .filter_map(|number| history.insert_incoming(TALK, core_id(number), 0, body("in")))
        .collect();
    let mut app = ready(records).await;
    // Message 1 was evicted and 2 is the oldest held.
    for before in [1, 2, 5000] {
        let (id, events) = app.ask(page(Some(before))).await;
        assert_eq!(events, [answered(id, Vec::new())], "{before}");
    }
    let (id, events) = app.ask(page(Some(3))).await;
    assert_eq!(ids(&only_page(&id, events)), [message(2)]);
}

#[tokio::test(start_paused = true)]
async fn reading_marks_the_incoming_messages_up_to_one_without_an_answer() {
    let mut history = History::default();
    let mut records = Vec::new();
    records.extend(history.insert_incoming(TALK, core_id(1), 0, body("in")));
    let sent = history.insert_outgoing(TALK, core_id(2), 0, body("out"));
    records.extend(sent.expect("there is room"));
    for number in [3, 4] {
        records.extend(history.insert_incoming(TALK, core_id(number), 0, body("in")));
    }
    let mut app = ready(records).await;
    let start = app.journal.revision();

    // Up to one of ours; then the same again and an unknown one; then up to the newest.
    for (number, revision, unread) in [
        (2, 1, Some(2)),
        (2, 1, None),
        (9, 1, None),
        (4, 2, Some(0)),
        (1, 2, None),
    ] {
        let (_, events) = app.ask(read(number)).await;
        let (counts, others) = split_counts(events);
        assert_eq!(counts, Vec::from_iter(unread), "{number}");
        assert!(others.is_empty(), "{number}");
        assert_eq!(app.journal.revision(), start + revision, "{number}");
    }
    let (id, events) = app.ask(page(None)).await;
    let states: Vec<MessageState> = only_page(&id, events)
        .messages
        .iter()
        .map(|view| view.state)
        .collect();
    use MessageState::{Queued, Read};
    assert_eq!(states, [Read, Queued, Read, Read]);
}

#[tokio::test(start_paused = true)]
async fn reading_a_watched_conversation_pushes_each_new_mark_once() {
    let mut history = History::default();
    let records = (1..=3)
        .filter_map(|number| history.insert_incoming(TALK, core_id(number), 0, body("in")))
        .collect();
    let mut app = ready(records).await;
    app.ask(page(None)).await;
    let (_, events) = app.ask(read(2)).await;
    let read_up_to_two = [1, 2].map(|number| state_push(number, MessageState::Read));
    let (counts, others) = split_counts(events);
    assert_eq!(counts, [1]);
    assert_eq!(others, read_up_to_two);
    let (_, events) = app.ask(read(2)).await;
    assert!(events.is_empty());
    let (_, events) = app.ask(read(3)).await;
    let (counts, others) = split_counts(events);
    assert_eq!(counts, [0]);
    assert_eq!(others, [state_push(3, MessageState::Read)]);
}

#[tokio::test(start_paused = true)]
async fn saved_pending_texts_survive_a_restart() {
    let mut app = ready(Vec::new()).await;
    app.ask(send(1, "one")).await;
    app.ask(send(2, "two")).await;
    let App {
        handle,
        keys,
        journal,
        ..
    } = app;
    within(handle.shutdown()).await;

    let mut app = App::start(keys, journal);
    app.ask(Action::PageReady).await;
    let both = vec![outgoing(1, "one"), outgoing(2, "two")];
    let (id, events) = app.ask(send(1, "one")).await;
    assert_eq!(events, [answered(id, both.clone())]);
    let (id, events) = app.ask(send(1, "other")).await;
    assert_eq!(events, [refused(id, ErrorCode::InvalidField)]);
    let (id, events) = app.ask(send(3, "three")).await;
    let mut all = both;
    all.push(outgoing(3, "three"));
    assert_eq!(events, [answered(id, all)]);
}
