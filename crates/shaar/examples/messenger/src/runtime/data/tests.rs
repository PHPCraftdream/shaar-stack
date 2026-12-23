//! History and seam tests: every rule, each bound at its edge and one above. `walk` covers
//! a seeded sequence of operations.

mod walk;

use shaar::PeerKey;

use super::*;
use crate::bridge::{self, ErrorCode, MessageDirection, MessageState};
use crate::core::DisplayName;
use crate::core::contacts::{ConversationId, KeyLabel};
use crate::core::proto::{MessageId, MessageText, TEXT_MAX_BYTES};
use crate::core::state::{AddressId, Command, Model};

const CONV: ConversationId = ConversationId::new(1);

fn conv(number: u64) -> ConversationId {
    ConversationId::new(number)
}

fn id(number: u64) -> MessageId {
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&number.to_be_bytes());
    MessageId::from_bytes(bytes)
}

fn text(value: &str) -> MessageText {
    MessageText::new(value).unwrap()
}

fn full() -> MessageText {
    text(&"a".repeat(TEXT_MAX_BYTES))
}

/// A text charged exactly the longest text's length, so that the bounds of all conversations
/// divide evenly.
fn even() -> MessageText {
    text(&"a".repeat(TEXT_MAX_BYTES - MESSAGE_OVERHEAD_BYTES))
}

/// Sends message `number`; its time is the number too.
fn send(
    history: &mut History,
    conversation: ConversationId,
    number: u64,
    body: MessageText,
) -> Result<Option<Record>, HistoryError> {
    history.insert_outgoing(conversation, id(number), number, body)
}

fn receive(
    history: &mut History,
    conversation: ConversationId,
    number: u64,
    body: MessageText,
) -> Option<Record> {
    history.insert_incoming(conversation, id(number), number, body)
}

fn numbers(history: &History, conversation: ConversationId) -> Vec<u64> {
    history.entries(conversation).map(|e| e.time).collect()
}

fn pending(history: &History, conversation: ConversationId) -> Vec<u64> {
    history.pending(conversation).map(|e| e.time).collect()
}

fn state(history: &History, number: u64) -> Option<DeliveryState> {
    history.entry(CONV, id(number)).map(|e| e.state)
}

fn page(
    history: &History,
    conversation: ConversationId,
    before: Option<&bridge::MessageId>,
) -> Result<bridge::ConversationPage, ErrorCode> {
    let address = bridge::AddressId::new("1").unwrap();
    let contact = bridge::ContactId::new("2").unwrap();
    history.page(conversation, address, contact, before)
}

/// The message numbers of a page and whether older ones remain.
fn page_of(history: &History, before: Option<u64>) -> (Vec<u64>, bool) {
    let before = before.map(|number| bridge::MessageId::from(id(number)));
    let page = page(history, CONV, before.as_ref()).unwrap();
    let numbers = page
        .messages
        .iter()
        .map(|message| u64::from_str_radix(&message.id.as_str()[..16], 16).unwrap())
        .collect();
    (numbers, page.has_more)
}

#[test]
fn a_state_only_moves_up_its_rank_and_fails_from_queued_alone() {
    use DeliveryState::{Delivered, Failed, Queued, Read};
    let cases = [
        (Queued, Queued, Queued),
        (Queued, Failed, Failed),
        (Queued, Delivered, Delivered),
        (Queued, Read, Read),
        (Failed, Queued, Failed),
        (Failed, Failed, Failed),
        (Failed, Delivered, Delivered),
        (Failed, Read, Read),
        (Delivered, Queued, Delivered),
        (Delivered, Failed, Delivered),
        (Delivered, Delivered, Delivered),
        (Delivered, Read, Read),
        (Read, Queued, Read),
        (Read, Failed, Read),
        (Read, Delivered, Read),
        (Read, Read, Read),
    ];
    for (from, to, expected) in cases {
        let mut history = History::default();
        send(&mut history, CONV, 1, text("x")).unwrap();
        history.advance(CONV, id(1), from);
        let record = history.advance(CONV, id(1), to);
        let changed = (expected != from).then(|| Record::State(CONV, id(1), expected));
        assert_eq!(record, changed, "{from:?} then {to:?}");
        assert_eq!(state(&history, 1), Some(expected), "{from:?} then {to:?}");
        assert_eq!(history.has_pending(CONV), expected == Queued);
        assert_eq!(history.pending_bytes(), usize::from(expected == Queued));
    }
}

#[test]
fn an_incoming_message_is_delivered_until_the_user_reads_up_to_it() {
    let mut history = History::default();
    receive(&mut history, CONV, 1, text("a")).unwrap();
    assert_eq!(state(&history, 1), Some(DeliveryState::Delivered));
    // The peer's word is about our messages only.
    assert_eq!(history.advance(CONV, id(1), DeliveryState::Read), None);
    assert!(!history.has_pending(CONV));
    send(&mut history, CONV, 2, text("b")).unwrap();
    receive(&mut history, CONV, 3, text("c")).unwrap();
    receive(&mut history, CONV, 4, text("d")).unwrap();
    let mut replay = history.clone();
    let read = |number| Record::State(CONV, id(number), DeliveryState::Read);
    // The named message may be one of ours.
    assert_eq!(history.read_up_to(CONV, id(2)), [read(1)]);
    assert_eq!(history.read_up_to(CONV, id(4)), [read(3), read(4)]);
    assert!(history.read_up_to(CONV, id(4)).is_empty());
    assert!(history.read_up_to(CONV, id(9)).is_empty());
    assert_eq!(state(&history, 2), Some(DeliveryState::Queued));
    for record in [read(1), read(3), read(4)] {
        assert_eq!(replay.apply(record), Ok(()));
    }
    assert!(replay == history);
}

#[test]
fn a_held_id_is_idempotent_for_the_same_text_and_refused_otherwise() {
    let mut history = History::default();
    let first = send(&mut history, CONV, 1, text("one")).unwrap();
    let entry = Entry {
        id: id(1),
        direction: MessageDirection::Outgoing,
        text: text("one"),
        time: 1,
        state: DeliveryState::Queued,
    };
    assert_eq!(first, Some(Record::Appended(CONV, entry)));
    assert_eq!(send(&mut history, CONV, 1, text("one")), Ok(None));
    history.advance(CONV, id(1), DeliveryState::Delivered);
    assert_eq!(send(&mut history, CONV, 1, text("one")), Ok(None));
    assert_eq!(state(&history, 1), Some(DeliveryState::Delivered));

    receive(&mut history, CONV, 2, text("in")).unwrap();
    let before = history.clone();
    let taken = Err(HistoryError::IdTaken);
    assert_eq!(send(&mut history, CONV, 1, text("other")), taken);
    assert_eq!(send(&mut history, CONV, 2, text("in")), taken);
    assert_eq!(receive(&mut history, CONV, 1, text("one")), None);
    assert_eq!(receive(&mut history, CONV, 2, text("again")), None);
    assert!(history == before);
    // Another conversation has ids of its own.
    assert!(send(&mut history, conv(2), 1, text("x")).unwrap().is_some());
}

#[test]
fn pending_texts_come_oldest_first() {
    let mut history = History::default();
    send(&mut history, CONV, 1, text("a")).unwrap();
    receive(&mut history, CONV, 2, text("b")).unwrap();
    send(&mut history, CONV, 3, text("c")).unwrap();
    send(&mut history, CONV, 4, text("d")).unwrap();
    history.advance(CONV, id(3), DeliveryState::Failed);
    assert_eq!(pending(&history, CONV), [1, 4]);
    history.advance(CONV, id(1), DeliveryState::Delivered);
    assert_eq!(pending(&history, CONV), [4]);
    assert!(pending(&history, conv(2)).is_empty());
    assert!(!history.has_pending(conv(2)));
}

#[test]
fn pages_run_from_the_newest_back_by_one_hundred() {
    let mut history = History::default();
    for number in 1..=100 {
        receive(&mut history, CONV, number, text("a")).unwrap();
    }
    assert_eq!(page_of(&history, None), ((1..=100).collect(), false));
    send(&mut history, CONV, 101, text("b")).unwrap();
    assert_eq!(page_of(&history, None), ((2..=101).collect(), true));
    assert_eq!(page_of(&history, Some(2)), (vec![1], false));
    assert_eq!(page_of(&history, Some(1)), (Vec::new(), false));
    assert_eq!(page_of(&history, Some(999)), (Vec::new(), false));

    let newest = page(&history, CONV, None).unwrap();
    let last = newest.messages.last().unwrap();
    assert_eq!(last.direction, MessageDirection::Outgoing);
    assert_eq!(last.state, MessageState::Queued);
    assert_eq!(last.text.as_str(), "b");
    assert_eq!(newest.address_id.as_str(), "1");
    assert_eq!(newest.contact_id.as_str(), "2");

    let unknown = page(&history, conv(2), None).unwrap();
    assert!(unknown.messages.is_empty() && !unknown.has_more);
    let foreign = bridge::MessageId::new("not-hex").unwrap();
    assert_eq!(
        page(&history, CONV, Some(&foreign)),
        Err(ErrorCode::InvalidField)
    );
}

#[test]
fn a_page_stops_at_the_bridge_byte_bound() {
    let mut history = History::default();
    // Each of these is six bytes on the bridge, so one message fills a page.
    let wide = text(&"<".repeat(TEXT_MAX_BYTES));
    for number in 1..=3 {
        receive(&mut history, CONV, number, wide.clone()).unwrap();
    }
    assert_eq!(page_of(&history, None), (vec![3], true));
    assert_eq!(page_of(&history, Some(3)), (vec![2], true));
    assert_eq!(page_of(&history, Some(2)), (vec![1], false));
}

#[test]
fn the_message_bound_evicts_the_oldest_that_is_not_pending() {
    let mut history = History::default();
    send(&mut history, CONV, 1, text("a")).unwrap();
    for number in 2..=1000 {
        receive(&mut history, CONV, number, text("a")).unwrap();
    }
    assert_eq!(numbers(&history, CONV), (1..=1000).collect::<Vec<_>>());
    receive(&mut history, CONV, 1001, text("a")).unwrap();
    let held = numbers(&history, CONV);
    assert_eq!(held.len(), MAX_CONVERSATION_MESSAGES);
    assert_eq!(held[..2], [1, 3]);
    assert_eq!(pending(&history, CONV), [1]);
    // The page before an evicted message is empty.
    assert_eq!(page_of(&history, Some(2)), (Vec::new(), false));
}

#[test]
fn the_conversation_byte_bound_holds_exactly_and_evicts_one_above() {
    let mut history = History::default();
    let body = full();
    for number in 1..=256 {
        receive(&mut history, CONV, number, body.clone()).unwrap();
    }
    assert_eq!(history.bytes(), MAX_CONVERSATION_BYTES);
    assert_eq!(numbers(&history, CONV).len(), 256);
    receive(&mut history, CONV, 257, text("a")).unwrap();
    assert_eq!(numbers(&history, CONV), (2..=257).collect::<Vec<_>>());
    assert_eq!(history.bytes(), MAX_CONVERSATION_BYTES - TEXT_MAX_BYTES + 1);
}

#[test]
fn the_app_bound_evicts_from_the_largest_conversation() {
    let mut history = History::default();
    let body = even();
    for conversation in 1..=8 {
        for number in 0..256 {
            let number = conversation * 1000 + number;
            receive(&mut history, conv(conversation), number, body.clone()).unwrap();
        }
    }
    assert_eq!(history.charged_bytes(), MAX_HISTORY_BYTES);
    assert_eq!(numbers(&history, conv(1))[0], 1000);

    // All are equal: the lowest id gives way.
    receive(&mut history, conv(9), 9000, text("a")).unwrap();
    assert_eq!(numbers(&history, conv(1))[0], 1001);
    let one_small = MAX_HISTORY_BYTES - TEXT_MAX_BYTES + 1 + MESSAGE_OVERHEAD_BYTES;
    assert_eq!(history.charged_bytes(), one_small);
    // Conversation 1 is no longer among the largest.
    receive(&mut history, conv(9), 9001, even()).unwrap();
    assert_eq!(numbers(&history, conv(1))[0], 1001);
    assert_eq!(numbers(&history, conv(2))[0], 2001);
    assert_eq!(numbers(&history, conv(3))[0], 3000);
    assert_eq!(numbers(&history, conv(9)), [9000, 9001]);
    assert!(history.charged_bytes() <= MAX_HISTORY_BYTES);
}

#[test]
fn the_app_bound_passes_over_a_larger_conversation_that_is_all_pending() {
    let mut history = History::default();
    let body = even();
    for conversation in 1..=4 {
        for number in 0..128 {
            let number = conversation * 1000 + number;
            send(&mut history, conv(conversation), number, body.clone()).unwrap();
        }
    }
    for conversation in 5..=20 {
        for number in 0..96 {
            let number = conversation * 1000 + number;
            receive(&mut history, conv(conversation), number, body.clone()).unwrap();
        }
    }
    assert_eq!(history.charged_bytes(), MAX_HISTORY_BYTES);
    receive(&mut history, conv(21), 21_000, text("a")).unwrap();
    assert_eq!(numbers(&history, conv(5))[0], 5001);
    for conversation in 1..=4 {
        assert_eq!(pending(&history, conv(conversation)).len(), 128);
    }
}

#[test]
fn the_pending_count_bound_refuses_one_above_and_frees_on_delivery() {
    let mut history = History::default();
    for number in 1..=256 {
        assert!(
            send(&mut history, CONV, number, text("a"))
                .unwrap()
                .is_some()
        );
    }
    let before = history.clone();
    let refused = Err(HistoryError::PendingFull);
    assert_eq!(send(&mut history, CONV, 257, text("a")), refused);
    assert_eq!(send(&mut history, CONV, 1, text("a")), Ok(None));
    assert!(history == before);
    assert!(receive(&mut history, CONV, 258, text("a")).is_some());
    history.advance(CONV, id(1), DeliveryState::Delivered);
    assert!(send(&mut history, CONV, 257, text("a")).unwrap().is_some());
    assert_eq!(send(&mut history, CONV, 259, text("a")), refused);
}

#[test]
fn the_pending_byte_bound_of_a_conversation_holds_exactly() {
    let mut history = History::default();
    for number in 1..=128 {
        send(&mut history, CONV, number, full()).unwrap();
    }
    assert_eq!(history.pending_bytes(), MAX_PENDING_BYTES);
    let refused = Err(HistoryError::PendingFull);
    assert_eq!(send(&mut history, CONV, 129, text("a")), refused);
    assert!(
        send(&mut history, conv(2), 129, text("a"))
            .unwrap()
            .is_some()
    );
    history.advance(CONV, id(1), DeliveryState::Failed);
    assert!(send(&mut history, CONV, 129, full()).unwrap().is_some());
    assert_eq!(send(&mut history, CONV, 130, text("a")), refused);
}

#[test]
fn the_pending_byte_bound_of_the_app_holds_exactly() {
    let mut history = History::default();
    let body = even();
    for conversation in 1..=4 {
        for number in 0..128 {
            let number = conversation * 1000 + number;
            send(&mut history, conv(conversation), number, body.clone()).unwrap();
        }
    }
    assert_eq!(history.pending_charged_bytes(), MAX_HISTORY_PENDING_BYTES);
    let refused = Err(HistoryError::PendingFull);
    assert_eq!(send(&mut history, conv(5), 1, text("a")), refused);
    assert!(receive(&mut history, conv(5), 2, text("a")).is_some());
    history.advance(conv(1), id(1000), DeliveryState::Read);
    assert!(send(&mut history, conv(5), 1, even()).unwrap().is_some());
    assert_eq!(send(&mut history, conv(5), 3, text("a")), refused);
}

#[test]
fn tiny_messages_are_bounded_by_the_charge_of_each() {
    let each = MESSAGE_OVERHEAD_BYTES + 1;
    let mut history = History::default();
    let held = (MAX_HISTORY_BYTES / each) as u64;
    for number in 0..held {
        receive(&mut history, conv(number / 1000 + 1), number, text("a")).unwrap();
    }
    assert_eq!(history.bytes() as u64, held);
    receive(&mut history, conv(1000), held, text("a")).unwrap();
    assert_eq!(history.bytes() as u64, held, "one gave way");
    assert_eq!(numbers(&history, conv(1))[0], 1);
    assert!(history.charged_bytes() <= MAX_HISTORY_BYTES);

    let mut history = History::default();
    let waiting = (MAX_HISTORY_PENDING_BYTES / each) as u64;
    for number in 0..waiting {
        let conversation = conv(number / 256 + 1);
        send(&mut history, conversation, number, text("a")).unwrap();
    }
    assert_eq!(history.pending_bytes() as u64, waiting);
    let refused = send(&mut history, conv(1000), waiting, text("a"));
    assert_eq!(refused, Err(HistoryError::PendingFull));
}

#[test]
fn an_evicted_conversation_gives_its_room_back() {
    const CONVERSATIONS: u64 = 40;
    let mut history = History::default();
    let body = text(&"a".repeat(2000));
    // Each fills up once; the app bound then cuts every one down to a fraction.
    for conversation in 1..=CONVERSATIONS {
        for number in 0..MAX_CONVERSATION_MESSAGES as u64 {
            let number = conversation * 10_000 + number;
            receive(&mut history, conv(conversation), number, body.clone()).unwrap();
        }
    }
    for conversation in (1..=CONVERSATIONS).map(conv) {
        let held = history.entries(conversation).count();
        assert!(held < MAX_CONVERSATION_MESSAGES / 4, "{held}");
        let (entries, ids) = history.room(conversation);
        assert!(entries <= 4 * held, "{entries} for {held}");
        assert!(ids <= 8 * held, "{ids} for {held}");
    }
}

#[test]
fn removing_a_conversation_frees_its_bytes() {
    let mut history = History::default();
    send(&mut history, CONV, 1, text("one")).unwrap();
    receive(&mut history, CONV, 2, text("two")).unwrap();
    send(&mut history, conv(2), 3, text("three")).unwrap();
    assert_eq!(history.remove(CONV), Some(Record::Dropped(CONV)));
    assert_eq!(history.remove(CONV), None);
    assert!(numbers(&history, CONV).is_empty());
    assert!(!history.has_pending(CONV));
    assert_eq!((history.bytes(), history.pending_bytes()), (5, 5));
    assert_eq!(history.charged_bytes(), 5 + MESSAGE_OVERHEAD_BYTES);
    assert_eq!(history.pending_charged_bytes(), 5 + MESSAGE_OVERHEAD_BYTES);
}

#[test]
fn the_conversations_listed_are_those_that_hold_a_message() {
    let mut history = History::default();
    send(&mut history, conv(1), 1, text("a")).unwrap();
    receive(&mut history, conv(2), 2, text("b"));
    history.remove(conv(1));
    assert_eq!(history.conversations().collect::<Vec<_>>(), [conv(2)]);
}

#[test]
fn replayed_records_give_the_same_history_and_a_retry_changes_nothing() {
    let mut history = History::default();
    let mut records = Vec::new();
    for number in 1..=1001 {
        records.extend(receive(&mut history, CONV, number, text("a")));
    }
    records.extend(send(&mut history, CONV, 2000, text("out")).unwrap());
    records.extend(history.advance(CONV, id(2000), DeliveryState::Delivered));
    records.extend(history.advance(CONV, id(2000), DeliveryState::Read));
    records.extend(send(&mut history, conv(2), 1, text("two")).unwrap());
    records.extend(history.remove(conv(2)));

    let mut replay = History::default();
    for record in records {
        assert_eq!(replay.apply(record.clone()), Ok(()));
        assert_eq!(replay.apply(record), Ok(()));
    }
    assert!(replay == history);

    let other = Entry {
        id: id(2000),
        direction: MessageDirection::Outgoing,
        text: text("other"),
        time: 0,
        state: DeliveryState::Queued,
    };
    let refused = replay.apply(Record::Appended(CONV, other));
    assert_eq!(refused, Err(HistoryError::IdTaken));
}

#[test]
fn debug_output_shows_no_text_name_or_label() {
    let mut model = Model::empty();
    model
        .apply(Command::AddAddress {
            id: AddressId::new(1),
            label: DisplayName::new("private-note").unwrap(),
            key: PeerKey::of(&Identity::from_seed([7; 32])),
            key_label: KeyLabel::new("store-label").unwrap(),
        })
        .unwrap();
    let mut history = History::default();
    let record = send(&mut history, CONV, 1, text("secret-words"))
        .unwrap()
        .unwrap();
    let mut saved = Saved::default();
    saved.apply(Record::Model(model.snapshot())).unwrap();
    saved.apply(record.clone()).unwrap();
    let shown = [
        format!("{record:?}"),
        format!("{:?}", Record::Model(model.snapshot())),
        format!("{:?}", history.entry(CONV, id(1))),
        format!("{history:?}"),
        format!("{saved:?}"),
    ];
    for shown in shown {
        for hidden in ["secret-words", "private-note", "store-label"] {
            assert!(!shown.contains(hidden), "{shown}");
        }
    }
}

#[tokio::test]
async fn the_key_store_labels_by_public_key_and_forgets_on_delete() {
    let keys = MemoryKeys::default();
    let (label, identity) = keys.create().await.unwrap();
    let public = PeerKey::of(&identity);
    assert_eq!(
        label.as_str(),
        format!("addr-{}", &public.to_string()[..32])
    );
    assert_eq!(PeerKey::of(&keys.load(&label).await.unwrap()), public);
    let (second, _) = keys.create().await.unwrap();
    assert_ne!(second, label);

    assert_eq!(keys.delete(&label).await, Ok(()));
    assert!(matches!(keys.load(&label).await, Err(StoreError::Missing)));
    assert_eq!(keys.delete(&label).await, Ok(()));
    assert!(keys.load(&second).await.is_ok());
}

#[tokio::test]
async fn the_journal_reports_durability_and_holds_it_on_request() {
    let journal = MemoryJournal::default();
    let mut durable = journal.durable();
    let mut history = History::default();
    assert_eq!(*durable.borrow(), 0);

    let first = send(&mut history, CONV, 1, text("one")).unwrap().unwrap();
    assert_eq!(journal.append(vec![first]), 1);
    assert_eq!(*durable.borrow_and_update(), 1);

    journal.hold();
    let second = receive(&mut history, CONV, 2, text("two")).unwrap();
    let model = Model::empty().snapshot();
    let records = vec![second, Record::Model(model.clone())];
    assert_eq!(journal.append(records), 2);
    assert!(!durable.has_changed().unwrap());
    assert_eq!(*durable.borrow(), 1);
    journal.release();
    assert_eq!(*durable.borrow_and_update(), 2);
    assert_eq!(journal.append(Vec::new()), 2);
    assert!(!durable.has_changed().unwrap());

    let saved = journal.load().await.unwrap();
    assert!(saved.history == history);
    assert_eq!(saved.model, Some(model));

    let other = Entry {
        id: id(1),
        direction: MessageDirection::Outgoing,
        text: text("other"),
        time: 0,
        state: DeliveryState::Queued,
    };
    journal.append(vec![Record::Appended(CONV, other)]);
    assert_eq!(journal.load().await, Err(StoreError::Failed));
}

#[tokio::test]
async fn the_picker_answers_once_and_the_clock_stays_where_set() {
    let picker = MemoryPicker::default();
    assert!(picker.pick().await.is_none());
    picker.choose(vec![1, 2, 3]);
    let mut file = Vec::new();
    let mut chosen = picker.pick().await.unwrap();
    chosen.read_to_end(&mut file).unwrap();
    assert_eq!(file, [1, 2, 3]);
    assert!(picker.pick().await.is_none());

    let clock = MemoryClock::default();
    assert_eq!(clock.unix_seconds(), 0);
    clock.set(1_700_000_000);
    assert_eq!(clock.unix_seconds(), 1_700_000_000);
}

#[test]
fn unread_counts_the_texts_of_the_peer_that_the_user_has_not_read() {
    let mut history = History::default();
    assert_eq!(history.unread(CONV), 0);
    receive(&mut history, CONV, 1, text("in"));
    send(&mut history, CONV, 2, text("out")).unwrap();
    history.advance(CONV, id(2), DeliveryState::Read);
    receive(&mut history, CONV, 3, text("in"));
    receive(&mut history, CONV, 3, text("again"));
    receive(&mut history, conv(2), 4, text("in"));
    assert_eq!((history.unread(CONV), history.unread(conv(2))), (2, 1));
    history.read_up_to(CONV, id(2));
    assert_eq!(history.unread(CONV), 1);
    history.read_up_to(CONV, id(3));
    history.read_up_to(CONV, id(3));
    assert_eq!((history.unread(CONV), history.unread(conv(2))), (0, 1));
    history.remove(conv(2));
    assert_eq!(history.unread(conv(2)), 0);
}

#[test]
fn an_evicted_text_is_no_longer_unread() {
    let mut history = History::default();
    for number in 0..=MAX_CONVERSATION_MESSAGES as u64 {
        receive(&mut history, CONV, number, text("in"));
    }
    assert_eq!(history.unread(CONV), MAX_CONVERSATION_MESSAGES);
}

#[test]
fn eviction_names_only_a_conversation_that_lost_an_unread_text() {
    let mut history = History::default();
    let most = MAX_CONVERSATION_MESSAGES as u64;
    for number in 0..most {
        receive(&mut history, CONV, number, text("in"));
    }
    assert!(history.take_uncounted().is_empty());
    send(&mut history, CONV, most, text("out")).unwrap();
    assert_eq!(Vec::from_iter(history.take_uncounted()), [CONV]);
    assert!(history.take_uncounted().is_empty(), "taken once");
    // A read text that goes changes no count.
    history.read_up_to(CONV, id(most - 1));
    receive(&mut history, CONV, most + 1, text("in"));
    assert!(history.take_uncounted().is_empty());

    // The bound of all conversations: the one that gives way is named, not the sender.
    let mut history = History::default();
    for conversation in 1..=8 {
        for number in 0..256 {
            let number = conversation * 1000 + number;
            receive(&mut history, conv(conversation), number, even()).unwrap();
        }
    }
    send(&mut history, conv(9), 9000, text("a")).unwrap();
    assert_eq!(Vec::from_iter(history.take_uncounted()), [conv(1)]);
}
