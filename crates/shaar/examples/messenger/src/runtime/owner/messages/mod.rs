//! The conversations: what the page reads and writes, and what a session reports of one.
//!
//! The history is the authority for the texts. A text to send is saved before its command is
//! answered and before a session gets it. A read receipt is not saved: one that was never
//! sent is lost at a restart.

mod incoming;

use std::collections::{HashMap, HashSet, VecDeque};

use super::output::{Chat, Reply, Ticket};
use super::{Env, Owner};
use crate::bridge::{self, ErrorCode, EventBody};
use crate::core::contacts::{Contact, ContactId, ConversationId, TrustState};
use crate::core::proto::{self, MessageId};
use crate::core::state::{AddressId, Model};
use crate::runtime::data::{Clock, DeliveryState, Entry, StoreError};

/// What the owner keeps about messages beside the history.
pub(super) struct MessagesState<C: Clock> {
    clock: C,
    /// Texts whose record is not yet durable: no session gets them.
    unsaved: HashSet<(ConversationId, MessageId)>,
    /// Incoming texts the user has read whose receipt no session has taken, oldest first. A
    /// conversation marks ids of its window of seen ones only, so no more are kept.
    receipts: HashMap<ContactId, VecDeque<MessageId>>,
}

impl<C: Clock> MessagesState<C> {
    pub(super) fn new(clock: C) -> Self {
        Self {
            clock,
            unsaved: HashSet::new(),
            receipts: HashMap::new(),
        }
    }

    /// Takes what a loaded model fixes.
    pub(super) fn load(&mut self, _model: &Model) {}

    /// The wall clock, in Unix seconds.
    pub(super) fn now(&self) -> u64 {
        self.clock.unix_seconds()
    }

    /// Drops what is kept for a removed contact.
    pub(super) fn forget(&mut self, contact: ContactId) {
        self.receipts.remove(&contact);
    }
}

/// The contact the page names, on the address it names.
fn named<'a>(
    model: &'a Model,
    address: &bridge::AddressId,
    contact: &bridge::ContactId,
) -> Result<&'a Contact, ErrorCode> {
    let address = AddressId::try_from(address)?;
    model.address(address).ok_or(ErrorCode::UnknownAddress)?;
    let contact = ContactId::try_from(contact)?;
    model
        .contact(contact)
        .filter(|found| found.address() == address)
        .ok_or(ErrorCode::UnknownContact)
}

fn chat_of(contact: &Contact) -> Chat {
    (contact.address(), contact.id())
}

impl<E: Env> Owner<E> {
    /// The newest page, which watches the conversation from now on, or the page before
    /// `before`.
    pub(super) fn conversation_page(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
        before: Option<bridge::MessageId>,
    ) {
        let (chat, conversation) = match named(&self.model, address, contact) {
            Ok(found) => (chat_of(found), found.conversation()),
            Err(code) => return self.output.fail(ticket, code),
        };
        let Some(before) = before else {
            self.output.watched.insert(chat);
            self.output.reply(ticket, Reply::Conversation(chat));
            return self.wake_talk(chat.1);
        };
        let page = self
            .history
            .page(conversation, chat.0.into(), chat.1.into(), Some(&before));
        match page {
            Ok(page) => {
                let body = EventBody::Conversation(page);
                self.output.reply(ticket, Reply::Body(body));
            }
            Err(code) => self.output.fail(ticket, code),
        }
    }

    /// Takes a text to send. The same text under the same id is answered again and added
    /// once.
    pub(super) fn send_text(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
        message: &bridge::MessageId,
        text: bridge::MessageText,
    ) {
        let target = named(&self.model, address, contact).and_then(|found| {
            if found.trust() != TrustState::Accepted {
                return Err(ErrorCode::ContactNotAccepted);
            }
            let id = MessageId::try_from(message)?;
            Ok((chat_of(found), found.conversation(), id))
        });
        let (chat, conversation, id) = match target {
            Ok(target) => target,
            Err(code) => return self.output.fail(ticket, code),
        };
        if !self.can_save() {
            return self.output.fail(ticket, (&StoreError::Failed).into());
        }
        let time = self.messages.clock.unix_seconds();
        let text = proto::MessageText::from(&text);
        let record = match self.history.insert_outgoing(conversation, id, time, text) {
            Ok(record) => record,
            Err(error) => return self.output.fail(ticket, (&error).into()),
        };
        let new = record.is_some();
        if let Some(record) = record {
            self.append(vec![record]);
            self.messages.unsaved.insert((conversation, id));
            self.recount();
        }
        // A repeated text waits too: its first record may not be durable yet.
        let revision = self.revision;
        let ticket = self.output.park(ticket);
        self.after_durable(revision, move |owner: &mut Self, saved| {
            // A key change may have moved the contact meanwhile.
            let chat = owner.model.contact(chat.1).map_or(chat, chat_of);
            if !saved {
                if new {
                    // Never to be sent: failed in memory, since nothing more is saved.
                    owner.messages.unsaved.remove(&(conversation, id));
                    let failed = owner
                        .history
                        .advance(conversation, id, DeliveryState::Failed);
                    if failed.is_some() && owner.output.watched.contains(&chat) {
                        owner.output.states.insert((chat, id));
                    }
                }
                return owner.output.fail(ticket, (&StoreError::Failed).into());
            }
            owner.output.reply(ticket, Reply::Conversation(chat));
            if new {
                owner.messages.unsaved.remove(&(conversation, id));
                owner.text_ready(chat.1, id);
            }
        });
    }

    /// The saved texts of a contact that still wait for delivery, oldest first.
    pub(super) fn pending_texts(&self, contact: ContactId) -> impl Iterator<Item = &Entry> {
        let conversation = self.model.contact(contact).map(Contact::conversation);
        conversation.into_iter().flat_map(move |conversation| {
            self.history
                .pending(conversation)
                .filter(move |entry| !self.messages.unsaved.contains(&(conversation, entry.id)))
        })
    }

    /// Moves one of our texts up to `state`: saved, and shown where it is watched.
    fn advance_text(&mut self, contact: ContactId, id: MessageId, state: DeliveryState) {
        let Some(found) = self.model.contact(contact) else {
            return;
        };
        let (chat, conversation) = (chat_of(found), found.conversation());
        let Some(record) = self.history.advance(conversation, id, state) else {
            return;
        };
        self.append(vec![record]);
        if self.output.watched.contains(&chat) {
            self.output.states.insert((chat, id));
        }
    }
}

/// The functions a session calls, on an owner without its loop.
#[cfg(test)]
mod tests {
    use shaar::PeerKey;
    use shaar::identity::Identity;
    use tokio::sync::{mpsc, watch};

    use super::*;
    use crate::bridge::{
        Action, Command as PageCommand, ContactsView, ConversationPage, Event, MessageDirection,
        MessageState, MessageStateView, MessageView, RequestId, decode_event, encode_command,
    };
    use crate::core::DisplayName;
    use crate::core::contacts::KeyLabel;
    use crate::core::proto::{ConversationError, DEDUP_WINDOW, TextMessage, TimestampHint};
    use crate::core::state::Command;
    use crate::runtime::QrKeys;
    use crate::runtime::data::{
        History, Journal, MemoryClock, MemoryJournal, MemoryKeys, MemoryPicker, Record,
    };
    use crate::runtime::net::{Directory, SdkNet};

    type Seams = (SdkNet, MemoryKeys, MemoryJournal, MemoryPicker, MemoryClock);

    /// Accepted; its conversation has the same number.
    const BOB: ContactId = ContactId::new(1);
    const BOB_TALK: ConversationId = ConversationId::new(1);
    /// Not accepted yet.
    const EVE: ContactId = ContactId::new(2);

    pub(super) fn mid(number: u64) -> MessageId {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&number.to_be_bytes());
        MessageId::from_bytes(bytes)
    }

    pub(super) fn body(text: &str) -> proto::MessageText {
        proto::MessageText::new(text).expect("the text is valid")
    }

    pub(super) fn arrived(number: u64, text: &str) -> TextMessage {
        TextMessage::new(mid(number), TimestampHint::from_unix_seconds(7), body(text))
    }

    /// One address with Bob and Eve.
    fn model() -> Model {
        let mut model = Model::empty();
        let address = AddressId::new(1);
        let name = DisplayName::new("name").expect("the name is valid");
        let key = |seed| PeerKey::of(&Identity::from_seed([seed; 32]));
        let mut apply = |command| model.apply(command).expect("the command applies");
        apply(Command::AddAddress {
            id: address,
            label: name.clone(),
            key: key(1),
            key_label: KeyLabel::new("key").expect("the label is valid"),
        });
        for (contact, seed) in [(BOB, 2), (EVE, 3)] {
            apply(Command::AddContact {
                id: contact,
                address,
                conversation: ConversationId::new(contact.get()),
                name: name.clone(),
                key: key(seed),
            });
        }
        apply(Command::SetTrust {
            contact: BOB,
            trust: TrustState::Accepted,
        });
        model
    }

    pub(super) fn command(owner: &mut Owner<Seams>, action: Action) {
        let request_id = RequestId::new("r").expect("the id is valid");
        let command = PageCommand { request_id, action };
        owner.command(&encode_command(&command).expect("the command is valid"));
    }

    /// Releases what is durable and takes every event that is then owed.
    pub(super) fn events(owner: &mut Owner<Seams>) -> Vec<Event> {
        let durable = owner.journal.durable();
        let saved = *durable.borrow();
        owner.release_gate(saved);
        std::iter::from_fn(|| owner.output.render(&owner.model, &owner.history))
            .map(|text| decode_event(&text).expect("a bridge event"))
            .collect()
    }

    /// A loaded owner with a ready page, over Bob's saved `history`.
    pub(super) async fn owner_with(history: Vec<Record>) -> Owner<Seams> {
        let journal = MemoryJournal::default();
        journal.append(vec![Record::Model(model().snapshot())]);
        journal.append(history);
        let saved = journal.load().await;
        let (inbound, _) = mpsc::channel(1);
        let (notes, _) = mpsc::channel(1);
        let (qr, _) = watch::channel(QrKeys::new());
        let clock = MemoryClock::default();
        clock.set(42);
        let seams = (
            SdkNet::direct(Directory::default()),
            MemoryKeys::default(),
            journal,
            MemoryPicker::default(),
            clock,
        );
        let mut owner = Owner::new(seams, inbound, notes, qr);
        owner.load(saved);
        command(&mut owner, Action::PageReady);
        events(&mut owner);
        owner
    }

    fn open(owner: &mut Owner<Seams>) -> Vec<Event> {
        let action = Action::ConversationPage {
            address_id: AddressId::new(1).into(),
            contact_id: BOB.into(),
            before: None,
        };
        command(owner, action);
        events(owner)
    }

    fn send(owner: &mut Owner<Seams>, number: u64, text: &str) {
        let action = Action::SendText {
            address_id: AddressId::new(1).into(),
            contact_id: BOB.into(),
            message_id: mid(number).into(),
            text: bridge::MessageText::new(text).expect("the text is valid"),
        };
        command(owner, action);
    }

    fn read(owner: &mut Owner<Seams>, number: u64) {
        let action = Action::ConversationRead {
            address_id: AddressId::new(1).into(),
            contact_id: BOB.into(),
            message_id: mid(number).into(),
        };
        command(owner, action);
    }

    fn view(number: u64, direction: MessageDirection, text: &str) -> MessageView {
        MessageView {
            id: mid(number).into(),
            direction,
            text: bridge::MessageText::new(text).expect("the text is valid"),
            state: match direction {
                MessageDirection::Incoming => MessageState::Delivered,
                MessageDirection::Outgoing => MessageState::Queued,
            },
        }
    }

    fn newest(messages: Vec<MessageView>) -> EventBody {
        EventBody::Conversation(ConversationPage {
            address_id: AddressId::new(1).into(),
            contact_id: BOB.into(),
            messages,
            has_more: false,
        })
    }

    fn answer(body: EventBody) -> Event {
        Event::answer(RequestId::new("r").expect("the id is valid"), body)
    }

    fn state_push(number: u64, state: MessageState) -> Event {
        Event::push(EventBody::MessageState(MessageStateView {
            address_id: AddressId::new(1).into(),
            contact_id: BOB.into(),
            message_id: mid(number).into(),
            state,
        }))
    }

    /// The unread counts of a pushed contact list, Bob first; `None` for another event.
    fn unread_of(event: &Event) -> Option<Vec<u64>> {
        match &event.body {
            EventBody::Contacts(ContactsView { contacts, .. }) => {
                Some(contacts.iter().map(|contact| contact.unread).collect())
            }
            _ => None,
        }
    }

    /// The events without the contact lists.
    fn talk(events: Vec<Event>) -> Vec<Event> {
        let talk = events.into_iter();
        talk.filter(|event| unread_of(event).is_none()).collect()
    }

    /// The unread counts of the contact lists among `events`.
    fn counted(events: &[Event]) -> Vec<Vec<u64>> {
        events.iter().filter_map(unread_of).collect()
    }

    fn pending(owner: &Owner<Seams>) -> Vec<MessageId> {
        owner.pending_texts(BOB).map(|entry| entry.id).collect()
    }

    fn state(owner: &Owner<Seams>, number: u64) -> Option<DeliveryState> {
        owner
            .history
            .entry(BOB_TALK, mid(number))
            .map(|entry| entry.state)
    }

    fn receipts(owner: &mut Owner<Seams>) -> Vec<MessageId> {
        std::iter::from_fn(|| owner.next_receipt(BOB)).collect()
    }

    /// Records of `incoming` received texts, numbered from 1.
    fn received(incoming: u64) -> (History, Vec<Record>) {
        let mut history = History::default();
        let records = (1..=incoming)
            .filter_map(|number| history.insert_incoming(BOB_TALK, mid(number), 0, body("in")))
            .collect();
        (history, records)
    }

    #[tokio::test]
    async fn an_arrived_text_is_saved_and_pushed_to_a_watched_conversation_only() {
        let mut owner = owner_with(Vec::new()).await;
        owner.text_arrived(BOB, &arrived(1, "a"));
        let first = events(&mut owner);
        assert_eq!(counted(&first), [[1, 0]]);
        assert!(talk(first).is_empty(), "nobody watches yet");
        let entry = owner.history.entry(BOB_TALK, mid(1)).expect("it is held");
        assert_eq!(entry.time, 42, "the local clock stamps it");

        let one = view(1, MessageDirection::Incoming, "a");
        assert_eq!(open(&mut owner), [answer(newest(vec![one.clone()]))]);
        owner.text_arrived(BOB, &arrived(2, "b"));
        owner.text_arrived(BOB, &arrived(3, "c"));
        let all = vec![
            one,
            view(2, MessageDirection::Incoming, "b"),
            view(3, MessageDirection::Incoming, "c"),
        ];
        let both = events(&mut owner);
        assert_eq!(counted(&both), [[3, 0]]);
        assert_eq!(talk(both), [Event::push(newest(all))]);

        let revision = owner.revision;
        owner.text_arrived(BOB, &arrived(2, "again"));
        owner.text_arrived(EVE, &arrived(4, "pending"));
        owner.text_arrived(ContactId::new(9), &arrived(5, "unknown"));
        assert!(events(&mut owner).is_empty());
        assert_eq!(owner.revision, revision);
        assert_eq!(owner.history.entries(ConversationId::new(2)).count(), 0);
        let saved = owner.journal.load().await.expect("the journal is read");
        assert!(saved.history == owner.history);
    }

    #[tokio::test]
    async fn only_unseen_texts_of_the_peer_are_counted() {
        let mut owner = owner_with(Vec::new()).await;
        open(&mut owner);
        send(&mut owner, 1, "ours");
        assert!(counted(&events(&mut owner)).is_empty(), "ours never count");
        owner.peer_received(BOB, mid(1));
        assert!(counted(&events(&mut owner)).is_empty());

        owner.text_arrived(BOB, &arrived(2, "in"));
        assert_eq!(counted(&events(&mut owner)), [[1, 0]]);
        owner.text_arrived(BOB, &arrived(2, "in"));
        assert!(events(&mut owner).is_empty(), "a repeat counts nothing");
        // What the page does for the conversation it shows.
        read(&mut owner, 2);
        assert_eq!(counted(&events(&mut owner)), [[0, 0]]);
        read(&mut owner, 2);
        assert!(events(&mut owner).is_empty());
    }

    #[tokio::test]
    async fn the_unread_count_is_shown_again_after_a_load() {
        let (mut history, mut records) = received(3);
        records.extend(history.read_up_to(BOB_TALK, mid(1)));
        let mut owner = owner_with(records).await;
        command(&mut owner, Action::PageReady);
        assert_eq!(counted(&events(&mut owner)), [[2, 0]]);
    }

    #[tokio::test]
    async fn receipts_move_our_texts_up_once_and_a_blocked_output_gets_the_latest() {
        let mut owner = owner_with(Vec::new()).await;
        open(&mut owner);
        send(&mut owner, 1, "one");
        send(&mut owner, 2, "two");
        events(&mut owner);

        // The first is read before its acknowledgement, the second after it.
        owner.peer_read(BOB, mid(1));
        owner.peer_received(BOB, mid(1));
        owner.peer_received(BOB, mid(2));
        owner.peer_read(BOB, mid(2));
        assert_eq!(
            events(&mut owner),
            [
                state_push(1, MessageState::Read),
                state_push(2, MessageState::Read),
            ]
        );
        assert!(pending(&owner).is_empty());

        let revision = owner.revision;
        owner.peer_received(BOB, mid(1));
        owner.peer_read(BOB, mid(2));
        owner.peer_read(BOB, mid(9));
        owner.peer_received(EVE, mid(1));
        owner.peer_read(ContactId::new(9), mid(1));
        assert!(events(&mut owner).is_empty());
        assert_eq!(owner.revision, revision, "nothing moved");

        owner.text_arrived(BOB, &arrived(3, "in"));
        events(&mut owner);
        owner.peer_read(BOB, mid(3));
        assert!(events(&mut owner).is_empty(), "the word is about ours");
        assert_eq!(state(&owner, 3), Some(DeliveryState::Delivered));
    }

    #[tokio::test]
    async fn an_unwatched_conversation_gets_no_state_push() {
        let mut owner = owner_with(Vec::new()).await;
        send(&mut owner, 1, "one");
        events(&mut owner);
        owner.peer_received(BOB, mid(1));
        assert!(events(&mut owner).is_empty());
        assert_eq!(state(&owner, 1), Some(DeliveryState::Delivered));
        let saved = owner.journal.load().await.expect("the journal is read");
        assert!(saved.history == owner.history);
    }

    #[tokio::test]
    async fn pending_texts_are_handed_out_oldest_first_and_only_once_saved() {
        let mut owner = owner_with(Vec::new()).await;
        owner.journal.hold();
        send(&mut owner, 2, "first");
        send(&mut owner, 1, "second");
        assert!(events(&mut owner).is_empty(), "no answer before durability");
        assert!(pending(&owner).is_empty(), "nothing is handed on either");

        owner.journal.release();
        let both = newest(vec![
            view(2, MessageDirection::Outgoing, "first"),
            view(1, MessageDirection::Outgoing, "second"),
        ]);
        assert_eq!(events(&mut owner), [answer(both.clone()), answer(both)]);
        assert_eq!(pending(&owner), [mid(2), mid(1)]);
        assert_eq!(owner.pending_texts(EVE).count(), 0);
        assert_eq!(owner.pending_texts(ContactId::new(9)).count(), 0);
    }

    #[tokio::test]
    async fn saved_pending_texts_are_handed_out_after_a_load() {
        let mut history = History::default();
        let mut records = Vec::new();
        for number in 1..=3 {
            let sent = history.insert_outgoing(BOB_TALK, mid(number), 0, body("out"));
            records.extend(sent.expect("there is room"));
        }
        records.extend(history.advance(BOB_TALK, mid(2), DeliveryState::Delivered));
        let owner = owner_with(records).await;
        assert_eq!(pending(&owner), [mid(1), mid(3)]);
    }

    #[tokio::test]
    async fn a_read_mark_is_handed_out_once_and_again_after_backpressure() {
        let (mut history, mut records) = received(3);
        let sent = history.insert_outgoing(BOB_TALK, mid(4), 0, body("out"));
        records.extend(sent.expect("there is room"));
        let mut owner = owner_with(records).await;
        read(&mut owner, 2);
        let after = events(&mut owner);
        assert!(talk(after).is_empty(), "a success has no answer");

        assert_eq!(owner.next_receipt(BOB), Some(mid(1)));
        owner.not_queued(BOB, mid(1), ConversationError::Backpressure);
        owner.not_queued(BOB, mid(1), ConversationError::Backpressure);
        assert_eq!(receipts(&mut owner), [mid(1), mid(2)]);
        owner.not_queued(BOB, mid(1), ConversationError::UnknownMessage);
        read(&mut owner, 2);
        assert!(receipts(&mut owner).is_empty());

        for error in [
            ConversationError::DuplicateMessageId,
            ConversationError::Backpressure,
            ConversationError::Closed,
        ] {
            owner.not_queued(BOB, mid(4), error);
            assert_eq!(pending(&owner), [mid(4)]);
            assert!(receipts(&mut owner).is_empty());
        }

        read(&mut owner, 4);
        owner.forget_talk(BOB);
        assert_eq!(owner.next_receipt(BOB), None);
    }

    #[tokio::test]
    async fn a_read_mark_outlives_its_evicted_message() {
        // A full conversation: the next arrival evicts the oldest text.
        let (_, records) = received(1000);
        let mut owner = owner_with(records).await;
        read(&mut owner, 1);
        events(&mut owner);
        assert_eq!(owner.next_receipt(BOB), Some(mid(1)));
        owner.text_arrived(BOB, &arrived(1001, "in"));
        assert_eq!(state(&owner, 1), None);
        owner.not_queued(BOB, mid(1), ConversationError::Backpressure);
        owner.not_queued(ContactId::new(9), mid(1), ConversationError::Backpressure);
        assert_eq!(receipts(&mut owner), [mid(1)]);
        assert_eq!(owner.next_receipt(ContactId::new(9)), None);
    }

    #[tokio::test]
    async fn no_more_read_marks_wait_than_a_conversation_remembers() {
        let window = DEDUP_WINDOW as u64;
        let (_, records) = received(window + 80);
        let mut owner = owner_with(records).await;
        read(&mut owner, window + 80);
        let waiting = receipts(&mut owner);
        assert_eq!(waiting.len(), DEDUP_WINDOW);
        assert_eq!(waiting.first(), Some(&mid(81)));
        assert_eq!(waiting.last(), Some(&mid(window + 80)));
    }
}
