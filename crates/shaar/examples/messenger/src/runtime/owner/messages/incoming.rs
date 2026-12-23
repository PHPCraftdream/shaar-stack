//! What concerns the receipt of texts: the user's read marks, the texts that arrive and what
//! the peer and a session say about them.
//!
//! The unread count of a contact comes from the history, so each change of it marks the
//! contacts of the address for the page.

use super::{chat_of, named};
use crate::bridge::{self, MessageDirection};
use crate::core::contacts::{ContactId, TrustState};
use crate::core::proto::{ConversationError, DEDUP_WINDOW, MessageId, TextMessage};
use crate::runtime::data::{Clock, DeliveryState, Record};
use crate::runtime::owner::output::Ticket;
use crate::runtime::owner::{Env, Owner};

impl<E: Env> Owner<E> {
    /// Marks the incoming messages up to `message` as read. A success has no answer.
    pub(in super::super) fn conversation_read(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
        message: &bridge::MessageId,
    ) {
        let target = named(&self.model, address, contact).and_then(|found| {
            let id = MessageId::try_from(message)?;
            Ok((chat_of(found), found.conversation(), id))
        });
        let (chat, conversation, id) = match target {
            Ok(target) => target,
            Err(code) => return self.output.fail(ticket, code),
        };
        self.output.settle(ticket);
        let records = self.history.read_up_to(conversation, id);
        if records.is_empty() {
            return;
        }
        if self.output.watched.contains(&chat) {
            let marked = records.iter().filter_map(|record| match record {
                Record::State(_, id, _) => Some((chat, *id)),
                _ => None,
            });
            self.output.states.extend(marked);
        }
        let receipts = self.messages.receipts.entry(chat.1).or_default();
        receipts.extend(records.iter().filter_map(|record| match record {
            Record::State(_, id, _) => Some(*id),
            _ => None,
        }));
        let excess = receipts.len().saturating_sub(DEDUP_WINDOW);
        receipts.drain(..excess);
        self.append(records);
        // Its unread count changed.
        self.output.contacts.insert(chat.0);
        self.receipts_ready(chat.1);
    }

    /// A text of the peer arrived. It is dropped unless the contact is accepted, and when the
    /// conversation already holds its id; its sender is told once the record is durable.
    pub(in super::super) fn text_arrived(&mut self, contact: ContactId, message: &TextMessage) {
        let Some(found) = self
            .model
            .contact(contact)
            .filter(|found| found.trust() == TrustState::Accepted)
        else {
            return;
        };
        let (chat, conversation) = (chat_of(found), found.conversation());
        let time = self.messages.clock.unix_seconds();
        let (id, text) = (message.id(), message.text().clone());
        let record = self.history.insert_incoming(conversation, id, time, text);
        let new = record.is_some();
        if let Some(record) = record {
            self.append(vec![record]);
            self.recount();
        }
        // An id of one of ours holds nothing of the peer's: nothing to confirm.
        let held = self.history.entry(conversation, id);
        let Some(held) = held.filter(|held| held.direction == MessageDirection::Incoming) else {
            return;
        };
        let read = !new && held.state == DeliveryState::Read;
        // Also for a text held already: its sender may have seen no acknowledgement.
        self.sessions.confirm_later(contact, self.revision, id);
        // Read while no conversation knew the text, as after a restart: told again.
        if read {
            let receipts = self.messages.receipts.entry(contact).or_default();
            if receipts.len() < DEDUP_WINDOW && !receipts.contains(&id) {
                receipts.push_back(id);
            }
            self.receipts_ready(contact);
        }
        if new {
            // Its unread count changed; the page marks an open conversation read at once.
            self.output.contacts.insert(chat.0);
            if self.output.watched.contains(&chat) {
                self.output.pages.insert(chat);
            }
        }
    }

    /// Marks the lists of the addresses where eviction lowered an unread count.
    pub(in super::super) fn recount(&mut self) {
        let lowered = self.history.take_uncounted();
        if lowered.is_empty() {
            return;
        }
        let model = &self.model;
        let addresses = model.addresses().map(|address| address.id());
        self.output.contacts.extend(addresses.filter(|&address| {
            let mut contacts = model.contacts_of(address);
            contacts.any(|contact| lowered.contains(&contact.conversation()))
        }));
    }

    /// The peer acknowledged one of our texts.
    pub(in super::super) fn peer_received(&mut self, contact: ContactId, id: MessageId) {
        self.advance_text(contact, id, DeliveryState::Delivered);
    }

    /// The peer read one of our texts; this may come before its acknowledgement.
    pub(in super::super) fn peer_read(&mut self, contact: ContactId, id: MessageId) {
        self.advance_text(contact, id, DeliveryState::Read);
    }

    /// The conversation refused a command. A text stays pending for the next top-up; a read
    /// mark refused for room is handed out again.
    pub(in super::super) fn not_queued(
        &mut self,
        contact: ContactId,
        id: MessageId,
        error: ConversationError,
    ) {
        if error != ConversationError::Backpressure {
            return;
        }
        let Some(found) = self.model.contact(contact) else {
            return;
        };
        // A text read may be evicted by now: only one known to be ours has no receipt.
        let ours = self
            .history
            .entry(found.conversation(), id)
            .is_some_and(|entry| entry.direction == MessageDirection::Outgoing);
        if !ours {
            let receipts = self.messages.receipts.entry(contact).or_default();
            if receipts.len() < DEDUP_WINDOW && !receipts.contains(&id) {
                receipts.push_front(id);
            }
        }
    }

    /// Whether a read mark of the contact waits for a session.
    pub(in super::super) fn has_receipts(&self, contact: ContactId) -> bool {
        let waiting = self.messages.receipts.get(&contact);
        waiting.is_some_and(|receipts| !receipts.is_empty())
    }

    /// Takes the oldest read mark that no session has taken.
    pub(in super::super) fn next_receipt(&mut self, contact: ContactId) -> Option<MessageId> {
        self.messages.receipts.get_mut(&contact)?.pop_front()
    }
}

/// The unread counts across addresses, on an owner without its loop.
#[cfg(test)]
mod tests {
    use shaar::PeerKey;
    use shaar::identity::Identity;

    use super::super::tests::{arrived, body, command, events, mid, owner_with};
    use crate::bridge::{self, Action, Event, EventBody};
    use crate::core::DisplayName;
    use crate::core::contacts::{ContactId, ConversationId, KeyLabel, TrustState};
    use crate::core::proto::{MessageId, TEXT_MAX_BYTES};
    use crate::core::state::{AddressId, Command, Model};
    use crate::runtime::data::{History, MESSAGE_OVERHEAD_BYTES, Record};

    /// Accepted, on the first address.
    const BOB: ContactId = ContactId::new(1);
    const BOB_TALK: ConversationId = ConversationId::new(1);
    /// Accepted, on the second address.
    const CAROL: ContactId = ContactId::new(3);

    fn add_carol(model: &mut Model) {
        let address = AddressId::new(2);
        let name = DisplayName::new("other").expect("the name is valid");
        let key = |seed| PeerKey::of(&Identity::from_seed([seed; 32]));
        let mut apply = |command| {
            model.apply(command).expect("the command applies");
        };
        apply(Command::AddAddress {
            id: address,
            label: name.clone(),
            key: key(4),
            key_label: KeyLabel::new("other-key").expect("the label is valid"),
        });
        apply(Command::AddContact {
            id: CAROL,
            address,
            conversation: ConversationId::new(CAROL.get()),
            name,
            key: key(5),
        });
        apply(Command::SetTrust {
            contact: CAROL,
            trust: TrustState::Accepted,
        });
    }

    /// The unread counts of each contact list among `events`, with its address.
    fn lists(events: Vec<Event>) -> Vec<(bridge::AddressId, Vec<u64>)> {
        events
            .into_iter()
            .filter_map(|event| match event.body {
                EventBody::Contacts(view) => {
                    let unread = view.contacts.iter().map(|contact| contact.unread);
                    Some((view.address_id, unread.collect()))
                }
                _ => None,
            })
            .collect()
    }

    fn of(address: u64, unread: &[u64]) -> (bridge::AddressId, Vec<u64>) {
        (AddressId::new(address).into(), unread.to_vec())
    }

    fn send_to_carol(number: u64) -> Action {
        Action::SendText {
            address_id: AddressId::new(2).into(),
            contact_id: CAROL.into(),
            message_id: mid(number).into(),
            text: bridge::MessageText::new("x").expect("the text is valid"),
        }
    }

    #[tokio::test]
    async fn a_text_for_another_address_is_counted_there_until_read() {
        let mut owner = owner_with(Vec::new()).await;
        add_carol(&mut owner.model);
        owner.text_arrived(CAROL, &arrived(1, "in"));
        assert_eq!(lists(events(&mut owner)), [of(2, &[1])]);
        let read = Action::ConversationRead {
            address_id: AddressId::new(2).into(),
            contact_id: CAROL.into(),
            message_id: mid(1).into(),
        };
        command(&mut owner, read);
        assert_eq!(lists(events(&mut owner)), [of(2, &[0])]);
    }

    #[tokio::test]
    async fn an_own_send_that_evicts_elsewhere_sends_that_list_again() {
        // Eight conversations of 256 texts fill the bound of all; Bob's has the lowest id,
        // so it gives way first.
        let size = TEXT_MAX_BYTES - MESSAGE_OVERHEAD_BYTES;
        let text = body(&"a".repeat(size));
        let mut history = History::default();
        let mut records: Vec<Record> = Vec::new();
        let others = (10..=16).map(ConversationId::new);
        for (index, talk) in std::iter::once(BOB_TALK).chain(others).enumerate() {
            for number in 0..256 {
                let id: MessageId = mid(index as u64 * 1000 + number);
                records.extend(history.insert_incoming(talk, id, 0, text.clone()));
            }
        }
        let mut owner = owner_with(records).await;
        add_carol(&mut owner.model);

        command(&mut owner, send_to_carol(9000));
        assert_eq!(owner.history.unread(BOB_TALK), 255);
        assert_eq!(lists(events(&mut owner)), [of(1, &[255, 0])]);
        // The room of the evicted text is free: nothing else goes.
        command(&mut owner, send_to_carol(9001));
        assert!(lists(events(&mut owner)).is_empty());
    }

    #[tokio::test]
    async fn an_own_send_that_evicts_its_own_unread_text_sends_its_list_again() {
        let mut history = History::default();
        let records: Vec<Record> = (1..=1000)
            .filter_map(|number| history.insert_incoming(BOB_TALK, mid(number), 0, body("in")))
            .collect();
        let mut owner = owner_with(records).await;
        let send = Action::SendText {
            address_id: AddressId::new(1).into(),
            contact_id: BOB.into(),
            message_id: mid(2000).into(),
            text: bridge::MessageText::new("out").expect("the text is valid"),
        };
        command(&mut owner, send);
        assert_eq!(lists(events(&mut owner)), [of(1, &[999, 0])]);
    }
}
