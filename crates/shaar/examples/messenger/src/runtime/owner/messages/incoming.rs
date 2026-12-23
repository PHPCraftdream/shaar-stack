//! What concerns the receipt of texts: the user's read marks, the texts that arrive and what
//! the peer and a session say about them.
//!
//! The unread count of a contact comes from the history, so each change of it marks the
//! contacts of the address for the page.

use super::{chat_of, named};
use crate::bridge::{self, ErrorCode, MessageDirection};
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
