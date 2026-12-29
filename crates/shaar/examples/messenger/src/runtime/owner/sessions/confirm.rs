//! Telling senders that their texts are stored. An acknowledgement follows the durable record
//! of its text, and waits here for it: not in the gate, whose bound stops the page's input. A
//! journal that is lost makes nothing durable, so then nothing more is acknowledged.

use std::collections::{BTreeSet, HashMap, VecDeque};

use super::super::{Env, Owner};
use crate::core::contacts::ContactId;
use crate::core::proto::{DEDUP_WINDOW, DriverCommand, MessageId};
use crate::runtime::data::Revision;
use crate::runtime::link::Place;

/// The received texts whose records are not yet durable.
#[derive(Default)]
pub(super) struct Unconfirmed {
    /// Per contact by ascending revision, no more than a conversation remembers: an older
    /// text sent again is delivered anew and confirmed then.
    waiting: HashMap<ContactId, VecDeque<(Revision, MessageId, Option<Place>)>>,
    /// Each contact with something waiting, under the revision of its oldest.
    order: BTreeSet<(Revision, ContactId)>,
}

impl Unconfirmed {
    /// Revisions of one contact never fall.
    pub(super) fn push(&mut self, contact: ContactId, revision: Revision, message: MessageId) {
        let queue = self.waiting.entry(contact).or_default();
        if queue.len() >= DEDUP_WINDOW
            && let Some((oldest, ..)) = queue.pop_front()
        {
            self.order.remove(&(oldest, contact));
        }
        queue.push_back((revision, message, None));
        if let Some(&(first, ..)) = queue.front() {
            self.order.insert((first, contact));
        }
    }

    /// Keeps the place of the newest text of the contact, if that is `message`, until it
    /// is taken; else the place is freed.
    pub(super) fn keep(&mut self, contact: ContactId, message: MessageId, place: Place) {
        let newest = self.waiting.get_mut(&contact).and_then(VecDeque::back_mut);
        if let Some(newest) = newest.filter(|newest| newest.1 == message) {
            newest.2 = Some(place);
        }
    }

    /// Frees every place, when nothing will become durable any more.
    pub(super) fn free_places(&mut self) {
        for (.., place) in self.waiting.values_mut().flatten() {
            *place = None;
        }
    }

    /// The next text whose record is durable at `saved`.
    pub(super) fn take(&mut self, saved: Revision) -> Option<(ContactId, MessageId)> {
        let &(_, contact) = self.order.first().filter(|(first, _)| *first <= saved)?;
        self.order.pop_first();
        let queue = self.waiting.get_mut(&contact)?;
        // Its place is freed here.
        let (_, message, _) = queue.pop_front()?;
        match queue.front() {
            Some(&(next, ..)) => {
                self.order.insert((next, contact));
            }
            None => {
                self.waiting.remove(&contact);
            }
        }
        Some((contact, message))
    }

    /// Whether a text of the contact is not yet durable.
    pub(super) fn waits(&self, contact: ContactId) -> bool {
        self.waiting.contains_key(&contact)
    }

    /// Whether this text of the contact is not yet durable; the queue is bounded by the window.
    pub(super) fn holds(&self, contact: ContactId, message: MessageId) -> bool {
        let queue = self.waiting.get(&contact);
        queue.is_some_and(|queue| queue.iter().any(|&(_, waiting, _)| waiting == message))
    }

    pub(super) fn forget(&mut self, contact: ContactId) {
        let queue = self.waiting.remove(&contact);
        if let Some(&(first, ..)) = queue.as_ref().and_then(VecDeque::front) {
            self.order.remove(&(first, contact));
        }
    }
}

impl<E: Env> Owner<E> {
    /// Confirms to their senders the texts whose records are durable at `saved`.
    pub(in crate::runtime::owner) fn confirm_saved(&mut self, saved: Revision) {
        while let Some((contact, message)) = self.sessions.unconfirmed.take(saved) {
            if let Some(talk) = self.sessions.talks.get_mut(&contact) {
                talk.keep_confirm(message);
                self.confirms_ready(contact);
            }
        }
    }

    /// Hands the waiting confirmations to the live session, or to the conversation while no
    /// task holds it. While a session is ending they wait.
    pub(super) fn confirms_ready(&mut self, contact: ContactId) {
        let Some(talk) = self.sessions.talks.get_mut(&contact) else {
            return;
        };
        match (&mut talk.session, &mut talk.conversation) {
            (None, Some(conversation)) => {
                for message in talk.confirms.drain(..) {
                    // Refused only for a text this conversation does not remember.
                    let _ = conversation.confirm_stored(message);
                }
            }
            (Some(session), _) if !session.ending => {
                while let Some(&message) = talk.confirms.front() {
                    let Ok(place) = session.commands.try_reserve() else {
                        session.backlog = true;
                        break;
                    };
                    place.send(DriverCommand::Stored(message));
                    talk.confirms.pop_front();
                }
            }
            _ => {}
        }
    }
}
