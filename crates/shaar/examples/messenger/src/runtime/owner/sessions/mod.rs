//! The live sessions of the contacts: the streams their hosts admit or their walks bring,
//! and the one task of each live stream. See `dial` for when a contact is dialed.
//!
//! A contact has at most one session task, and one walk or release, at a time. Its
//! conversation (outbox and window of seen ids) moves into the task and back. Of two streams
//! of one contact one is kept by a fixed order (see `replaces`), whatever the order they
//! come in.
//!
//! A peer's text is acknowledged only once its record is durable (see `confirm`): a crash
//! before that leaves it with its sender, which sends it again.

mod confirm;
mod dial;
mod limits;
mod rotate;
mod state;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::sync::Arc;

use shaar::PeerKey;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use self::dial::Verdict;
pub(super) use self::limits::GOODBYE_BOUND;
use self::limits::SESSION_COMMANDS;
pub(super) use self::state::SessionsState;
use self::state::{Dial, Session, Wired};
use super::output::session_mark;
use super::{Env, Owner};
use crate::bridge::ErrorCode;
use crate::core::DisplayName;
use crate::core::contacts::{Contact, ContactId, ContactKeys, TrustState};
use crate::core::proto::{
    Conversation, ConversationError, ConversationEvent, DriverCommand, MessageId, TimestampHint,
};
use crate::core::state::AddressId;
use crate::runtime::data::Entry;
use crate::runtime::link::{self, Gate, Note, Places, SessionId};
use crate::runtime::net::{Inbound, Net};

/// The name sent to every contact; never the label of an address, which is the user's note.
const OWN_NAME: &str = "Shaar";

type StreamOf<E> = <<E as Env>::Net as Net>::Stream;

impl<E: Env> Owner<E> {
    /// A stream a host admitted, under the key the transport has authenticated.
    pub(super) fn admit(&mut self, inbound: Inbound<StreamOf<E>>) {
        let Inbound {
            address,
            peer,
            stream,
            ..
        } = inbound;
        // Looked up now: the host may have admitted the stream just before a block.
        let mut contact = self.sender_on(address, peer);
        // It may dial its new address before the model has its move: applied, then asked again.
        if contact.is_none() && self.changes.open() {
            self.rotations_changed();
            contact = self.sender_on(address, peer);
        }
        if let Some(contact) = contact {
            let wired = Wired {
                stream,
                peer,
                dialed: false,
                path: None,
            };
            self.offer(contact, address, wired);
        } else {
            self.trace(|| format!("a stream to {address:?} is dropped: its key is no contact's"));
        }
    }

    /// The accepted contact of `address` that holds `peer`.
    fn sender_on(&self, address: AddressId, peer: PeerKey) -> Option<ContactId> {
        let mut contacts = self.model.contacts_of(address);
        contacts
            .find(|found| found.trust() == TrustState::Accepted && found.keys().is_live(peer))
            .map(Contact::id)
    }

    pub(super) fn on_note(&mut self, note: Note) {
        match note {
            Note::Event(id, event) => self.on_event(id, event),
            Note::Text(id, text, place) => {
                let message = text.id();
                self.on_event(id, ConversationEvent::Text(text));
                if !self.journal_lost {
                    self.sessions.unconfirmed.keep(id.contact, message, place);
                }
            }
            Note::Ended(id, conversation, broke) => {
                self.session_ended(id, Some(conversation), broke);
            }
        }
    }

    /// A text became durable: a live session gets that one; without one the contact is
    /// woken.
    pub(super) fn text_ready(&mut self, contact: ContactId, message: MessageId) {
        let Some(session) = self.sessions.live(contact) else {
            return self.wake_talk(contact);
        };
        // Behind a backlog it goes in its turn, which keeps the order.
        if session.backlog {
            return self.top_up(contact);
        }
        let Some(found) = self.model.contact(contact) else {
            return;
        };
        let Some(entry) = self.history.entry(found.conversation(), message) else {
            return;
        };
        match session.commands.try_reserve() {
            Ok(place) => {
                place.send(text_command(entry));
                session.handed.insert(message);
                session.used = Instant::now();
            }
            Err(_) => session.backlog = true,
        }
    }

    /// Hands the waiting read marks to a live session; it never dials. A mark is taken only
    /// once a place for it is reserved.
    pub(super) fn receipts_ready(&mut self, contact: ContactId) {
        let Some(session) = self.sessions.live(contact) else {
            return;
        };
        let commands = session.commands.clone();
        loop {
            let Ok(place) = commands.try_reserve() else {
                if let Some(session) = self.sessions.live(contact) {
                    session.backlog = true;
                }
                break;
            };
            let Some(message) = self.next_receipt(contact) else {
                break;
            };
            // What is not yet saved is told by its confirmation.
            place.send(if self.sessions.unconfirmed.holds(contact, message) {
                DriverCommand::MarkRead(message)
            } else {
                DriverCommand::HistoryRead(message)
            });
            self.sessions.used(contact);
        }
    }

    /// The host of an address is about to be asked to stop: walks are cancelled, sessions
    /// say goodbye and nobody waits for a place any more. A held session is cut, since it
    /// may not get to its goodbye while the journal is behind.
    pub(super) fn leave_address(&mut self, address: AddressId) {
        let held = self.sessions.held();
        let sessions = &mut self.sessions;
        sessions.identities.remove(&address);
        let mut line = sessions.lines.get_mut(&address);
        if let Some(line) = &mut line {
            line.waiting.clear();
            line.held.clear();
        }
        let here = sessions
            .talks
            .iter_mut()
            .filter(|(_, talk)| talk.address == address);
        for (&contact, talk) in here {
            if let Some(due) = talk.due.take() {
                sessions.dues.remove(&(due, contact));
            }
            talk.cancel_walk();
            talk.forget_attempts();
            talk.queued = false;
            // A dialed one ends at the join of the host.
            if talk.offered.take().is_some_and(|wired| wired.dialed)
                && std::mem::take(&mut talk.lane)
                && let Some(line) = &mut line
            {
                line.lanes = line.lanes.saturating_sub(1);
            }
            match &mut talk.session {
                Some(session) if held => session.cut(),
                Some(session) => session.say_bye(),
                None => {}
            }
        }
        // Sessions of contacts that a key change has moved elsewhere.
        let left = sessions
            .talks
            .values_mut()
            .filter(|talk| talk.address != address)
            .filter_map(|talk| talk.session.as_mut())
            .filter(|session| session.address == address);
        for session in left {
            if held {
                session.cut();
            } else {
                session.say_bye();
            }
        }
    }

    /// A key change moved `contact` from `from` to `to`. Its walk and session on the old
    /// address end, the lane of the old one is freed when that session has ended, and it is
    /// dialed from the new address. Its conversation and outbox go with it.
    pub(super) fn move_talk(&mut self, contact: ContactId, from: AddressId, to: AddressId) {
        self.output.contact_moved(from, to, contact);
        self.sessions.set_due(contact, None);
        self.sessions.unqueue(contact);
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            talk.cancel_walk();
            talk.forget_attempts();
            let offered = talk.offered.take();
            if let Some(session) = &mut talk.session {
                session.say_bye();
            }
            // Counted on the old line, so freed before the contact leaves it.
            self.sessions.free_lane(contact);
            if let Some(talk) = self.sessions.talks.get_mut(&contact) {
                talk.address = to;
            }
            if let Some(wired) = offered {
                self.discard(contact, from, wired);
            }
        }
        self.rouse(contact);
    }

    /// A contact was blocked: its walk, session, dialed lane and place in line end; its
    /// conversation and outbox stay.
    pub(super) fn hush_talk(&mut self, contact: ContactId) {
        self.sessions.set_due(contact, None);
        self.sessions.unqueue(contact);
        let Some(talk) = self.sessions.talks.get_mut(&contact) else {
            return;
        };
        talk.cancel_walk();
        talk.forget_attempts();
        // The lane of a dialed session is freed when the session has ended.
        if let Some(session) = &mut talk.session {
            session.cut();
        }
        let address = talk.address;
        if let Some(wired) = talk.offered.take() {
            self.discard(contact, address, wired);
        }
    }

    /// A contact was removed: what is kept for its conversation goes.
    pub(super) fn forget_talk(&mut self, contact: ContactId) {
        self.messages.forget(contact);
        self.sessions.unconfirmed.forget(contact);
        self.hush_talk(contact);
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            talk.gone = true;
        }
        self.settle_talk(contact);
    }

    /// Takes a new stream of a contact: runs it, keeps it until the session it replaces has
    /// ended, or drops it.
    fn offer(&mut self, contact: ContactId, address: AddressId, wired: Wired<StreamOf<E>>) {
        let reachable = self.reachable(contact) == Some(address);
        let own = self.model.address(address).map(|found| found.key());
        let keys = self.model.contact(contact).map(Contact::keys);
        let (Some(own), Some(keys), true) = (own, keys, reachable) else {
            return self.discard(contact, address, wired);
        };
        let shape = |peer, dialed| Shape {
            peer,
            rank: rank(keys, peer),
            dialed,
        };
        let talk = self.sessions.talk(contact, address);
        let current = match (&talk.offered, &talk.session) {
            (Some(offered), _) => Some(shape(offered.peer, offered.dialed)),
            (None, Some(session)) if !session.ending => Some(shape(session.peer, session.dialed)),
            _ => None,
        };
        let new = shape(wired.peer, wired.dialed);
        if current.is_some_and(|current| !replaces(own, new, current)) {
            self.trace(|| {
                let (dialed, rank) = (new.dialed, new.rank);
                format!("{contact:?}: a stream lost to the held one: dialed={dialed} rank={rank}")
            });
            return self.discard(contact, address, wired);
        }
        // A walk could only bring a stream that loses to this one: it is called off.
        if !new.dialed && new.rank == 0 && own > new.peer {
            talk.cancel_walk();
        }
        let replaced = talk.offered.replace(wired);
        let running = talk.session.is_some();
        if let Some(session) = &mut talk.session {
            session.cut();
        }
        if let Some(replaced) = replaced {
            self.discard(contact, address, replaced);
        }
        if !running {
            self.start_session(contact);
        }
    }

    /// Drops a stream no task will run, and frees the lane of one that was dialed.
    fn discard(&mut self, contact: ContactId, address: AddressId, wired: Wired<StreamOf<E>>) {
        let Wired {
            stream,
            peer,
            dialed,
            ..
        } = wired;
        drop(stream);
        if dialed {
            self.release(contact, address, vec![peer]);
        }
    }

    /// Starts the task of the offered stream on the contact's conversation, which first
    /// takes the waiting read marks and the pending texts.
    fn start_session(&mut self, contact: ContactId) {
        let Some(talk) = self.sessions.talks.get_mut(&contact) else {
            return;
        };
        let address = talk.address;
        let identity = self.sessions.identities.get(&address);
        let (Some(wired), Some(identity)) = (talk.offered.take(), identity) else {
            return;
        };
        let mut conversation = match talk.conversation.take() {
            Some(mut held) => {
                // A held one is offline, so this is not refused.
                let _ = held.retarget(identity, wired.peer);
                held
            }
            None => match DisplayName::new(OWN_NAME) {
                Ok(name) => Box::new(Conversation::new(identity, name, wired.peer)),
                Err(_) => return self.output.error(ErrorCode::Internal),
            },
        };
        // The peer sends again what it saw no acknowledgement of.
        for message in talk.confirms.drain(..) {
            let _ = conversation.confirm_stored(message);
        }
        while let Some(message) = self.next_receipt(contact) {
            let _ = if self.sessions.unconfirmed.holds(contact, message) {
                conversation.mark_read(message)
            } else {
                conversation.mark_history_read(message)
            };
        }
        let mut handed = HashSet::new();
        let mut backlog = false;
        for entry in self.pending_texts(contact) {
            let time = TimestampHint::from_unix_seconds(entry.time);
            match conversation.enqueue_text(entry.id, time, entry.text.clone()) {
                // One already in the outbox is sent again from there.
                Ok(()) | Err(ConversationError::DuplicateMessageId) => {
                    handed.insert(entry.id);
                }
                Err(_) => {
                    backlog = true;
                    break;
                }
            }
        }

        let (commands, inbox) = mpsc::channel(SESSION_COMMANDS);
        let (cut, cut_signal) = oneshot::channel();
        self.sessions.started += 1;
        let epoch = self.sessions.started;
        self.sessions.set_due(contact, None);
        self.sessions.unqueue(contact);
        let Some(talk) = self.sessions.talks.get_mut(&contact) else {
            return;
        };
        talk.again = false;
        talk.asked = false;
        talk.wanted = false;
        let own = Arc::clone(&talk.places);
        talk.session = Some(Session {
            epoch,
            address,
            commands,
            cut: Some(cut),
            peer: wired.peer,
            dialed: wired.dialed,
            ending: false,
            greeted: false,
            parted: false,
            used: Instant::now(),
            handed,
            backlog,
        });
        *self.sessions.running.entry(address).or_default() += 1;
        self.trace(|| {
            let found = self.model.contact(contact);
            let current = found.is_some_and(|found| found.keys().current() == wired.peer);
            let dialed = wired.dialed;
            format!(
                "{contact:?}: session {epoch} on {address:?}: dialed={dialed} current_key={current}"
            )
        });
        let mark = session_mark(wired.path);
        self.output.set_path(address, contact, Some(mark));
        let id = SessionId { contact, epoch };
        let notes = self.sessions.notes.clone();
        let gate = Gate {
            hold: self.sessions.hold_signal(),
            places: Places {
                contact: own,
                all: Arc::clone(&self.sessions.texts),
            },
        };
        let task = link::run(
            id,
            conversation,
            wired.stream,
            inbox,
            cut_signal,
            gate,
            notes,
        );
        self.spawn_or(
            async move {
                task.await;
                false
            },
            || true,
            move |owner: &mut Self, panicked| {
                if panicked {
                    owner.output.error(ErrorCode::Internal);
                    // As a broken protocol: its pause grows, Hello or not.
                    owner.session_ended(id, None, true);
                }
            },
        );
    }

    fn on_event(&mut self, id: SessionId, event: ConversationEvent) {
        let contact = id.contact;
        let talk = self.sessions.talks.get(&contact);
        let current = talk.and_then(|talk| talk.session.as_ref());
        if current.is_none_or(|session| session.epoch != id.epoch) {
            return;
        }
        self.sessions.used(contact);
        match event {
            ConversationEvent::Text(message) => self.text_arrived(contact, &message),
            ConversationEvent::Received(message) => {
                if let Some(session) = self.sessions.live(contact) {
                    session.handed.remove(&message);
                }
                self.peer_received(contact, message);
            }
            ConversationEvent::Read(message) => self.peer_read(contact, message),
            // Not offered again at once, which would spin: at a later event.
            ConversationEvent::NotQueued { id, error } => return self.refused(contact, id, error),
            // Nothing shows the peer's name yet.
            ConversationEvent::PeerHello(_) => self.session_greeted(contact),
            ConversationEvent::KeyChange => self.offer_heard(contact),
            // The end of the session follows.
            ConversationEvent::PeerBye => self.sessions.parted(contact),
        }
        self.top_up(contact);
    }

    fn refused(&mut self, contact: ContactId, message: MessageId, error: ConversationError) {
        self.not_queued(contact, message, error);
        if error == ConversationError::Backpressure
            && let Some(session) = self.sessions.live(contact)
        {
            session.handed.remove(&message);
            session.backlog = true;
        }
    }

    /// Hands over what did not fit before: read marks, confirmations, then pending texts,
    /// oldest first.
    fn top_up(&mut self, contact: ContactId) {
        let Some(session) = self.sessions.live(contact) else {
            return;
        };
        if !std::mem::take(&mut session.backlog) {
            return;
        }
        self.signal_offer(contact);
        self.receipts_ready(contact);
        self.confirms_ready(contact);
        let talk = self.sessions.talks.get(&contact);
        let Some(session) = talk.and_then(|talk| talk.session.as_ref()) else {
            return;
        };
        let mut sent = Vec::new();
        let mut full = false;
        for entry in self.pending_texts(contact) {
            if session.handed.contains(&entry.id) {
                continue;
            }
            let Ok(place) = session.commands.try_reserve() else {
                full = true;
                break;
            };
            place.send(text_command(entry));
            sent.push(entry.id);
        }
        if let Some(session) = self.sessions.live(contact) {
            session.handed.extend(sent);
            session.backlog |= full;
        }
    }

    /// A session is over; its conversation is lost when its task panicked. `broke` when
    /// the peer broke the protocol or the task panicked.
    fn session_ended(
        &mut self,
        id: SessionId,
        conversation: Option<Box<Conversation>>,
        broke: bool,
    ) {
        let contact = id.contact;
        let Some(talk) = self.sessions.talks.get_mut(&contact) else {
            return;
        };
        let Some(session) = talk.session.take_if(|session| session.epoch == id.epoch) else {
            return;
        };
        talk.conversation = conversation;
        // The mark is of the session that ended.
        self.output.set_path(talk.address, contact, None);
        if !broke {
            talk.breaks = 0;
        }
        let (address, replaced) = (session.address, talk.offered.is_some());
        self.trace(|| {
            format!(
                "{contact:?}: session {} ended: by_us={} replaced={replaced} broke={broke} goodbye={} greeted={}",
                id.epoch, session.ending, session.parted, session.greeted
            )
        });
        if let Some(count) = self.sessions.running.get_mut(&address) {
            *count = count.saturating_sub(1);
        }
        if session.dialed {
            self.release(contact, address, vec![session.peer]);
        }
        // What waited while the session was ending.
        self.confirms_ready(contact);
        if replaced {
            self.start_session(contact);
        } else if session.ending {
            // We ended it: nothing to make up for.
        } else if broke {
            self.broke(contact);
        } else if session.parted {
            self.parted(contact);
        } else if session.greeted {
            self.lost(contact);
        } else {
            self.failed(contact, Verdict::Retry);
            if session.dialed {
                self.ungreeted(contact, session.peer);
            }
        }
        // A stopping host waits for the last goodbye.
        self.stop_host(address);
        self.settle_talk(contact);
        self.fill_places(address);
    }

    /// Once nothing runs for a contact: forgets a removed one, or wakes one that was woken
    /// too early.
    pub(super) fn settle_talk(&mut self, contact: ContactId) {
        let Some(talk) = self.sessions.talks.get_mut(&contact) else {
            return;
        };
        if talk.session.is_some() || !matches!(talk.dial, Dial::Idle) {
            return;
        }
        if talk.gone {
            self.sessions.set_due(contact, None);
            self.sessions.unqueue(contact);
            self.sessions.free_lane(contact);
            self.sessions.talks.remove(&contact);
        } else {
            let untried = std::mem::take(&mut talk.untried);
            let again = std::mem::take(&mut talk.again);
            if untried {
                self.probe_offered(contact);
            }
            if again {
                self.rouse(contact);
            }
        }
    }
}

fn text_command(entry: &Entry) -> DriverCommand {
    DriverCommand::Text {
        id: entry.id,
        time: TimestampHint::from_unix_seconds(entry.time),
        text: entry.text.clone(),
    }
}

/// A stream as the order between two streams of one contact sees it.
#[derive(Clone, Copy)]
struct Shape {
    /// The contact's key at its far end.
    peer: PeerKey,
    /// The place of that key in the order of dialing: the current one first.
    rank: usize,
    dialed: bool,
}

/// The place of `peer` in [`ContactKeys::dial_order`].
fn rank(keys: &ContactKeys, peer: PeerKey) -> usize {
    if peer == keys.current() {
        return 0;
    }
    let newest_first = keys.keys().iter().rev();
    let others = newest_first.filter(|&&key| key != keys.current());
    1 + others.take_while(|&&key| key != peer).count()
}

/// Whether a new stream takes the place of the current one.
///
/// Under two keys of a contact are two addresses of the peer, each of which sees only its
/// own stream: we alone choose, by the rank of the key, so that the loser's next dial does
/// not take the place back. Under one key both ends see both streams and must choose alike:
/// the newer when one side dialed both, else the one the smaller key dialed.
fn replaces(own: PeerKey, new: Shape, current: Shape) -> bool {
    if new.peer != current.peer {
        return new.rank < current.rank;
    }
    new.dialed == current.dialed || new.dialed == (own < new.peer)
}
