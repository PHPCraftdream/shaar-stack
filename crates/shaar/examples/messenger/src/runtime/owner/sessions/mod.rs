//! The live sessions of the contacts: the walks that dial them, the streams their hosts
//! admit, the one task of each live stream and when to dial again.
//!
//! A contact has at most one session task, and one walk or release, at a time. Its
//! conversation (outbox and window of seen ids) moves into the task and back. Of two streams
//! of one contact the newer wins when one side dialed both; else the one the smaller key
//! dialed, so both ends keep the same stream.
//!
//! A peer's text is acknowledged only once its record is durable (see `confirm`): a crash
//! before that leaves it with its sender, which sends it again.

mod confirm;
mod state;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::time::Duration;

use shaar::{PeerKey, ServingState};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

pub(super) use self::state::SessionsState;
use self::state::{Dial, Session, Wired};
use super::{Env, Owner};
use crate::bridge::ErrorCode;
use crate::core::DisplayName;
use crate::core::contacts::{Contact, ContactId, TrustState};
use crate::core::proto::{
    Connected, Conversation, ConversationError, ConversationEvent, DEDUP_WINDOW, Dialer,
    DriverCommand, MAX_OUTBOX_MESSAGES, MessageId, RETRY_FIRST, TimestampHint, WalkError,
    connect_contact,
};
use crate::core::state::AddressId;
use crate::runtime::data::Entry;
use crate::runtime::link::{self, Note, SessionId};
use crate::runtime::net::{Inbound, Net};

/// Longest wait at shutdown for the goodbyes of all sessions before they are cut.
pub(super) const GOODBYE_BOUND: Duration = Duration::from_secs(4);
/// One hand-over never finds the channel of a new session full: 256 outbox texts, 512 read
/// marks, 512 confirmations and the goodbye are 1281 commands, and 1288 fit.
const SESSION_COMMANDS: usize = MAX_OUTBOX_MESSAGES + 2 * DEDUP_WINDOW + 8;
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
        } = inbound;
        // Looked up now: the host may have admitted the stream just before a block.
        let contact = self
            .model
            .contacts_of(address)
            .find(|found| found.trust() == TrustState::Accepted && found.keys().contains(peer))
            .map(Contact::id);
        if let Some(contact) = contact {
            let wired = Wired {
                stream,
                peer,
                dialed: false,
            };
            self.offer(contact, address, wired);
        }
    }

    pub(super) fn on_note(&mut self, note: Note) {
        match note {
            Note::Event(id, event) => self.on_event(id, event),
            Note::Ended(id, conversation) => self.session_ended(id, Some(conversation)),
        }
    }

    /// The time of [`SessionsState::next_due`] has come. Only waiting texts are retried.
    pub(super) fn on_due(&mut self) {
        let now = Instant::now();
        while self.sessions.next_due().is_some_and(|due| due <= now) {
            let Some((_, contact)) = self.sessions.dues.pop_first() else {
                break;
            };
            if let Some(talk) = self.sessions.talks.get_mut(&contact) {
                talk.due = None;
            }
            if self.pending_texts(contact).next().is_some() {
                self.wake_talk(contact);
            }
        }
    }

    /// A contact may have to be dialed: accepted, opened, with a new text or with a retry
    /// due. A live session needs nothing from this.
    pub(super) fn wake_talk(&mut self, contact: ContactId) {
        let Some(address) = self.reachable(contact) else {
            return;
        };
        if !self.is_open(address) {
            return;
        }
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            if talk.session.as_ref().is_some_and(|session| !session.ending) {
                return;
            }
            if talk.session.is_some() || !matches!(talk.dial, Dial::Idle) {
                talk.again = true;
                return;
            }
            // A retry is pending: a trigger does not hasten it.
            if talk.due.is_some_and(|due| due > Instant::now()) {
                return;
            }
        }
        self.walk(contact, address);
    }

    /// An address may be open now: its accepted contacts may have to be dialed.
    pub(super) fn wake_address(&mut self, address: AddressId) {
        // The policy leaf bounds the walks and the lanes of one address.
        let accepted: Vec<ContactId> = self
            .model
            .contacts_of(address)
            .filter(|found| found.trust() == TrustState::Accepted)
            .map(Contact::id)
            .collect();
        for contact in accepted {
            self.wake_talk(contact);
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
            place.send(DriverCommand::MarkRead(message));
        }
    }

    /// The host of an address is about to be asked to stop: walks are cancelled and
    /// sessions say goodbye.
    pub(super) fn leave_address(&mut self, address: AddressId) {
        let sessions = &mut self.sessions;
        sessions.identities.remove(&address);
        let here = sessions
            .talks
            .iter_mut()
            .filter(|(_, talk)| talk.address == address);
        for (&contact, talk) in here {
            if let Some(due) = talk.due.take() {
                sessions.dues.remove(&(due, contact));
            }
            talk.cancel_walk();
            talk.again = false;
            // A dialed one ends at the join of the host.
            talk.offered = None;
            if let Some(session) = &mut talk.session {
                session.say_bye();
            }
        }
    }

    /// A contact was blocked: its walk, session and dialed lane end; its conversation and
    /// outbox stay.
    pub(super) fn hush_talk(&mut self, contact: ContactId) {
        self.sessions.set_due(contact, None);
        let Some(talk) = self.sessions.talks.get_mut(&contact) else {
            return;
        };
        talk.cancel_walk();
        talk.again = false;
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

    /// The address of a contact that may have a session now: accepted and saved so, on a
    /// host that is not stopping.
    fn reachable(&self, contact: ContactId) -> Option<AddressId> {
        if self.sessions.stopped {
            return None;
        }
        let found = self.model.contact(contact)?;
        let address = found.address();
        (found.trust() == TrustState::Accepted
            && !self.contacts.awaits_save(contact)
            && self.lifecycle.hosts.contains_key(&address))
        .then_some(address)
    }

    /// Whether an address is open for dialing. A start in flight shows as `Starting` until
    /// its host is resumed or stays paused; any pause after that leaves the address open.
    fn is_open(&self, address: AddressId) -> bool {
        self.model.address(address).is_some_and(|found| {
            matches!(
                found.serving(),
                ServingState::Serving | ServingState::Paused
            )
        })
    }

    /// Dials the keys of a contact on a spawned call.
    fn walk(&mut self, contact: ContactId, address: AddressId) {
        let Some(host) = self.lifecycle.hosts.get(&address).cloned() else {
            return;
        };
        let Some(found) = self.model.contact(contact) else {
            return;
        };
        let order = found.keys().dial_order();
        let (stop, stopped) = oneshot::channel();
        self.sessions.talk(contact, address).dial = Dial::Walking(Some(stop));
        self.sessions.set_due(contact, None);
        self.spawn_or(
            async move {
                let outcome = connect_contact(host.as_ref(), &order, stopped).await;
                drop(host);
                Some(outcome)
            },
            || None,
            move |owner: &mut Self, outcome| owner.walked(contact, address, outcome),
        );
    }

    fn walked(
        &mut self,
        contact: ContactId,
        address: AddressId,
        outcome: Option<Result<Connected<StreamOf<E>>, WalkError>>,
    ) {
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            talk.dial = Dial::Idle;
        }
        match outcome {
            Some(Ok(Connected { key, stream, .. })) => {
                let wired = Wired {
                    stream,
                    peer: key,
                    dialed: true,
                };
                self.offer(contact, address, wired);
            }
            Some(Err(WalkError::Cancelled { .. })) => {}
            // The policy leaf tells the failures apart and lets the delay grow.
            Some(Err(_)) => self.schedule(contact),
            // The walk panicked.
            None => {
                self.output.error(ErrorCode::Internal);
                self.schedule(contact);
            }
        }
        self.join_if_idle(address);
        self.settle_talk(contact);
    }

    /// Takes a new stream of a contact: runs it, keeps it until the session it replaces has
    /// ended, or drops it.
    fn offer(&mut self, contact: ContactId, address: AddressId, wired: Wired<StreamOf<E>>) {
        let own = self.model.address(address).map(|found| found.key());
        let (Some(own), true) = (own, self.reachable(contact) == Some(address)) else {
            return self.discard(contact, address, wired);
        };
        let talk = self.sessions.talk(contact, address);
        let current = match (&talk.offered, &talk.session) {
            (Some(offered), _) => Some((offered.peer, offered.dialed)),
            (None, Some(session)) if !session.ending => Some((session.peer, session.dialed)),
            _ => None,
        };
        let new = (wired.peer, wired.dialed);
        if current.is_some_and(|current| !replaces(own, new, current)) {
            return self.discard(contact, address, wired);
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
        } = wired;
        drop(stream);
        if dialed {
            self.release(contact, address, peer);
        }
    }

    /// Frees the lane of a dialed key on a spawned call.
    fn release(&mut self, contact: ContactId, address: AddressId, key: PeerKey) {
        // A host that is down ends its dialed streams at its join.
        let Some(host) = self.lifecycle.hosts.get(&address).cloned() else {
            return;
        };
        self.sessions.talk(contact, address).dial = Dial::Releasing;
        self.spawn_or(
            async move {
                // It fails only on a host that is ending, which frees its lanes itself.
                let _ = host.release(key).await;
                drop(host);
                true
            },
            || false,
            move |owner: &mut Self, returned| {
                if !returned {
                    owner.output.error(ErrorCode::Internal);
                }
                if let Some(talk) = owner.sessions.talks.get_mut(&contact) {
                    talk.dial = Dial::Idle;
                }
                owner.join_if_idle(address);
                owner.settle_talk(contact);
            },
        );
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
            // Refused only for a text this conversation never received.
            let _ = conversation.mark_read(message);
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
        let Some(talk) = self.sessions.talks.get_mut(&contact) else {
            return;
        };
        talk.again = false;
        talk.session = Some(Session {
            epoch,
            commands,
            cut: Some(cut),
            peer: wired.peer,
            dialed: wired.dialed,
            ending: false,
            handed,
            backlog,
        });
        *self.sessions.running.entry(address).or_default() += 1;
        let id = SessionId { contact, epoch };
        let notes = self.sessions.notes.clone();
        let task = link::run(id, conversation, wired.stream, inbox, cut_signal, notes);
        self.spawn_or(
            async move {
                task.await;
                false
            },
            || true,
            move |owner: &mut Self, panicked| {
                if panicked {
                    owner.output.error(ErrorCode::Internal);
                    owner.session_ended(id, None);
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
            // Nothing shows the peer's name yet; the end of a session follows a Bye.
            ConversationEvent::PeerHello(_) | ConversationEvent::PeerBye => {}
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

    /// A session is over; its conversation is lost when its task panicked.
    fn session_ended(&mut self, id: SessionId, conversation: Option<Box<Conversation>>) {
        let contact = id.contact;
        let Some(talk) = self.sessions.talks.get_mut(&contact) else {
            return;
        };
        let Some(session) = talk.session.take_if(|session| session.epoch == id.epoch) else {
            return;
        };
        talk.conversation = conversation;
        let (address, replaced) = (talk.address, talk.offered.is_some());
        if let Some(count) = self.sessions.running.get_mut(&address) {
            *count = count.saturating_sub(1);
        }
        if session.dialed {
            self.release(contact, address, session.peer);
        }
        // What waited while the session was ending.
        self.confirms_ready(contact);
        if replaced {
            self.start_session(contact);
        } else if !session.ending {
            self.schedule(contact);
        }
        // A stopping host waits for the last goodbye.
        self.stop_host(address);
        self.settle_talk(contact);
    }

    /// The next automatic dial, which happens only if texts still wait then.
    fn schedule(&mut self, contact: ContactId) {
        if self.reachable(contact).is_none() {
            return;
        }
        let talk = self.sessions.talks.get(&contact);
        if talk.is_some_and(|talk| talk.session.is_none()) {
            // The policy leaf lets the delay grow with the failures.
            let due = Instant::now() + RETRY_FIRST;
            self.sessions.set_due(contact, Some(due));
        }
    }

    /// Once nothing runs for a contact: forgets a removed one, or wakes one that was woken
    /// too early.
    fn settle_talk(&mut self, contact: ContactId) {
        let Some(talk) = self.sessions.talks.get_mut(&contact) else {
            return;
        };
        if talk.session.is_some() || !matches!(talk.dial, Dial::Idle) {
            return;
        }
        if talk.gone {
            self.sessions.set_due(contact, None);
            self.sessions.talks.remove(&contact);
        } else if std::mem::take(&mut talk.again) {
            self.wake_talk(contact);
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

/// Whether a new stream takes the place of the current one; each is the contact's key at
/// the far end and whether we dialed it.
fn replaces(own: PeerKey, new: (PeerKey, bool), current: (PeerKey, bool)) -> bool {
    // The keys differ only while the contact changes its key: then the newer is taken.
    new.1 == current.1 || new.0 != current.0 || new.1 == (own < new.0)
}
