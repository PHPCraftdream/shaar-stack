//! What the owner keeps about sessions.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use shaar::PeerKey;
use shaar::identity::Identity;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::confirm::Unconfirmed;
use crate::core::contacts::ContactId;
use crate::core::proto::{Conversation, DEDUP_WINDOW, DriverCommand, MessageId};
use crate::core::state::AddressId;
use crate::runtime::data::Revision;
use crate::runtime::link::Note;
use crate::runtime::net::Wire;

/// A stream of a contact that no task runs yet.
pub(super) struct Wired<S> {
    pub(super) stream: S,
    /// The contact's key at its far end.
    pub(super) peer: PeerKey,
    pub(super) dialed: bool,
}

/// The task that runs a stream, as the owner sees it.
pub(super) struct Session {
    pub(super) epoch: u64,
    pub(super) commands: mpsc::Sender<DriverCommand>,
    /// Dropped to end the session at once.
    pub(super) cut: Option<oneshot::Sender<()>>,
    pub(super) peer: PeerKey,
    pub(super) dialed: bool,
    /// The owner is ending it: it gets nothing more and its end starts no retry.
    pub(super) ending: bool,
    /// The pending texts its conversation holds.
    pub(super) handed: HashSet<MessageId>,
    /// Something did not fit: hand over again at a later event.
    pub(super) backlog: bool,
}

impl Session {
    pub(super) fn cut(&mut self) {
        self.ending = true;
        self.cut.take();
    }

    /// The driver bounds the goodbye by itself; a full channel cuts instead.
    pub(super) fn say_bye(&mut self) {
        if !self.ending && self.commands.try_send(DriverCommand::Bye).is_err() {
            self.cut.take();
        }
        self.ending = true;
    }
}

/// What is in flight towards a contact beside its session.
pub(super) enum Dial {
    Idle,
    /// Dropping the sender cancels the walk.
    Walking(Option<oneshot::Sender<()>>),
    /// The lane of a dialed key is being freed.
    Releasing,
}

pub(super) struct Talk<S> {
    pub(super) address: AddressId,
    /// The conversation while no task holds it.
    pub(super) conversation: Option<Box<Conversation>>,
    pub(super) session: Option<Session>,
    /// A stream that waits for the conversation of the session it replaces.
    pub(super) offered: Option<Wired<S>>,
    pub(super) dial: Dial,
    pub(super) due: Option<Instant>,
    /// Stored texts whose sender no session has been told of, oldest first.
    pub(super) confirms: VecDeque<MessageId>,
    /// Woken while something was in the way: wake it again once that ends.
    pub(super) again: bool,
    /// The contact was removed: the entry goes once nothing runs for it.
    pub(super) gone: bool,
}

impl<S> Talk<S> {
    pub(super) fn new(address: AddressId) -> Self {
        Self {
            address,
            conversation: None,
            session: None,
            offered: None,
            dial: Dial::Idle,
            due: None,
            confirms: VecDeque::new(),
            again: false,
            gone: false,
        }
    }

    /// Bounded as the window of seen ids is: an older one is forgotten there too.
    pub(super) fn keep_confirm(&mut self, message: MessageId) {
        if self.confirms.len() >= DEDUP_WINDOW {
            self.confirms.pop_front();
        }
        self.confirms.push_back(message);
    }

    pub(super) fn cancel_walk(&mut self) {
        if let Dial::Walking(stop) = &mut self.dial {
            stop.take();
        }
    }
}

/// What the owner keeps about sessions.
pub(in crate::runtime::owner) struct SessionsState<S: Wire> {
    pub(super) notes: mpsc::Sender<Note>,
    /// The identity of every address whose host is up, for the cards of its conversations.
    pub(super) identities: HashMap<AddressId, Identity>,
    pub(super) talks: HashMap<ContactId, Talk<S>>,
    /// Session tasks of each address that have not ended.
    pub(super) running: HashMap<AddressId, usize>,
    /// The retry times, earliest first; each is also in its talk.
    pub(super) dues: BTreeSet<(Instant, ContactId)>,
    /// Received texts whose records are not yet durable.
    pub(super) unconfirmed: Unconfirmed,
    /// Sessions started so far.
    pub(super) started: u64,
    /// The shutdown has begun: no walk and no session starts.
    pub(super) stopped: bool,
}

impl<S: Wire> SessionsState<S> {
    pub(in crate::runtime::owner) fn new(notes: mpsc::Sender<Note>) -> Self {
        Self {
            notes,
            identities: HashMap::new(),
            talks: HashMap::new(),
            running: HashMap::new(),
            dues: BTreeSet::new(),
            unconfirmed: Unconfirmed::default(),
            started: 0,
            stopped: false,
        }
    }

    /// A received text whose record is in `revision`.
    pub(in crate::runtime::owner) fn confirm_later(
        &mut self,
        contact: ContactId,
        revision: Revision,
        message: MessageId,
    ) {
        self.unconfirmed.push(contact, revision, message);
    }

    /// When the earliest retry is due.
    pub(in crate::runtime::owner) fn next_due(&self) -> Option<Instant> {
        self.dues.first().map(|(due, _)| *due)
    }

    /// The shutdown begins; the sessions say goodbye as their hosts are retired.
    pub(in crate::runtime::owner) fn stop(&mut self) {
        self.stopped = true;
        self.talks.values_mut().for_each(Talk::cancel_walk);
    }

    /// Ends every session without waiting for its goodbye.
    pub(in crate::runtime::owner) fn cut_all(&mut self) {
        self.talks
            .values_mut()
            .filter_map(|talk| talk.session.as_mut())
            .for_each(Session::cut);
    }

    /// Whether a session of the address has not ended.
    pub(in crate::runtime::owner) fn live_on(&self, address: AddressId) -> bool {
        self.running.get(&address).is_some_and(|count| *count > 0)
    }

    pub(in crate::runtime::owner) fn keep_identity(
        &mut self,
        address: AddressId,
        identity: Identity,
    ) {
        self.identities.insert(address, identity);
    }

    pub(super) fn talk(&mut self, contact: ContactId, address: AddressId) -> &mut Talk<S> {
        self.talks
            .entry(contact)
            .or_insert_with(|| Talk::new(address))
    }

    /// The session of a contact that still takes commands.
    pub(super) fn live(&mut self, contact: ContactId) -> Option<&mut Session> {
        let session = self.talks.get_mut(&contact)?.session.as_mut();
        session.filter(|session| !session.ending)
    }

    pub(super) fn set_due(&mut self, contact: ContactId, due: Option<Instant>) {
        let Some(talk) = self.talks.get_mut(&contact) else {
            return;
        };
        if let Some(old) = std::mem::replace(&mut talk.due, due) {
            self.dues.remove(&(old, contact));
        }
        if let Some(new) = due {
            self.dues.insert((new, contact));
        }
    }
}
