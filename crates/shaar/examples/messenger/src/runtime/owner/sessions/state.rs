//! What the owner keeps about sessions.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use std::sync::Arc;

use shaar::identity::Identity;
use shaar::{PeerKey, StreamPath};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::Instant;

use super::confirm::Unconfirmed;
use super::limits::{MAX_LANES, MAX_WALKS, SESSION_UNSAVED};
use crate::core::contacts::ContactId;
use crate::core::proto::{Conversation, DEDUP_WINDOW, DriverCommand, MessageId};
use crate::core::rotation::RotationId;
use crate::core::state::AddressId;
use crate::runtime::CONTACT_UNSAVED;
use crate::runtime::data::Revision;
use crate::runtime::link::Note;
use crate::runtime::net::Wire;

/// A stream of a contact that no task runs yet.
pub(super) struct Wired<S> {
    pub(super) stream: S,
    /// The contact's key at its far end.
    pub(super) peer: PeerKey,
    pub(super) dialed: bool,
    /// The path its open named; an admitted stream has none.
    pub(super) path: Option<StreamPath>,
}

/// The task that runs a stream, as the owner sees it.
pub(super) struct Session {
    pub(super) epoch: u64,
    /// The address whose stream it runs; its contact may have moved since.
    pub(super) address: AddressId,
    pub(super) commands: mpsc::Sender<DriverCommand>,
    /// Dropped to end the session at once.
    pub(super) cut: Option<oneshot::Sender<()>>,
    pub(super) peer: PeerKey,
    pub(super) dialed: bool,
    /// The owner is ending it: it gets nothing more and its end starts no retry.
    pub(super) ending: bool,
    /// The peer's Hello has arrived.
    pub(super) greeted: bool,
    /// The peer has said goodbye.
    pub(super) parted: bool,
    /// When it last carried something either way.
    pub(super) used: Instant,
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

    /// Dialed, running and with nothing of ours under way.
    pub(super) fn is_idle(&self) -> bool {
        self.dialed && !self.ending && !self.backlog && self.handed.is_empty()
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
    /// When to dial by itself, if texts wait or it is `wanted`.
    pub(super) due: Option<Instant>,
    /// Dial at `due` also with nothing to send: a session was lost or asked for.
    pub(super) wanted: bool,
    /// Attempts in a row that brought no Hello.
    pub(super) failures: u32,
    /// Sessions in a row that the peer ended by breaking the protocol.
    pub(super) breaks: u32,
    /// The user acted and no dial has answered it yet.
    pub(super) asked: bool,
    /// No trigger dials sooner.
    pub(super) not_before: Option<Instant>,
    /// A dialed key of this contact is not yet freed.
    pub(super) lane: bool,
    /// It waits in line for a place to dial.
    pub(super) queued: bool,
    /// Stored texts whose sender no session has been told of, oldest first.
    pub(super) confirms: VecDeque<MessageId>,
    /// Woken while something was in the way: wake it again once that ends.
    pub(super) again: bool,
    /// The contact was removed: the entry goes once nothing runs for it.
    pub(super) gone: bool,
    /// The current key opened and never greeted: the offered one is tried once idle.
    pub(super) untried: bool,
    /// Times its attempts were forgotten: one begun before says nothing about the contact now.
    pub(super) forgotten: u32,
    /// The places of its texts that are not yet durable.
    pub(super) places: Arc<Semaphore>,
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
            wanted: false,
            failures: 0,
            breaks: 0,
            asked: false,
            not_before: None,
            lane: false,
            queued: false,
            confirms: VecDeque::new(),
            again: false,
            gone: false,
            untried: false,
            forgotten: 0,
            places: Arc::new(Semaphore::new(CONTACT_UNSAVED)),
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

    /// The next trigger dials at once.
    pub(super) fn forget_attempts(&mut self) {
        self.untried = false;
        self.again = false;
        self.asked = false;
        self.wanted = false;
        self.failures = 0;
        self.breaks = 0;
        self.not_before = None;
        self.forgotten = self.forgotten.wrapping_add(1);
    }
}

/// The places of one address.
#[derive(Default)]
pub(super) struct Line {
    /// Walks in flight.
    pub(super) walks: usize,
    /// Contacts that hold a lane.
    pub(super) lanes: usize,
    /// Contacts waiting for a place, first come first but for what the user asks; each
    /// is `queued`.
    pub(super) waiting: VecDeque<ContactId>,
    /// Keys whose lanes are being freed.
    pub(super) releasing: HashSet<PeerKey>,
    /// Contacts that have one of those keys: dialed once the release is over.
    pub(super) held: Vec<ContactId>,
}

/// What the owner keeps about sessions.
pub(in crate::runtime::owner) struct SessionsState<S: Wire> {
    pub(super) notes: mpsc::Sender<Note>,
    /// The identity of every address whose host is up, for the cards of its conversations.
    pub(super) identities: HashMap<AddressId, Identity>,
    pub(super) talks: HashMap<ContactId, Talk<S>>,
    pub(super) lines: HashMap<AddressId, Line>,
    /// Session tasks of each address that have not ended.
    pub(super) running: HashMap<AddressId, usize>,
    /// The retry times, earliest first; each is also in its talk.
    pub(super) dues: BTreeSet<(Instant, ContactId)>,
    /// Received texts whose records are not yet durable.
    pub(super) unconfirmed: Unconfirmed,
    /// The places of the texts of all contacts that are not yet durable.
    pub(super) texts: Arc<Semaphore>,
    /// The session and rotation each contact was last told an offer of.
    pub(super) signalled: HashMap<ContactId, (u64, RotationId)>,
    /// `true` while the sessions are to pass no event on.
    hold: watch::Sender<bool>,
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
            lines: HashMap::new(),
            running: HashMap::new(),
            dues: BTreeSet::new(),
            unconfirmed: Unconfirmed::default(),
            texts: Arc::new(Semaphore::new(SESSION_UNSAVED)),
            signalled: HashMap::new(),
            hold: watch::Sender::new(false),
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

    /// No text waits for a journal that is lost.
    pub(in crate::runtime::owner) fn free_places(&mut self) {
        self.unconfirmed.free_places();
    }

    pub(in crate::runtime::owner) fn set_hold(&self, hold: bool) {
        self.hold
            .send_if_modified(|held| std::mem::replace(held, hold) != hold);
    }

    pub(super) fn held(&self) -> bool {
        *self.hold.borrow()
    }

    /// What a new session watches to know whether it is held.
    pub(super) fn hold_signal(&self) -> watch::Receiver<bool> {
        self.hold.subscribe()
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

    /// The peer of the contact's session has said Hello.
    pub(super) fn greeted(&mut self, contact: ContactId) {
        if let Some(talk) = self.talks.get_mut(&contact)
            && let Some(session) = &mut talk.session
        {
            session.greeted = true;
            talk.failures = 0;
            talk.not_before = None;
        }
    }

    /// Whether the address may start one more walk.
    pub(super) fn has_place(&self, address: AddressId) -> bool {
        self.lines
            .get(&address)
            .is_none_or(|line| line.walks < MAX_WALKS && line.lanes < MAX_LANES)
    }

    /// A walk takes a place among the walks and, for its contact, a lane.
    pub(super) fn walk_began(&mut self, contact: ContactId, address: AddressId) {
        let line = self.lines.entry(address).or_default();
        line.walks += 1;
        if let Some(talk) = self.talks.get_mut(&contact)
            && !std::mem::replace(&mut talk.lane, true)
        {
            line.lanes += 1;
        }
    }

    pub(super) fn walk_over(&mut self, address: AddressId) {
        if let Some(line) = self.lines.get_mut(&address) {
            line.walks = line.walks.saturating_sub(1);
        }
    }

    /// The contact holds no dialed key any more.
    pub(super) fn free_lane(&mut self, contact: ContactId) {
        if let Some(talk) = self.talks.get_mut(&contact)
            && std::mem::take(&mut talk.lane)
            && let Some(line) = self.lines.get_mut(&talk.address)
        {
            line.lanes = line.lanes.saturating_sub(1);
        }
    }

    /// Puts the contact at the end of its line; `false` when it is there already.
    pub(super) fn queue(&mut self, contact: ContactId) -> bool {
        if let Some(talk) = self.talks.get_mut(&contact)
            && !std::mem::replace(&mut talk.queued, true)
        {
            let line = self.lines.entry(talk.address).or_default();
            line.waiting.push_back(contact);
            return true;
        }
        false
    }

    /// Moves the waiting contact at `from` forward to `to`.
    pub(super) fn advance(&mut self, address: AddressId, from: usize, to: usize) {
        if let Some(line) = self.lines.get_mut(&address)
            && to < from
            && let Some(contact) = line.waiting.remove(from)
        {
            line.waiting.insert(to, contact);
        }
    }

    pub(super) fn unqueue(&mut self, contact: ContactId) {
        if let Some(talk) = self.talks.get_mut(&contact)
            && std::mem::take(&mut talk.queued)
            && let Some(line) = self.lines.get_mut(&talk.address)
        {
            line.waiting.retain(|&waiting| waiting != contact);
        }
    }

    /// Moves a waiting contact to the head of its line.
    pub(super) fn put_first(&mut self, contact: ContactId) {
        if let Some(talk) = self.talks.get(&contact)
            && talk.queued
            && let Some(line) = self.lines.get_mut(&talk.address)
        {
            line.waiting.retain(|&waiting| waiting != contact);
            line.waiting.push_front(contact);
        }
    }

    pub(super) fn lanes_full(&self, address: AddressId) -> bool {
        let line = self.lines.get(&address);
        line.is_some_and(|line| line.lanes >= MAX_LANES)
    }

    /// Whether a lane of the address is on its way to being freed.
    pub(super) fn freeing(&self, address: AddressId) -> bool {
        self.talks.values().any(|talk| {
            let leaving =
                |session: &Session| session.address == address && session.dialed && session.ending;
            (talk.address == address && matches!(talk.dial, Dial::Releasing))
                || talk.session.as_ref().is_some_and(leaving)
        })
    }

    /// Holds a contact back while a lane of one of `keys` is being freed: that release
    /// would cut its new one. `true` when it is held.
    pub(super) fn held_back(
        &mut self,
        contact: ContactId,
        address: AddressId,
        keys: &[PeerKey],
    ) -> bool {
        let Some(line) = self.lines.get_mut(&address) else {
            return false;
        };
        if !keys.iter().any(|key| line.releasing.contains(key)) {
            return false;
        }
        if !line.held.contains(&contact) {
            line.held.push(contact);
        }
        true
    }

    /// The release of `keys` begins.
    pub(super) fn releasing(&mut self, address: AddressId, keys: &[PeerKey]) {
        let line = self.lines.entry(address).or_default();
        line.releasing.extend(keys.iter().copied());
    }

    /// The release of `keys` is over; the contacts it held back.
    pub(super) fn released(&mut self, address: AddressId, keys: &[PeerKey]) -> Vec<ContactId> {
        let Some(line) = self.lines.get_mut(&address) else {
            return Vec::new();
        };
        for key in keys {
            line.releasing.remove(key);
        }
        std::mem::take(&mut line.held)
    }

    /// Something went over the contact's session.
    pub(super) fn used(&mut self, contact: ContactId) {
        if let Some(talk) = self.talks.get_mut(&contact)
            && let Some(session) = &mut talk.session
        {
            session.used = Instant::now();
        }
    }

    /// The peer of the contact's session has said goodbye.
    pub(super) fn parted(&mut self, contact: ContactId) {
        if let Some(talk) = self.talks.get_mut(&contact)
            && let Some(session) = &mut talk.session
        {
            session.parted = true;
        }
    }

    /// Takes the contact that is first in line for a place of the address.
    pub(super) fn next_waiting(&mut self, address: AddressId) -> Option<ContactId> {
        let contact = self.lines.get_mut(&address)?.waiting.pop_front()?;
        if let Some(talk) = self.talks.get_mut(&contact) {
            talk.queued = false;
        }
        Some(contact)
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
