//! What the window is owed: the answers to its commands and what changed since.
//!
//! Nothing is rendered until a place of the output channel is free, and then from the
//! current state, so a slow window gets each changed thing once and at its newest. The saved
//! language of a page load comes first, then the answers, the addresses, contacts, message
//! states, conversation pages and errors.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write;

use shaar::{PeerKey, ServingState, StreamPath};

use crate::bridge::{
    self, AddressState, AddressView, AddressesView, ContactFollowedView, ContactMovedView,
    ContactPath, ContactState, ContactView, ContactsView, ErrorCode, Event, EventBody, Fingerprint,
    FollowResult, MAX_CONTACTS, MessageStateView, RequestId, RotationGroupStateView,
    RotationMemberView, RotationProgress, RotationStateView, RotationsView, encode_event,
};
use crate::core::Language;
use crate::core::contacts::{Contact, ContactId, ContactPhase, TrustState};
use crate::core::proto::MessageId;
use crate::core::state::{AddressId, CutState, Model};
use crate::runtime::data::History;
use crate::runtime::net::{Progress, Rotation};
use crate::runtime::{MAX_QUEUED_ERRORS, MAX_QUEUED_REPLIES};

/// Most notices of followed or refused key changes that wait for the page.
const MAX_FOLLOW_NOTICES: usize = 16;

/// One conversation as the page names it.
pub(super) type Chat = (AddressId, ContactId);

/// A command that waits for its answer; each one is settled once.
#[must_use]
pub(super) struct Ticket {
    request: RequestId,
    page: u64,
    parked: bool,
}

/// An answer on its way out.
pub(super) enum Reply {
    /// The addresses as they are when the answer is written.
    Addresses,
    /// The contacts of one address, likewise.
    Contacts(AddressId),
    /// A body made when the command was handled.
    Body(EventBody),
    /// The newest page of a conversation as it is when the answer is written.
    Conversation(Chat),
    /// The key changes as they are when the answer is written.
    Rotations,
}

/// The queues and marks of the output. The marks are sets, so a thing that changes twice
/// before it is written is written once.
#[derive(Default)]
pub(super) struct Output {
    /// False until the first `page_ready`: nothing is written before it.
    ready: bool,
    /// Counts the page loads; an answer to an earlier page is dropped.
    page: u64,
    replies: VecDeque<(RequestId, Reply)>,
    /// Tickets not yet settled.
    owed: usize,
    /// Of those, the ones that wait for the journal.
    parked: usize,
    /// Codes to push, each once. They outlive a reload of the page.
    errors: VecDeque<ErrorCode>,
    /// The saved language, not yet told to the page that just loaded.
    pub(super) language: Option<Language>,
    /// The addresses changed.
    pub(super) addresses: bool,
    /// The addresses that wait to be tried again. They outlive a reload of the page.
    pub(super) waiting: BTreeSet<AddressId>,
    /// The contacts of these addresses changed.
    pub(super) contacts: BTreeSet<AddressId>,
    /// These messages of watched conversations advanced.
    pub(super) states: BTreeSet<(Chat, MessageId)>,
    /// These watched conversations have a new newest page.
    pub(super) pages: BTreeSet<Chat>,
    /// The conversations the page has asked for.
    pub(super) watched: BTreeSet<Chat>,
    /// Contacts that moved, each once, with the address the page knows it on.
    moved: VecDeque<(ContactId, AddressId, AddressId)>,
    /// What came of the key changes of contacts. They outlive a reload of the page.
    followed: VecDeque<ContactFollowedView>,
    /// The key changes changed.
    pub(super) rotations: bool,
    /// The key changes as last read.
    view: Vec<Rotation>,
    /// The paths of the live sessions that this side dialed. They outlive a reload of the page.
    paths: BTreeMap<ContactId, ContactPath>,
}

impl Output {
    /// A page was loaded: what an earlier one waited for is forgotten.
    pub(super) fn new_page(&mut self) {
        self.ready = true;
        self.page += 1;
        self.replies.clear();
        self.language = None;
        self.addresses = false;
        self.contacts.clear();
        self.states.clear();
        self.pages.clear();
        self.watched.clear();
        self.moved.clear();
        self.rotations = false;
    }

    /// Whether another command may be read: the answers that wait are bounded. Those that
    /// wait for the journal do not count; the owner bounds them.
    pub(super) fn accepts_input(&self) -> bool {
        self.replies.len() + self.owed - self.parked < MAX_QUEUED_REPLIES
    }

    pub(super) fn ticket(&mut self, request: RequestId) -> Ticket {
        self.owed += 1;
        Ticket {
            request,
            page: self.page,
            parked: false,
        }
    }

    /// The answer of this ticket waits for the journal from now on.
    pub(super) fn park(&mut self, mut ticket: Ticket) -> Ticket {
        self.parked += 1;
        ticket.parked = true;
        ticket
    }

    /// Ends the wait of a command; `None` when no page waits for its answer.
    pub(super) fn settle(&mut self, ticket: Ticket) -> Option<RequestId> {
        self.owed -= 1;
        self.parked -= usize::from(ticket.parked);
        (self.ready && ticket.page == self.page).then_some(ticket.request)
    }

    pub(super) fn reply(&mut self, ticket: Ticket, reply: Reply) {
        if let Some(request) = self.settle(ticket) {
            self.replies.push_back((request, reply));
        }
    }

    pub(super) fn fail(&mut self, ticket: Ticket, code: ErrorCode) {
        self.reply(ticket, Reply::Body(EventBody::Error(code)));
    }

    /// Refuses a command because of one contact, which the answer names.
    pub(super) fn refuse_contact(&mut self, ticket: Ticket, code: ErrorCode, contact: ContactId) {
        let contact_id = contact.into();
        let body = EventBody::ContactError { code, contact_id };
        self.reply(ticket, Reply::Body(body));
    }

    /// Queues an error without a request id.
    pub(super) fn error(&mut self, code: ErrorCode) {
        if self.errors.len() < MAX_QUEUED_ERRORS && !self.errors.contains(&code) {
            self.errors.push_back(code);
        }
    }

    pub(super) fn set_rotations(&mut self, view: Vec<Rotation>) {
        if self.view != view {
            self.view = view;
            self.rotations = true;
        }
    }

    /// How the live session of a contact of `address` runs; `None` without a session.
    pub(super) fn set_path(
        &mut self,
        address: AddressId,
        contact: ContactId,
        path: Option<ContactPath>,
    ) {
        let before = match path {
            Some(path) => self.paths.insert(contact, path),
            None => self.paths.remove(&contact),
        };
        if before != path {
            self.contacts.insert(address);
        }
    }

    /// A contact moved: the page is told, and its conversation goes by the new address.
    pub(super) fn contact_moved(&mut self, from: AddressId, to: AddressId, contact: ContactId) {
        let (old, new) = ((from, contact), (to, contact));
        // The mark was of the session on the old address.
        self.paths.remove(&contact);
        if self.watched.remove(&old) {
            self.watched.insert(new);
        }
        if self.pages.remove(&old) {
            self.pages.insert(new);
        }
        let states = std::mem::take(&mut self.states).into_iter();
        self.states = states
            .map(|(chat, message)| (if chat == old { new } else { chat }, message))
            .collect();
        for (_, reply) in &mut self.replies {
            if let Reply::Conversation(chat) = reply
                && *chat == old
            {
                *chat = new;
            }
        }
        let (left, moved_to) = (bridge::AddressId::from(from), bridge::AddressId::from(to));
        let id = bridge::ContactId::from(contact);
        for notice in &mut self.followed {
            if notice.address_id == left && notice.contact_id == id {
                notice.address_id.clone_from(&moved_to);
            }
        }
        if !self.ready {
            return;
        }
        match self.moved.iter_mut().find(|held| held.0 == contact) {
            Some(held) => held.2 = to,
            None => self.moved.push_back((contact, from, to)),
        }
    }

    /// A contact was followed to its new key, or refused: the page is told.
    pub(super) fn followed(
        &mut self,
        address: AddressId,
        contact: ContactId,
        result: FollowResult,
    ) {
        if self.followed.len() >= MAX_FOLLOW_NOTICES {
            self.followed.pop_front();
        }
        self.followed.push_back(ContactFollowedView {
            address_id: address.into(),
            contact_id: contact.into(),
            result,
        });
    }

    /// Drops every mark of an address that is gone.
    pub(super) fn forget_address(&mut self, address: AddressId) {
        self.contacts.remove(&address);
        self.states.retain(|(chat, _)| chat.0 != address);
        self.pages.retain(|chat| chat.0 != address);
        self.watched.retain(|chat| chat.0 != address);
    }

    /// Drops every mark of a conversation that is gone.
    pub(super) fn forget_chat(&mut self, chat: Chat) {
        self.states.retain(|(held, _)| *held != chat);
        self.pages.remove(&chat);
        self.watched.remove(&chat);
    }

    pub(super) fn has_work(&self) -> bool {
        self.ready
            && (!self.replies.is_empty()
                || self.language.is_some()
                || self.addresses
                || !self.contacts.is_empty()
                || !self.states.is_empty()
                || !self.pages.is_empty()
                || !self.moved.is_empty()
                || !self.followed.is_empty()
                || self.rotations
                || !self.errors.is_empty())
    }

    /// The next event text, when one is owed.
    pub(super) fn render(&mut self, model: &Model, history: &History) -> Option<String> {
        while self.has_work() {
            let Some(event) = self.next_event(model, history) else {
                continue;
            };
            match encode_event(&event) {
                Ok(text) => return Some(text),
                Err(_) => self.error(ErrorCode::Internal),
            }
        }
        None
    }

    /// Takes the first thing owed; `None` when what it names no longer exists.
    fn next_event(&mut self, model: &Model, history: &History) -> Option<Event> {
        // Before anything that shows a text.
        if let Some(language) = self.language.take() {
            return Some(Event::push(EventBody::Language(language)));
        }
        if let Some((request, reply)) = self.replies.pop_front() {
            let body = match reply {
                Reply::Addresses => {
                    self.addresses = false;
                    self.rotations |= !self.view.is_empty();
                    addresses_body(model, &self.waiting)
                }
                Reply::Rotations => {
                    self.rotations = false;
                    rotations_body(model, &self.view)
                }
                Reply::Contacts(address) => contacts_body(model, history, &self.paths, address),
                Reply::Body(body) => body,
                Reply::Conversation(chat) => {
                    self.pages.remove(&chat);
                    // The contact may have gone while the answer waited.
                    newest_page(model, history, chat)
                        .unwrap_or(EventBody::Error(ErrorCode::UnknownContact))
                }
            };
            return Some(Event::answer(request, body));
        }
        if std::mem::take(&mut self.addresses) {
            // They show the state of the addresses of each change.
            self.rotations |= !self.view.is_empty();
            return Some(Event::push(addresses_body(model, &self.waiting)));
        }
        // Before the lists, so that the page takes an open conversation along.
        if let Some((contact, from, to)) = self.moved.pop_front() {
            let body = EventBody::ContactMoved(ContactMovedView {
                from_address_id: from.into(),
                to_address_id: to.into(),
                contact_id: contact.into(),
            });
            return Some(Event::push(body));
        }
        if let Some(address) = self.contacts.pop_first() {
            return model
                .address(address)
                .map(|_| Event::push(contacts_body(model, history, &self.paths, address)));
        }
        // After the lists, which name the contact.
        if let Some(notice) = self.followed.pop_front() {
            return Some(Event::push(EventBody::ContactFollowed(notice)));
        }
        if std::mem::take(&mut self.rotations) {
            return Some(Event::push(rotations_body(model, &self.view)));
        }
        if let Some((chat, message)) = self.states.pop_first() {
            return state_body(model, history, chat, message).map(Event::push);
        }
        if let Some(chat) = self.pages.pop_first() {
            return newest_page(model, history, chat).map(Event::push);
        }
        self.errors.pop_front().map(Event::push_error)
    }
}

/// The mark of a live session: the path its open named, `Open` when it named none that
/// this version knows, as for an admitted stream.
pub(super) fn session_mark(path: Option<StreamPath>) -> ContactPath {
    match path {
        Some(StreamPath::Native) => ContactPath::Direct,
        Some(StreamPath::YggdrasilStandby | StreamPath::GenericBackup) => ContactPath::Standby,
        _ => ContactPath::Open,
    }
}

/// The whole key as 16 groups of 4 hexadecimal digits.
pub(super) fn fingerprint(key: PeerKey) -> Option<Fingerprint> {
    let mut text = String::with_capacity(79);
    for (index, pair) in key.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        if index > 0 {
            text.push(' ');
        }
        // Writing to a String cannot fail.
        let _ = write!(text, "{:02x}{:02x}", pair[0], pair[1]);
    }
    Fingerprint::new(&text).ok()
}

fn addresses_body(model: &Model, waiting: &BTreeSet<AddressId>) -> EventBody {
    let addresses = model
        .addresses()
        .map(|address| AddressView {
            id: address.id().into(),
            name: address.label().clone(),
            state: if waiting.contains(&address.id()) {
                AddressState::Waiting
            } else {
                address_state(address.serving())
            },
        })
        .collect();
    EventBody::Addresses(AddressesView {
        addresses,
        router_mapping: model.router_mapping(),
    })
}

fn address_state(serving: ServingState) -> AddressState {
    match serving {
        ServingState::Starting => AddressState::Starting,
        ServingState::Serving => AddressState::Serving,
        ServingState::Paused => AddressState::Paused,
        ServingState::Stopping => AddressState::Stopping,
        _ => AddressState::Stopped,
    }
}

fn contacts_body(
    model: &Model,
    history: &History,
    paths: &BTreeMap<ContactId, ContactPath>,
    address: AddressId,
) -> EventBody {
    let contacts = model
        .contacts_of(address)
        .filter_map(|contact| {
            Some(ContactView {
                id: contact.id().into(),
                name: contact.name().clone(),
                fingerprint: fingerprint(contact.keys().current())?,
                state: contact_state(model, contact),
                unread: history.unread(contact.conversation()) as u64,
                path: paths.get(&contact.id()).copied(),
            })
        })
        .collect();
    EventBody::Contacts(ContactsView {
        address_id: address.into(),
        contacts,
    })
}

/// An accepted contact with a key cut from its address is retired: nothing connects.
fn contact_state(model: &Model, contact: &Contact) -> ContactState {
    let mut keys = contact.keys().keys().iter();
    let cut = keys.any(|&key| model.is_cut(contact.address(), key));
    match (contact.trust(), contact.phase()) {
        (TrustState::Pending, _) => ContactState::Pending,
        (TrustState::Blocked, _) => ContactState::Blocked,
        (TrustState::Accepted, _) if cut => ContactState::Retired,
        (TrustState::Accepted, ContactPhase::Active) => ContactState::Active,
        (TrustState::Accepted, ContactPhase::Redirecting) => ContactState::Redirecting,
    }
}

/// The contact of `chat`, when it is on that address.
fn contact_of(model: &Model, chat: Chat) -> Option<&Contact> {
    model
        .contact(chat.1)
        .filter(|contact| contact.address() == chat.0)
}

fn state_body(
    model: &Model,
    history: &History,
    chat: Chat,
    message: MessageId,
) -> Option<EventBody> {
    let entry = history.entry(contact_of(model, chat)?.conversation(), message)?;
    Some(EventBody::MessageState(MessageStateView {
        address_id: chat.0.into(),
        contact_id: bridge::ContactId::from(chat.1),
        message_id: message.into(),
        state: entry.state.into(),
    }))
}

fn newest_page(model: &Model, history: &History, chat: Chat) -> Option<EventBody> {
    let conversation = contact_of(model, chat)?.conversation();
    history
        .page(conversation, chat.0.into(), chat.1.into(), None)
        .ok()
        .map(EventBody::Conversation)
}

/// Where a contact stands as the user decided: a mark of the model may be ahead of the
/// journal, and a contact let back counts as never cut.
fn shown(mark: Option<CutState>, progress: Progress) -> Progress {
    match (mark, progress) {
        (Some(CutState::Cut), Progress::Moved | Progress::MovedCut) => Progress::MovedCut,
        (Some(CutState::Cut), _) => Progress::Cut,
        (Some(CutState::LetBack), Progress::Cut) => Progress::Cancelled,
        (Some(CutState::LetBack), Progress::MovedCut) => Progress::Moved,
        _ => progress,
    }
}

fn progress_view(progress: Progress) -> RotationProgress {
    match progress {
        Progress::Planned => RotationProgress::Planned,
        Progress::Offered => RotationProgress::Offered,
        Progress::WindowClosed => RotationProgress::WindowClosed,
        Progress::Moved => RotationProgress::Moved,
        Progress::Cancelled => RotationProgress::Cancelled,
        Progress::Cut => RotationProgress::Cut,
        Progress::MovedCut => RotationProgress::MovedCut,
    }
}

/// The key changes of the addresses there are, with their contacts that there are. At most
/// [`MAX_CONTACTS`] contacts are shown, those of the unfinished changes first.
fn rotations_body(model: &Model, view: &[Rotation]) -> EventBody {
    let own: BTreeMap<PeerKey, _> = model
        .addresses()
        .map(|address| (address.key(), address))
        .collect();
    let records: BTreeMap<(AddressId, PeerKey), &Contact> = model
        .addresses()
        .flat_map(|address| model.contacts_of(address.id()))
        .flat_map(|contact| {
            let keys = contact.keys().keys().iter();
            keys.map(move |&key| ((contact.address(), key), contact))
        })
        .collect();
    let mut left = MAX_CONTACTS;
    let mut items = Vec::new();
    let open = view.iter().filter(|found| !found.finished);
    for rotation in open.chain(view.iter().filter(|found| found.finished)) {
        let Some(source) = own.get(&rotation.source) else {
            continue;
        };
        let mut groups = Vec::new();
        for group in &rotation.groups {
            let Some(target) = group.target.and_then(|key| own.get(&key)) else {
                continue;
            };
            let contacts: Vec<RotationMemberView> = group
                .contacts
                .iter()
                .filter_map(|&(key, progress)| {
                    let here = records.get(&(source.id(), key));
                    let contact = here.or_else(|| records.get(&(target.id(), key)))?;
                    Some(RotationMemberView {
                        contact_id: contact.id().into(),
                        name: contact.name().clone(),
                        progress: progress_view(shown(model.cut_state(source.id(), key), progress)),
                    })
                })
                .take(left)
                .collect();
            left -= contacts.len();
            if !contacts.is_empty() {
                groups.push(RotationGroupStateView {
                    address_id: target.id().into(),
                    state: address_state(target.serving()),
                    contacts,
                });
            }
        }
        if groups.is_empty() {
            continue;
        }
        let mut id = String::with_capacity(32);
        for byte in rotation.id {
            // Writing to a String cannot fail.
            let _ = write!(id, "{byte:02x}");
        }
        let Ok(rotation_id) = bridge::RotationId::new(&id) else {
            continue;
        };
        items.push(RotationStateView {
            rotation_id,
            address_id: source.id().into(),
            window_end: rotation.window_end,
            source_state: address_state(source.serving()),
            groups,
        });
    }
    EventBody::Rotations(RotationsView { items })
}
