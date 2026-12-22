//! What the window is owed: the answers to its commands and what changed since.
//!
//! Nothing is rendered until a place of the output channel is free, and then from the
//! current state, so a slow window gets each changed thing once and at its newest. Answers
//! come first, then the addresses, contacts, message states, conversation pages and errors.

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write;

use shaar::{PeerKey, ServingState};

use crate::bridge::{
    self, AddressState, AddressView, AddressesView, ContactState, ContactView, ContactsView,
    ErrorCode, Event, EventBody, Fingerprint, MessageStateView, RequestId, encode_event,
};
use crate::core::contacts::{Contact, ContactId, ContactPhase, TrustState};
use crate::core::proto::MessageId;
use crate::core::state::{AddressId, Model};
use crate::runtime::data::History;
use crate::runtime::{MAX_QUEUED_ERRORS, MAX_QUEUED_REPLIES};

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
    /// The addresses changed.
    pub(super) addresses: bool,
    /// The contacts of these addresses changed.
    pub(super) contacts: BTreeSet<AddressId>,
    /// These messages of watched conversations advanced.
    pub(super) states: BTreeSet<(Chat, MessageId)>,
    /// These watched conversations have a new newest page.
    pub(super) pages: BTreeSet<Chat>,
    /// The conversations the page has asked for.
    pub(super) watched: BTreeSet<Chat>,
}

impl Output {
    /// A page was loaded: what an earlier one waited for is forgotten.
    pub(super) fn new_page(&mut self) {
        self.ready = true;
        self.page += 1;
        self.replies.clear();
        self.addresses = false;
        self.contacts.clear();
        self.states.clear();
        self.pages.clear();
        self.watched.clear();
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

    /// Queues an error without a request id.
    pub(super) fn error(&mut self, code: ErrorCode) {
        if self.errors.len() < MAX_QUEUED_ERRORS && !self.errors.contains(&code) {
            self.errors.push_back(code);
        }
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
                || self.addresses
                || !self.contacts.is_empty()
                || !self.states.is_empty()
                || !self.pages.is_empty()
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
        if let Some((request, reply)) = self.replies.pop_front() {
            let body = match reply {
                Reply::Addresses => {
                    self.addresses = false;
                    addresses_body(model)
                }
                Reply::Contacts(address) => contacts_body(model, address),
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
            return Some(Event::push(addresses_body(model)));
        }
        if let Some(address) = self.contacts.pop_first() {
            return model
                .address(address)
                .map(|_| Event::push(contacts_body(model, address)));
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

fn addresses_body(model: &Model) -> EventBody {
    let addresses = model
        .addresses()
        .map(|address| AddressView {
            id: address.id().into(),
            name: address.label().clone(),
            state: address_state(address.serving()),
        })
        .collect();
    EventBody::Addresses(AddressesView { addresses })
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

fn contacts_body(model: &Model, address: AddressId) -> EventBody {
    let contacts = model
        .contacts_of(address)
        .filter_map(|contact| {
            Some(ContactView {
                id: contact.id().into(),
                name: contact.name().clone(),
                fingerprint: fingerprint(contact.keys().current())?,
                state: contact_state(contact),
            })
        })
        .collect();
    EventBody::Contacts(ContactsView {
        address_id: address.into(),
        contacts,
    })
}

fn contact_state(contact: &Contact) -> ContactState {
    match (contact.trust(), contact.phase()) {
        (TrustState::Pending, _) => ContactState::Pending,
        (TrustState::Blocked, _) => ContactState::Blocked,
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
