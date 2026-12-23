//! Contacts by bridge texts: what the list shows and which keys a host admits. `admission`
//! covers when a host is told, `preview` the rotation preview, `rotation` the rotation seam
//! and the sealed journal behind it, `share` codes and pictures, `changes` the key changes of
//! the running program.

mod admission;
mod changes;
mod places;
mod preview;
mod rotation;
mod share;

use std::collections::BTreeMap;
use std::sync::Arc;

use shaar::identity::Identity;
use shaar::{AllowList, PeerKey};
use tokio::sync::mpsc;

use super::scripted::{ScriptHost, ScriptNet};
use super::{App, TestJournal, TestKeys, key, within};
use crate::bridge::{
    Action, AddressId, Command, ContactId, ContactState, ContactView, ContactsView, DisplayName,
    ErrorCode, Event, EventBody, Fingerprint, Grouping, MessageDirection, RequestId, ShareCodeText,
    decode_event, encode_command,
};
use crate::core::contacts::{self, ConversationId, TrustState};
use crate::core::proto::{MessageId, MessageText};
use crate::core::state::{self, Model};
use crate::runtime::Runtime;
use crate::runtime::data::{
    DeliveryState, Entry, Journal, KeyStore, MemoryClock, MemoryPicker, PicturePicker, Record,
};
use crate::runtime::net::{Inbox, Net};
use crate::runtime::owner::probe::Bench;

/// The key of the contact number `index`.
fn peer(index: u8) -> PeerKey {
    key(40, index)
}

fn named(name: &str) -> DisplayName {
    DisplayName::new(name).expect("the name is valid")
}

fn page_address(id: u64) -> AddressId {
    AddressId::new(&id.to_string()).expect("the id is valid")
}

fn page_contact(id: u64) -> ContactId {
    ContactId::new(&id.to_string()).expect("the id is valid")
}

fn code(key: PeerKey) -> ShareCodeText {
    ShareCodeText::new(&key.to_share_code()).expect("the code is valid")
}

fn fingerprint_of(key: PeerKey) -> Fingerprint {
    let hex = key.to_string();
    let groups: Vec<&str> = hex
        .as_bytes()
        .chunks(4)
        .map(|group| std::str::from_utf8(group).expect("hex is ASCII"))
        .collect();
    Fingerprint::new(&groups.join(" ")).expect("the fingerprint is valid")
}

fn add(address: u64, key: PeerKey, name: &str) -> Action {
    Action::ContactAdd {
        address_id: page_address(address),
        code: code(key),
        name: named(name),
    }
}

fn rename(address: u64, contact: u64, name: &str) -> Action {
    Action::ContactRename {
        address_id: page_address(address),
        contact_id: page_contact(contact),
        name: named(name),
    }
}

fn accept(address: u64, contact: u64) -> Action {
    Action::ContactAccept {
        address_id: page_address(address),
        contact_id: page_contact(contact),
    }
}

fn block(address: u64, contact: u64) -> Action {
    Action::ContactBlock {
        address_id: page_address(address),
        contact_id: page_contact(contact),
    }
}

fn remove(address: u64, contact: u64) -> Action {
    Action::ContactRemove {
        address_id: page_address(address),
        contact_id: page_contact(contact),
    }
}

fn view(id: u64, name: &str, key: PeerKey, state: ContactState) -> ContactView {
    ContactView {
        id: page_contact(id),
        name: named(name),
        fingerprint: fingerprint_of(key),
        state,
        unread: 0,
        path: None,
    }
}

fn contacts_body(address: u64, contacts: Vec<ContactView>) -> EventBody {
    EventBody::Contacts(ContactsView {
        address_id: page_address(address),
        contacts,
    })
}

fn listed(request: RequestId, address: u64, contacts: Vec<ContactView>) -> Event {
    Event::answer(request, contacts_body(address, contacts))
}

fn refused(request: RequestId, code: ErrorCode) -> Event {
    Event::answer_error(request, code)
}

fn sorted(mut keys: Vec<PeerKey>) -> Vec<PeerKey> {
    keys.sort_unstable();
    keys
}

fn preview_of(chosen: &[u64], grouping: Grouping) -> Action {
    Action::RotationPreview {
        address_id: page_address(1),
        chosen: chosen.iter().copied().map(page_contact).collect(),
        grouping,
    }
}

/// Saves stopped addresses "1" and up, then lets `shape` change the model; their keys.
async fn saved(
    keys: &TestKeys,
    journal: &TestJournal,
    addresses: u64,
    shape: impl FnOnce(&mut Model),
) -> Vec<Identity> {
    let mut model = Model::empty();
    let mut identities = Vec::new();
    for id in 1..=addresses {
        let (key_label, identity) = keys.memory.create().await.expect("the key is made");
        model
            .apply(state::Command::AddAddress {
                id: state::AddressId::new(id),
                label: named("Home"),
                key: PeerKey::of(&identity),
                key_label,
            })
            .expect("the address is added");
        identities.push(identity);
    }
    shape(&mut model);
    journal.memory.append(vec![Record::Model(model.snapshot())]);
    identities
}

/// Contact `id` on address 1, in conversation `id`.
fn put(model: &mut Model, id: u64, key: PeerKey, trust: TrustState) {
    let contact = contacts::ContactId::new(id);
    model
        .apply(state::Command::AddContact {
            id: contact,
            address: state::AddressId::new(1),
            conversation: ConversationId::new(id),
            name: named("Bob"),
            key,
        })
        .expect("the contact is added");
    if trust != TrustState::Pending {
        model
            .apply(state::Command::SetTrust { contact, trust })
            .expect("the trust is set");
    }
}

fn app_on<P: PicturePicker>(
    net: ScriptNet,
    picker: P,
    keys: Arc<TestKeys>,
    journal: Arc<TestJournal>,
) -> App {
    let handle = Runtime::start(
        net,
        Arc::clone(&keys),
        Arc::clone(&journal),
        picker,
        MemoryClock::default(),
    );
    App {
        handle,
        keys,
        journal,
        sent: 0,
    }
}

/// A runtime with `addresses` saved addresses and its page loaded.
async fn app_with(net: ScriptNet, addresses: u64) -> (App, Vec<Identity>) {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let own = saved(&keys, &journal, addresses, |_| {}).await;
    let mut app = app_on(net, MemoryPicker::default(), keys, journal);
    app.ask(Action::PageReady).await;
    (app, own)
}

/// One address whose host the case puts in place itself.
struct Stage {
    bench: Bench<ScriptNet, Arc<TestKeys>, Arc<TestJournal>>,
    net: ScriptNet,
    journal: Arc<TestJournal>,
    own: Identity,
    sent: u64,
}

const HOME: state::AddressId = state::AddressId::new(1);

impl Stage {
    async fn new(shape: impl FnOnce(&mut Model)) -> Self {
        let keys = Arc::<TestKeys>::default();
        let journal = Arc::<TestJournal>::default();
        let own = saved(&keys, &journal, 1, shape).await.remove(0);
        let net = ScriptNet::default();
        let bench = Bench::load(net.clone(), keys, Arc::clone(&journal)).await;
        let mut stage = Self {
            bench,
            net,
            journal,
            own,
            sent: 0,
        };
        stage.send(Action::PageReady);
        stage
    }

    fn send(&mut self, action: Action) -> (RequestId, Vec<Event>) {
        self.sent += 1;
        let request_id = RequestId::new(&format!("r{}", self.sent)).expect("the id is valid");
        let command = Command {
            request_id: request_id.clone(),
            action,
        };
        let text = encode_command(&command).expect("the command is valid");
        let events = decoded(self.bench.send(&text));
        (request_id, events)
    }

    /// A scripted host of the address, not yet known to the owner.
    async fn started(&self, allow: &[PeerKey], paused: bool) -> ScriptHost {
        host_of(&self.net, self.own.clone(), allow, paused).await
    }

    fn allowed(&self) -> Vec<PeerKey> {
        self.net.allowed(PeerKey::of(&self.own))
    }
}

fn decoded(texts: Vec<String>) -> Vec<Event> {
    texts
        .iter()
        .map(|text| decode_event(text).expect("a bridge event"))
        .collect()
}

async fn host_of(net: &ScriptNet, own: Identity, allow: &[PeerKey], paused: bool) -> ScriptHost {
    let (sender, _) = mpsc::channel(1);
    let inbox = Inbox::new(HOME, sender);
    let allow = AllowList::new(allow.iter().copied()).expect("the test list is valid");
    within(net.start(own, allow, Vec::new(), paused, false, inbox))
        .await
        .expect("the host starts")
}

/// A seeded walk of every contact command over three keys: after each step the list and the
/// admitted keys are exactly what the states say.
async fn walk(paused: bool) {
    let mut stage = Stage::new(|_| {}).await;
    let host = stage.started(&[], paused).await;
    stage.bench.host(HOME, host);
    let mut held: [Option<(u64, ContactState)>; 3] = [None; 3];
    let mut next = 1;
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut random = move |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound) as usize
    };
    for step in 0..600 {
        let slot = random(3);
        let choice = random(4);
        let key = peer(slot as u8);
        let (action, failure) = match (choice, held[slot]) {
            (0, None) => {
                held[slot] = Some((next, ContactState::Pending));
                next += 1;
                (add(1, key, "Bob"), None)
            }
            (0, Some(_)) => (add(1, key, "Bob"), Some(ErrorCode::DuplicateContact)),
            (1, None) => (accept(1, 9999), Some(ErrorCode::UnknownContact)),
            (2, None) => (block(1, 9999), Some(ErrorCode::UnknownContact)),
            (_, None) => (remove(1, 9999), Some(ErrorCode::UnknownContact)),
            (1, Some((id, _))) => {
                held[slot] = Some((id, ContactState::Active));
                (accept(1, id), None)
            }
            (2, Some((id, _))) => {
                held[slot] = Some((id, ContactState::Blocked));
                (block(1, id), None)
            }
            (_, Some((id, _))) => {
                held[slot] = None;
                (remove(1, id), None)
            }
        };
        let (request, events) = stage.send(action);
        let answer = match failure {
            Some(code) => refused(request, code),
            None => {
                let mut views = BTreeMap::new();
                for (slot, contact) in held.iter().enumerate() {
                    if let Some((id, state)) = *contact {
                        views.insert(id, view(id, "Bob", peer(slot as u8), state));
                    }
                }
                listed(request, 1, views.into_values().collect())
            }
        };
        assert_eq!(events, [answer], "step {step}");
        let admitted = held
            .iter()
            .enumerate()
            .filter(|(_, contact)| matches!(contact, Some((_, ContactState::Active))))
            .map(|(slot, _)| peer(slot as u8))
            .collect();
        assert_eq!(stage.allowed(), sorted(admitted), "step {step}");
    }
}

#[tokio::test]
async fn every_order_keeps_the_list_and_the_admitted_keys_exact() {
    walk(false).await;
}

#[tokio::test]
async fn the_same_holds_on_a_paused_host() {
    walk(true).await;
}

#[tokio::test(start_paused = true)]
async fn a_taken_key_an_own_key_and_a_bad_code_are_refused() {
    let (mut app, own) = app_with(ScriptNet::default(), 2).await;
    let (request, events) = app.ask(add(1, peer(1), "Ann")).await;
    let ann = view(1, "Ann", peer(1), ContactState::Pending);
    assert_eq!(events, [listed(request, 1, vec![ann.clone()])]);
    let bad = Action::ContactAdd {
        address_id: page_address(1),
        code: ShareCodeText::new("shaar-x").expect("the text is valid"),
        name: named("Eve"),
    };
    let revision = app.journal.revision();
    for (action, failure) in [
        (add(1, peer(1), "Twin"), ErrorCode::DuplicateContact),
        (
            add(1, PeerKey::of(&own[0]), "Me"),
            ErrorCode::InvalidShareCode,
        ),
        (
            add(1, PeerKey::of(&own[1]), "Me"),
            ErrorCode::InvalidShareCode,
        ),
        (bad, ErrorCode::InvalidShareCode),
        (add(9, peer(2), "Eve"), ErrorCode::UnknownAddress),
        (rename(1, 9, "Eve"), ErrorCode::UnknownContact),
        (accept(2, 1), ErrorCode::UnknownContact),
        (remove(9, 1), ErrorCode::UnknownAddress),
    ] {
        let (request, events) = app.ask(action).await;
        assert_eq!(events, [refused(request, failure)]);
    }
    assert_eq!(app.journal.revision(), revision, "nothing changed");
    // The same key is a separate contact of another address.
    let (request, events) = app.ask(add(2, peer(1), "Ann")).await;
    let other = view(2, "Ann", peer(1), ContactState::Pending);
    assert_eq!(events, [listed(request, 2, vec![other])]);

    let (request, events) = app.ask(rename(1, 1, "Anna")).await;
    let anna = view(1, "Anna", peer(1), ContactState::Pending);
    assert_eq!(events, [listed(request, 1, vec![anna.clone()])]);
    let revision = app.journal.revision();
    let (request, events) = app.ask(rename(1, 1, "Anna")).await;
    assert_eq!(events, [listed(request, 1, vec![anna])]);
    assert_eq!(app.journal.revision(), revision, "nothing changed");
}

#[tokio::test(start_paused = true)]
async fn accepting_stops_at_the_keys_a_host_admits() {
    let (mut app, _) = app_with(ScriptNet::with_capacity(2), 1).await;
    for index in 1..=3 {
        app.ask(add(1, peer(index), "Bob")).await;
    }
    app.ask(accept(1, 1)).await;
    app.ask(accept(1, 2)).await;
    let (request, events) = app.ask(accept(1, 3)).await;
    assert_eq!(events, [refused(request, ErrorCode::LimitExceeded)]);
    // A contact accepted before takes no further place.
    let revision = app.journal.revision();
    let states = |second, third| {
        vec![
            view(1, "Bob", peer(1), ContactState::Active),
            view(2, "Bob", peer(2), second),
            view(3, "Bob", peer(3), third),
        ]
    };
    let (request, events) = app.ask(accept(1, 1)).await;
    let full = states(ContactState::Active, ContactState::Pending);
    assert_eq!(events, [listed(request, 1, full)]);
    assert_eq!(app.journal.revision(), revision, "nothing changed");

    app.ask(block(1, 2)).await;
    let (request, events) = app.ask(accept(1, 3)).await;
    let swapped = states(ContactState::Blocked, ContactState::Active);
    assert_eq!(events, [listed(request, 1, swapped)]);
}

/// How many messages the journal holds for a conversation.
async fn held(journal: &TestJournal, conversation: u64) -> usize {
    let saved = journal.saved().await;
    let conversation = ConversationId::new(conversation);
    saved.history.entries(conversation).count()
}

#[tokio::test(start_paused = true)]
async fn contacts_and_histories_are_reloaded_and_ids_go_on() {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    saved(&keys, &journal, 1, |model| {
        put(model, 4, peer(1), TrustState::Accepted);
        put(model, 7, peer(2), TrustState::Pending);
    })
    .await;
    let message = |conversation| {
        let entry = Entry {
            id: MessageId::from_bytes([1; 16]),
            direction: MessageDirection::Outgoing,
            text: MessageText::new("hi").expect("the text is valid"),
            time: 0,
            state: DeliveryState::Queued,
        };
        Record::Appended(ConversationId::new(conversation), entry)
    };
    journal.memory.append(vec![message(4), message(7)]);
    let start = || {
        let picker = MemoryPicker::default();
        let net = ScriptNet::default();
        app_on(net, picker, Arc::clone(&keys), Arc::clone(&journal))
    };

    let mut app = start();
    app.ask(Action::PageReady).await;
    app.ask(block(1, 4)).await;
    assert_eq!(held(&journal, 4).await, 1, "a block keeps the outbox");
    app.ask(remove(1, 7)).await;
    assert_eq!(held(&journal, 7).await, 0);
    // The freed key is free again, under new ids.
    let blocked = view(4, "Bob", peer(1), ContactState::Blocked);
    let (request, events) = app.ask(add(1, peer(2), "Ben")).await;
    let ben = view(8, "Ben", peer(2), ContactState::Pending);
    assert_eq!(
        events,
        [listed(request, 1, vec![blocked.clone(), ben.clone()])]
    );
    app.ask(remove(1, 8)).await;
    let (request, events) = app.ask(add(1, peer(3), "Cat")).await;
    let cat = view(9, "Cat", peer(3), ContactState::Pending);
    assert_eq!(
        events,
        [listed(request, 1, vec![blocked.clone(), cat.clone()])]
    );
    within(app.handle.shutdown()).await;

    let mut app = start();
    let (_, events) = app.ask(Action::PageReady).await;
    assert_eq!(
        events[1],
        Event::push(contacts_body(1, vec![blocked.clone(), cat.clone()]))
    );
    let (request, events) = app.ask(add(1, peer(4), "Dan")).await;
    let dan = view(10, "Dan", peer(4), ContactState::Pending);
    assert_eq!(events, [listed(request, 1, vec![blocked, cat, dan])]);
    let model = journal.saved().await.model.expect("a model is saved");
    assert_eq!(model.contacts[2].conversation, ConversationId::new(10));
}
