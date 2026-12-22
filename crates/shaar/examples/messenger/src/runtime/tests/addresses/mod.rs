//! The owner as the page sees it: the first load, the addresses and the failures of the
//! stores. `bounds` covers the queues and the shutdown.

mod bounds;

use std::fmt::Write;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use shaar::PeerKey;

use super::{App, TestJournal, TestKeys, lock, settle, within};
use crate::bridge::{
    Action, AddressId, AddressState, AddressView, AddressesView, ContactId, ContactState,
    ContactView, ContactsView, DisplayName, ErrorCode, Event, EventBody, Fingerprint, Grouping,
    MessageId, MessageText, RequestId, ShareCodeText,
};
use crate::core::contacts::{self, ConversationId};
use crate::core::share::to_picture;
use crate::core::state::{self, Command, Model, RunState};
use crate::runtime::data::{Journal, KeyStore, Record};

fn named(name: &str) -> DisplayName {
    DisplayName::new(name).expect("the name is valid")
}

fn page_id(id: &str) -> AddressId {
    AddressId::new(id).expect("the id is valid")
}

fn create(name: &str) -> Action {
    Action::AddressCreate { name: named(name) }
}

fn rename(id: &str, name: &str) -> Action {
    Action::AddressRename {
        address_id: page_id(id),
        name: named(name),
    }
}

fn remove(id: &str) -> Action {
    Action::AddressRemove {
        address_id: page_id(id),
    }
}

fn stopped(id: &str, name: &str) -> AddressView {
    AddressView {
        id: page_id(id),
        name: named(name),
        state: AddressState::Stopped,
    }
}

fn listed(request_id: RequestId, addresses: Vec<AddressView>) -> Event {
    let view = AddressesView { addresses };
    Event::answer(request_id, EventBody::Addresses(view))
}

fn contacts_of(address: &str, contacts: Vec<ContactView>) -> Event {
    Event::push(EventBody::Contacts(ContactsView {
        address_id: page_id(address),
        contacts,
    }))
}

fn refused(request_id: RequestId, code: ErrorCode) -> Event {
    Event::answer_error(request_id, code)
}

/// Saves addresses whose keys are in the store, as an earlier run left them.
async fn saved_addresses(keys: &TestKeys, addresses: &[(u64, &str, RunState)]) -> Model {
    let mut model = Model::empty();
    for &(id, name, wanted) in addresses {
        let id = state::AddressId::new(id);
        let (key_label, identity) = keys.memory.create().await.expect("the key is made");
        model
            .apply(Command::AddAddress {
                id,
                label: named(name),
                key: PeerKey::of(&identity),
                key_label,
            })
            .expect("the address is added");
        model
            .apply(Command::SetWanted {
                address: id,
                wanted,
            })
            .expect("the wish is set");
    }
    model
}

fn save(journal: &TestJournal, model: &Model) {
    journal.memory.append(vec![Record::Model(model.snapshot())]);
}

/// The key of the first saved address.
async fn first_key(journal: &TestJournal) -> PeerKey {
    let model = journal.saved().await.model.expect("a model is saved");
    model.addresses[0].key
}

#[tokio::test(start_paused = true)]
async fn create_rename_and_remove_change_the_addresses_and_the_contacts() {
    let mut app = App::new();
    let (id, events) = app.ask(Action::PageReady).await;
    assert_eq!(events, [listed(id, Vec::new())]);
    assert!(app.handle.qr_png("qr/1.png").is_none());

    let (id, events) = app.ask(create("Home")).await;
    assert_eq!(
        events,
        [
            listed(id, vec![stopped("1", "Home")]),
            contacts_of("1", Vec::new()),
        ]
    );
    let key = first_key(&app.journal).await;
    let picture = app.handle.qr_png("qr/1.png").expect("the picture is drawn");
    assert_eq!(picture, to_picture(key).expect("the key is drawn"));
    for unknown in [
        "qr/2.png",
        "qr/01.png",
        "qr/1.jpg",
        "1.png",
        "qr/.png",
        "qr/1.png/",
    ] {
        assert!(app.handle.qr_png(unknown).is_none(), "{unknown}");
    }

    let (id, events) = app.ask(rename("1", "Desk")).await;
    assert_eq!(events, [listed(id, vec![stopped("1", "Desk")])]);
    let revision = app.journal.revision();
    let (id, events) = app.ask(rename("1", "Desk")).await;
    assert_eq!(events, [listed(id, vec![stopped("1", "Desk")])]);
    assert_eq!(app.journal.revision(), revision, "nothing changed");

    let (id, events) = app.ask(remove("1")).await;
    assert_eq!(events, [listed(id, Vec::new())]);
    assert!(app.handle.qr_png("qr/1.png").is_none());
    assert_eq!(lock(&app.keys.deleted).len(), 1);
    let saved = app.journal.saved().await.model.expect("a model is saved");
    assert!(saved.addresses.is_empty());

    // An id is not used again.
    let (id, events) = app.ask(create("Work")).await;
    assert_eq!(events[0], listed(id, vec![stopped("2", "Work")]));
}

#[tokio::test(start_paused = true)]
async fn a_saved_state_is_loaded_and_listed_on_every_page_load() {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(
        &keys,
        &[
            (3, "Home", RunState::Stopped),
            (5, "Work", RunState::Stopped),
        ],
    )
    .await;
    let (_, friend) = keys.memory.create().await.expect("the key is made");
    let friend = PeerKey::of(&friend);
    model
        .apply(Command::AddContact {
            id: contacts::ContactId::new(4),
            address: state::AddressId::new(3),
            conversation: ConversationId::new(4),
            name: named("Bob"),
            key: friend,
        })
        .expect("the contact is added");
    save(&journal, &model);
    let mut app = App::start(keys, journal);

    let mut groups = String::new();
    for (index, byte) in friend.as_bytes().iter().enumerate() {
        if index > 0 && index.is_multiple_of(2) {
            groups.push(' ');
        }
        write!(groups, "{byte:02x}").expect("a String takes it");
    }
    let bob = ContactView {
        id: ContactId::new("4").expect("the id is valid"),
        name: named("Bob"),
        fingerprint: Fingerprint::new(&groups).expect("the fingerprint is valid"),
        state: ContactState::Pending,
    };
    let both = vec![stopped("3", "Home"), stopped("5", "Work")];
    for _ in 0..2 {
        let (id, events) = app.ask(Action::PageReady).await;
        assert_eq!(
            events,
            [
                listed(id, both.clone()),
                contacts_of("3", vec![bob.clone()]),
                contacts_of("5", Vec::new()),
            ]
        );
    }
    assert!(app.handle.qr_png("qr/5.png").is_some());

    let (id, events) = app.ask(create("Lab")).await;
    let mut all = both;
    all.push(stopped("6", "Lab"));
    assert_eq!(events[0], listed(id, all));
}

#[tokio::test(start_paused = true)]
async fn a_failing_key_store_refuses_the_creation() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    app.keys.failing.store(true, SeqCst);
    let (id, events) = app.ask(create("Home")).await;
    assert_eq!(events, [refused(id, ErrorCode::Internal)]);
    let (id, events) = app.ask(Action::PageReady).await;
    assert_eq!(events, [listed(id, Vec::new())]);
    assert_eq!(app.journal.revision(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_refused_address_deletes_its_new_key_and_no_other() {
    let mut app = App::new();
    app.keys.repeating.store(true, SeqCst);
    app.ask(Action::PageReady).await;
    app.ask(create("Home")).await;
    let (id, events) = app.ask(create("Twin")).await;
    assert_eq!(events, [refused(id, ErrorCode::Internal)]);
    assert_eq!(*lock(&app.keys.deleted), ["repeat-1"]);
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_saved_state_refuses_everything() {
    let journal = Arc::<TestJournal>::default();
    journal.unreadable.store(true, SeqCst);
    let mut app = App::start(Arc::default(), journal);
    let (id, events) = app.ask(Action::PageReady).await;
    assert_eq!(
        events,
        [
            refused(id, ErrorCode::Internal),
            Event::push_error(ErrorCode::Internal),
        ]
    );
    let (id, events) = app.ask(create("Home")).await;
    assert_eq!(events, [refused(id, ErrorCode::Internal)]);
    assert_eq!(app.keys.created.load(SeqCst), 0);
    assert_eq!(app.journal.revision(), 0, "nothing is written over it");
}

#[tokio::test(start_paused = true)]
async fn a_key_is_deleted_only_after_the_removal_is_durable() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    app.ask(create("Home")).await;
    app.journal.held.store(true, SeqCst);
    let (id, events) = app.ask(remove("1")).await;
    assert_eq!(events, [listed(id, Vec::new())]);
    assert!(lock(&app.keys.deleted).is_empty());

    app.journal.release();
    settle().await;
    assert_eq!(lock(&app.keys.deleted).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_lost_journal_is_reported_and_no_key_is_lost_with_it() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    app.ask(create("Home")).await;
    app.journal.lose();
    assert_eq!(app.quiet().await, [Event::push_error(ErrorCode::Internal)]);

    let (id, events) = app.ask(remove("1")).await;
    assert_eq!(events, [listed(id, Vec::new())]);
    assert!(
        lock(&app.keys.deleted).is_empty(),
        "the removal is not saved, so the key stays"
    );
    let (id, events) = app.ask(create("Work")).await;
    assert_eq!(events, [refused(id, ErrorCode::Internal)]);
    assert_eq!(app.keys.created.load(SeqCst), 1);
    within(app.handle.shutdown()).await;
}

#[tokio::test(start_paused = true)]
async fn an_unknown_or_live_address_is_refused() {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let model = saved_addresses(&keys, &[(1, "Home", RunState::Running)]).await;
    save(&journal, &model);
    let mut app = App::start(keys, journal);
    app.ask(Action::PageReady).await;
    for (action, code) in [
        (remove("7"), ErrorCode::UnknownAddress),
        (remove("x"), ErrorCode::UnknownAddress),
        (rename("7", "Desk"), ErrorCode::UnknownAddress),
        (remove("1"), ErrorCode::AddressBusy),
    ] {
        let (id, events) = app.ask(action).await;
        assert_eq!(events, [refused(id, code)]);
    }
    assert!(lock(&app.keys.deleted).is_empty());
}

async fn unsupported(actions: Vec<Action>) {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    for action in actions {
        let (id, events) = app.ask(action).await;
        assert_eq!(events, [refused(id, ErrorCode::Unsupported)]);
    }
}

fn contact_id() -> ContactId {
    ContactId::new("1").expect("the id is valid")
}

fn message_id() -> MessageId {
    MessageId::new(&"0".repeat(32)).expect("the id is valid")
}

#[tokio::test(start_paused = true)]
async fn the_address_lifecycle_is_not_supported_yet() {
    let address_id = page_id("1");
    unsupported(vec![
        Action::AddressStart {
            address_id: address_id.clone(),
        },
        Action::AddressPause {
            address_id: address_id.clone(),
        },
        Action::AddressResume {
            address_id: address_id.clone(),
        },
        Action::AddressStop { address_id },
    ])
    .await;
}

#[tokio::test(start_paused = true)]
async fn contacts_and_sharing_are_not_supported_yet() {
    let address_id = page_id("1");
    let code = ShareCodeText::new("shaar-x").expect("the text is valid");
    unsupported(vec![
        Action::ShareExport {
            address_id: address_id.clone(),
        },
        Action::ShareImport { code: code.clone() },
        Action::SharePickPicture,
        Action::ContactAdd {
            address_id: address_id.clone(),
            code,
            name: named("Bob"),
        },
        Action::ContactRename {
            address_id: address_id.clone(),
            contact_id: contact_id(),
            name: named("Bob"),
        },
        Action::ContactAccept {
            address_id: address_id.clone(),
            contact_id: contact_id(),
        },
        Action::ContactBlock {
            address_id: address_id.clone(),
            contact_id: contact_id(),
        },
        Action::ContactRemove {
            address_id: address_id.clone(),
            contact_id: contact_id(),
        },
        Action::RotationPreview {
            address_id,
            chosen: vec![contact_id()],
            grouping: Grouping::PerContact,
        },
    ])
    .await;
}

#[tokio::test(start_paused = true)]
async fn messages_are_not_supported_yet() {
    let address_id = page_id("1");
    unsupported(vec![
        Action::ConversationPage {
            address_id: address_id.clone(),
            contact_id: contact_id(),
            before: None,
        },
        Action::ConversationRead {
            address_id: address_id.clone(),
            contact_id: contact_id(),
            message_id: message_id(),
        },
        Action::SendText {
            address_id,
            contact_id: contact_id(),
            message_id: message_id(),
            text: MessageText::new("hi").expect("the text is valid"),
        },
    ])
    .await;
}
