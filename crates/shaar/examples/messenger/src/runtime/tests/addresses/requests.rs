//! The request inbox as the page commands see it: the same owner path
//! `handle.requests().apply` drives, so the retire drain, the atomic acceptance and the
//! uncertain saves behave alike on both roads.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use super::super::{App, TestJournal, TestKeys, settle, within};
use super::{page_id, save, saved_addresses};
use crate::bridge::{
    Action, DisplayName, ErrorCode, Event, EventBody, KeyHex, RequestRowView, RequestsView,
};
use crate::core::state::{self, RunState};
use crate::runtime::Runtime;
use crate::runtime::data::{MemoryClock, MemoryPicker};
use crate::runtime::tests::scripted::ScriptNet;
use shaar::PeerKey;

fn named(name: &str) -> DisplayName {
    DisplayName::new(name).expect("the name is valid")
}

fn key_hex(key: PeerKey) -> KeyHex {
    KeyHex::new(key.as_bytes())
}

fn view(address: &str, rows: Vec<RequestRowView>) -> RequestsView {
    RequestsView {
        address_id: page_id(address),
        on: true,
        rows,
        full: 0,
        overflow: 0,
        accepting: false,
        may_be_accepted_on_restart: Vec::new(),
    }
}

fn row(key: PeerKey, first: u64) -> RequestRowView {
    RequestRowView {
        key: key_hex(key),
        first_ms: first,
    }
}

/// A runtime on the scripted network with one running address that holds one request row.
async fn inbox_app() -> (App, ScriptNet, state::AddressId, PeerKey) {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(&keys, &[(1, "Home", RunState::Running)]).await;
    let address = state::AddressId::new(1);
    let key = crate::runtime::tests::key(199, 1);
    model
        .apply(state::Command::ObserveRequest {
            address,
            key,
            first: 23,
        })
        .expect("the knock becomes a row");
    save(&journal, &model);
    journal.release();
    let net = ScriptNet::default();
    let handle = Runtime::start(
        net.clone(),
        keys.clone(),
        journal.clone(),
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    let mut app = App {
        handle,
        keys,
        journal,
        sent: 0,
    };
    app.ask(Action::PageReady).await;
    (app, net, address, key)
}

#[tokio::test(start_paused = true)]
async fn the_page_reads_the_inbox_and_refuses_stale_and_foreign_keys() {
    let (mut app, _net, _address, key) = inbox_app().await;
    let (id, events) = app
        .ask(Action::RequestsRead {
            address_id: page_id("1"),
        })
        .await;
    assert_eq!(
        events,
        [Event::answer(
            id,
            EventBody::Requests(view("1", vec![row(key, 23)]))
        )],
        "the row carries its first local time as hexadecimal key and decimal text"
    );

    // The acceptance of a key with no row is refused like an unknown contact, and
    // so is the acceptance on an address the core does not know.
    let stranger = crate::runtime::tests::key(200, 1);
    let (id, events) = app
        .ask(Action::RequestsAccept {
            address_id: page_id("1"),
            key: key_hex(stranger),
            name: named("Stranger"),
        })
        .await;
    assert_eq!(events, [Event::answer_error(id, ErrorCode::UnknownContact)]);
    let (id, events) = app
        .ask(Action::RequestsAccept {
            address_id: page_id("9"),
            key: key_hex(key),
            name: named("Somebody"),
        })
        .await;
    assert_eq!(events, [Event::answer_error(id, ErrorCode::UnknownAddress)]);

    // The refusal of the row takes it away; the row stays away on the next read,
    // and the stale key is no longer acceptable.
    let (id, events) = app
        .ask(Action::RequestsRefuse {
            address_id: page_id("1"),
            key: key_hex(key),
        })
        .await;
    assert_eq!(
        events,
        [Event::answer(
            id,
            EventBody::Requests(view("1", Vec::new()))
        )]
    );
    let (id, events) = app
        .ask(Action::RequestsAccept {
            address_id: page_id("1"),
            key: key_hex(key),
            name: named("Late"),
        })
        .await;
    assert_eq!(events, [Event::answer_error(id, ErrorCode::UnknownContact)]);
    let (_, events) = app
        .ask(Action::RequestsRead {
            address_id: page_id("1"),
        })
        .await;
    assert_eq!(
        events,
        [Event::answer(
            id_of(&events),
            EventBody::Requests(view("1", Vec::new()))
        )]
    );
    within(app.handle.shutdown()).await;
    let saved = app.journal.saved().await.model.unwrap();
    assert!(saved.requests.is_empty());
}

/// The request identifier of the only event of a quiet read.
fn id_of(events: &[Event]) -> crate::bridge::RequestId {
    events[0].request_id.clone().expect("the read is answered")
}

#[tokio::test(start_paused = true)]
async fn an_acceptance_answers_once_and_only_once_its_save_is_durable() {
    let (mut app, _net, _address, key) = inbox_app().await;
    app.journal.held.store(true, SeqCst);
    let accept = app.send(Action::RequestsAccept {
        address_id: page_id("1"),
        key: key_hex(key),
        name: named("Somebody"),
    });
    settle().await;
    assert!(
        app.quiet().await.is_empty(),
        "the answer waits for the save of the acceptance"
    );
    // The live model holds the accepted contact and no row already.
    let (_, events) = app
        .ask(Action::RequestsRead {
            address_id: page_id("1"),
        })
        .await;
    let EventBody::Requests(seen) = &events[0].body else {
        panic!("an inbox answer, {events:?}")
    };
    assert!(seen.accepting, "the acceptance waits for its save");
    assert!(seen.rows.is_empty());

    app.journal.release();
    let events = app.quiet().await;
    assert_eq!(events.len(), 2, "the answer and the contacts follow");
    assert_eq!(events[0].request_id.as_ref(), Some(&accept));
    let EventBody::Requests(answer) = &events[0].body else {
        panic!("an inbox answer, {events:?}")
    };
    assert!(!answer.accepting);
    assert!(answer.rows.is_empty());
    assert!(answer.may_be_accepted_on_restart.is_empty());
    assert!(matches!(events[1].body, EventBody::Contacts(_)));
    within(app.handle.shutdown()).await;
    let saved = app.journal.saved().await.model.unwrap();
    assert!(saved.requests.is_empty());
    assert_eq!(saved.contacts.len(), 1, "the frame is saved whole");
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_save_names_the_key_that_may_come_back() {
    let (mut app, _net, _address, key) = inbox_app().await;
    app.journal.held.store(true, SeqCst);
    let accept = app.send(Action::RequestsAccept {
        address_id: page_id("1"),
        key: key_hex(key),
        name: named("Somebody"),
    });
    settle().await;
    app.journal.lose();
    let events = app.quiet().await;
    // The lost journal is reported too; the answer still comes, unsettled.
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].request_id.as_ref(), Some(&accept));
    let EventBody::Requests(answer) = &events[0].body else {
        panic!("an inbox answer, {events:?}")
    };
    assert!(!answer.accepting);
    assert_eq!(answer.may_be_accepted_on_restart, vec![key_hex(key)]);
    assert_eq!(events[1], Event::push_error(ErrorCode::Internal));
    // Nothing was admitted: the acceptance is not known to be durable.
    let (_, events) = app
        .ask(Action::RequestsRead {
            address_id: page_id("1"),
        })
        .await;
    let EventBody::Requests(seen) = &events[0].body else {
        panic!("an inbox answer, {events:?}")
    };
    assert_eq!(seen.may_be_accepted_on_restart, vec![key_hex(key)]);
}
