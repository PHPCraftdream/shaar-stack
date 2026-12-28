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

/// The inbox load path (#970): maximum rows on every address, fresh unknown-key
/// flooding while storage is held, and the ordinary existing-contact service path.
#[tokio::test(start_paused = true)]
async fn full_inboxes_bound_a_flood_without_interrupting_contact_service() {
    use crate::core::contacts::{
        ContactId, ContactPhase, ContactSnapshot, ConversationId, TrustState,
    };
    use crate::core::state::MAX_REQUESTS_PER_ADDRESS;
    use crate::runtime::RequestAction::{Read, Switch};
    use crate::runtime::data::{Journal, Record};
    use crate::runtime::tests::key;
    use crate::runtime::tests::scripted::Call;

    const LIVE: u64 = 8; // MAX_LIVE_ADDRESSES is private to runtime::owner.
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(
        &keys,
        &(1..=state::MAX_ADDRESSES as u64)
            .map(|id| {
                let wanted = if id <= LIVE {
                    RunState::Running
                } else {
                    RunState::Stopped
                };
                (id, "Home", wanted)
            })
            .collect::<Vec<_>>(),
    )
    .await;

    let mut saved_rows = Vec::new();
    for a in 1..=state::MAX_ADDRESSES as u64 {
        let address = state::AddressId::new(a);
        for j in 0..MAX_REQUESTS_PER_ADDRESS as u64 {
            let row = state::RequestRow {
                address,
                key: key(140 + a as u8, j as u8),
                first: a * 100 + j,
            };
            model
                .apply(state::Command::ObserveRequest {
                    address,
                    key: row.key,
                    first: row.first,
                })
                .expect("the row is recorded");
            saved_rows.push(row);
        }
    }
    // Seed an existing active contact on the first live address. The live host
    // must admit this key through the regular startup/service path.
    let contact_key = key(139, 1);
    let mut snapshot = model.snapshot();
    snapshot.contacts.push(ContactSnapshot {
        id: ContactId::new(1),
        conversation: ConversationId::new(1),
        address: state::AddressId::new(1),
        name: named("Existing"),
        keys: vec![contact_key],
        current: contact_key,
        trust: TrustState::Accepted,
        phase: ContactPhase::Active,
        spent: Vec::new(),
        offered: None,
    });
    let expected_rows = snapshot.requests.clone();
    journal.append(vec![Record::Model(snapshot)]);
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
    settle().await;
    let host_keys: Vec<_> = (1..=LIVE)
        .map(|a| model.address(state::AddressId::new(a)).unwrap().key())
        .collect();
    let contact = super::super::start(&net, 139, 1, &[host_keys[0]]).await;
    assert!(
        net.allowed(host_keys[0]).contains(&contact_key),
        "the saved contact is served"
    );

    // Hold storage with one switch change on stopped address 9 before flooding.
    app.journal.held.store(true, SeqCst);
    let requests = app.handle.requests();
    let switched = requests
        .apply(state::AddressId::new(9), Switch(false))
        .await
        .unwrap();
    assert!(!switched.on);
    let before = app.journal.revision();
    // Repeat the saturated flood around a real scripted connection from the saved contact.
    for round in 0..2 {
        for (index, host) in host_keys.iter().enumerate() {
            let flood = (0..MAX_REQUESTS_PER_ADDRESS)
                .map(|j| {
                    (
                        key(200 + (round * LIVE as usize + index) as u8, j as u8),
                        10_000 + round as u64 * 100 + j as u64,
                    )
                })
                .collect();
            net.knocks(*host, flood, 4);
        }
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        settle().await;

        if round == 0 {
            let dialed = contact.dial(host_keys[0]).await;
            assert!(net.calls().contains(&Call::Open {
                host: contact_key,
                key: host_keys[0],
            }));
            drop(dialed);
        }
    }
    for (index, host) in host_keys.iter().enumerate() {
        let seen = requests
            .apply(state::AddressId::new(index as u64 + 1), Read)
            .await
            .unwrap();
        let start = index * MAX_REQUESTS_PER_ADDRESS;
        let mut expected = saved_rows[start..start + MAX_REQUESTS_PER_ADDRESS].to_vec();
        expected.sort_unstable();
        assert_eq!(seen.rows, expected);
        assert_eq!((seen.full, seen.overflow), (64, 8));
        if index == 0 {
            assert!(net.allowed(*host).contains(&contact_key));
        }
    }
    assert_eq!(
        app.journal.revision(),
        before,
        "held storage prevents another revision"
    );
    assert_eq!(app.journal.request_puts.load(SeqCst), 0);
    let off = requests
        .apply(state::AddressId::new(9), Read)
        .await
        .unwrap();
    assert!(!off.on);
    assert_eq!(off.rows.len(), MAX_REQUESTS_PER_ADDRESS);

    // The final refused batch while host 2 retires adds one full and seven overflow.
    net.knocks(host_keys[1], vec![(key(220, 0), 20_000)], 7);
    net.drive(host_keys[1], shaar::ServingState::Stopped);
    settle().await;
    assert!(net.calls().contains(&Call::Join(host_keys[1])));
    let retired = requests
        .apply(state::AddressId::new(2), Read)
        .await
        .unwrap();
    assert_eq!((retired.full, retired.overflow), (65, 15));

    // Shutdown while the switch revision is still held; it must wait for durability.
    let shutdown = tokio::spawn(app.handle.shutdown());
    settle().await;
    assert!(
        !shutdown.is_finished(),
        "shutdown waits for the held journal"
    );
    app.journal.release();
    within(shutdown)
        .await
        .expect("all hosts join after the save");
    for host in &host_keys {
        assert!(net.calls().contains(&Call::Join(*host)));
    }
    contact.join().await;
    let saved = app
        .journal
        .saved()
        .await
        .model
        .expect("the model was saved");
    let mut expected_rows = expected_rows;
    expected_rows.sort_unstable();
    let mut saved_rows = saved.requests;
    saved_rows.sort_unstable();
    assert_eq!(saved_rows, expected_rows);
    let stopped = saved
        .addresses
        .iter()
        .find(|address| address.id == state::AddressId::new(9))
        .unwrap();
    assert!(!stopped.requests_on);
}
