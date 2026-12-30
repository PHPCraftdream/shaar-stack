//! The queues of the runtime, what waits for the first page and the shutdown.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use super::super::{App, TestJournal, TestKeys, settle, within};
use super::{contacts_of, create, listed, refused, remove, rename, save, saved_addresses, stopped};
use crate::bridge::{Action, ErrorCode, Event, EventBody, RequestId};
use crate::core::state::{self, RunState};
use crate::runtime::{INPUT_QUEUE, MAX_QUEUED_REPLIES, MAX_UNSAVED, OUTPUT_QUEUE};

#[tokio::test(start_paused = true)]
async fn nothing_is_written_before_the_first_page_ready() {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let model = saved_addresses(&keys, &[(1, "Home", RunState::Stopped)]).await;
    save(&journal, &model);
    let mut app = App::start(keys, journal);
    app.handle
        .submit(String::from("{"))
        .expect("the input takes it");
    app.send(create("Work"));
    // Answers nobody waits for are dropped, so they never stop the input.
    for _ in 0..2 * MAX_QUEUED_REPLIES {
        app.send(rename("9", "Nobody"));
        settle().await;
    }
    assert!(app.quiet().await.is_empty());

    let (id, events) = app.ask(Action::PageReady).await;
    assert_eq!(
        events,
        [
            listed(id, vec![stopped("1", "Home"), stopped("2", "Work")]),
            contacts_of("1", Vec::new()),
            contacts_of("2", Vec::new()),
            Event::push_error(ErrorCode::MalformedJson),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn an_undecodable_text_is_an_error_without_an_id() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    app.handle
        .submit(String::from("{"))
        .expect("the input takes it");
    assert_eq!(
        app.quiet().await,
        [Event::push_error(ErrorCode::MalformedJson)]
    );
}

#[tokio::test(start_paused = true)]
async fn waiting_errors_are_each_kept_once_and_at_most_eight() {
    let mut app = App::new();
    let texts = [
        "x".repeat(70_000),
        "[".repeat(10) + &"]".repeat(10),
        String::from("{"),
        String::from(r#"{"id":"a","id":"b"}"#),
        String::from("[]"),
        String::from("{}"),
        String::from(r#"{"id":"","cmd":"page_ready"}"#),
        String::from(r#"{"id":"a","cmd":"nope"}"#),
        String::from(r#"{"id":"a","cmd":"page_ready","x":1}"#),
    ];
    for text in texts.iter().chain(&texts) {
        app.handle.submit(text.clone()).expect("the input takes it");
        settle().await;
    }
    let (_, events) = app.ask(Action::PageReady).await;
    let kept = [
        ErrorCode::MessageTooLarge,
        ErrorCode::NestingTooDeep,
        ErrorCode::MalformedJson,
        ErrorCode::DuplicateKey,
        ErrorCode::WrongType,
        ErrorCode::MissingField,
        ErrorCode::InvalidField,
        ErrorCode::UnknownCommand,
    ]
    .map(Event::push_error);
    assert_eq!(events[1..], kept);
}

#[tokio::test(start_paused = true)]
async fn an_unread_output_pauses_the_input() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    app.ask(create("Home")).await;
    let mut accepted = Vec::new();
    while let Some(id) = app.try_send(rename("1", &format!("n{}", accepted.len()))) {
        accepted.push(id);
        assert!(accepted.len() <= 200, "the input never pauses");
        settle().await;
    }
    assert_eq!(
        accepted.len(),
        OUTPUT_QUEUE + MAX_QUEUED_REPLIES + INPUT_QUEUE
    );

    let events = app.quiet().await;
    let answered: Vec<RequestId> = events
        .iter()
        .filter_map(|event| event.request_id.clone())
        .collect();
    assert_eq!(answered, accepted, "every command is answered, in order");
    // A queued answer is written from the state of that moment: 48 renames were read.
    assert_eq!(
        events[OUTPUT_QUEUE],
        listed(accepted[OUTPUT_QUEUE].clone(), vec![stopped("1", "n47")])
    );
    let (_, events) = app.ask(Action::PageReady).await;
    assert_eq!(events.len(), 2, "the input is read again");
}

#[tokio::test(start_paused = true)]
async fn a_slow_page_gets_one_snapshot_and_no_backlog() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    for name in ["a", "b", "c"] {
        app.ask(create(name)).await;
    }
    let mut last = None;
    for _ in 0..200 {
        last = Some(app.send(Action::PageReady));
        settle().await;
    }
    let events = app.quiet().await;
    assert_eq!(events.len(), OUTPUT_QUEUE + 4);
    let all = vec![stopped("1", "a"), stopped("2", "b"), stopped("3", "c")];
    assert_eq!(
        events[OUTPUT_QUEUE..],
        [
            listed(last.expect("a page was loaded"), all),
            contacts_of("1", Vec::new()),
            contacts_of("2", Vec::new()),
            contacts_of("3", Vec::new()),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn calls_in_flight_bound_the_input_and_the_addresses_are_bounded() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    app.keys.open.send_replace(false);
    let mut accepted = 0;
    while app.try_send(create("Home")).is_some() {
        accepted += 1;
        assert!(accepted <= 200, "the input never pauses");
        settle().await;
    }
    assert_eq!(accepted, MAX_QUEUED_REPLIES + INPUT_QUEUE);

    app.keys.open.send_replace(true);
    let events = app.quiet().await;
    let answers = events.iter().filter(|event| event.request_id.is_some());
    assert_eq!(answers.count(), accepted);
    let refusals = events
        .iter()
        .filter(|event| event.body == EventBody::Error(ErrorCode::LimitExceeded));
    assert_eq!(refusals.count(), accepted - state::MAX_ADDRESSES);
    // No key is made for a refused address.
    assert_eq!(app.keys.created.load(SeqCst), state::MAX_ADDRESSES);
}

#[tokio::test(start_paused = true)]
async fn a_lost_journal_is_not_waited_for_as_one_that_falls_behind_is() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    app.ask(create("Home")).await;
    app.journal.held.store(true, SeqCst);
    // Each rename is one unsaved revision.
    for number in 1..=MAX_UNSAVED {
        app.ask(rename("1", &format!("n{number}"))).await;
    }
    for new in [create("Work"), rename("1", "late")] {
        let (id, events) = app.ask(new).await;
        assert_eq!(events, [refused(id, ErrorCode::LimitExceeded)]);
    }
    // No key is made for what is refused.
    assert_eq!(app.keys.created.load(SeqCst), 1);

    app.journal.lose();
    assert_eq!(app.quiet().await, [Event::push_error(ErrorCode::NotSaved)]);
    let (id, events) = app.ask(rename("1", "late")).await;
    assert_eq!(
        events,
        [
            listed(id, vec![stopped("1", "late")]),
            Event::push_error(ErrorCode::NotSaved),
        ]
    );
    let (id, events) = app.ask(remove("1")).await;
    assert_eq!(
        events,
        [
            listed(id, Vec::new()),
            Event::push_error(ErrorCode::NotSaved)
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn shutdown_finishes_a_call_in_flight_and_saves_its_result() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    app.keys.open.send_replace(false);
    app.send(create("Home"));
    settle().await;
    assert_eq!(app.keys.created.load(SeqCst), 1, "the call is in flight");

    let shutdown = tokio::spawn(app.handle.shutdown());
    settle().await;
    assert!(!shutdown.is_finished());
    app.keys.open.send_replace(true);
    within(shutdown).await.expect("the shutdown ends");
    let saved = app.journal.saved().await.model.expect("a model is saved");
    assert_eq!(saved.addresses.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn shutdown_waits_until_everything_is_durable() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    app.journal.held.store(true, SeqCst);
    app.ask(create("Home")).await;

    let shutdown = tokio::spawn(app.handle.shutdown());
    settle().await;
    assert!(!shutdown.is_finished());
    app.journal.release();
    within(shutdown).await.expect("the shutdown ends");
}

#[tokio::test(start_paused = true)]
async fn shutdown_returns_only_once_the_journal_has_ended() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    app.journal.lingers.send_replace(true);
    let shutdown = tokio::spawn(app.handle.shutdown());
    settle().await;
    assert!(!shutdown.is_finished());
    app.journal.lingers.send_replace(false);
    within(shutdown).await.expect("the shutdown ends");
}

#[tokio::test(start_paused = true)]
async fn a_dropped_handle_ends_the_owner_after_its_calls() {
    let mut app = App::new();
    app.ask(Action::PageReady).await;
    app.keys.open.send_replace(false);
    app.send(create("Home"));
    settle().await;
    let App {
        handle,
        keys,
        journal,
        ..
    } = app;
    drop(handle);
    settle().await;
    assert!(Arc::strong_count(&keys) > 1, "the call is waited for");

    keys.open.send_replace(true);
    settle().await;
    assert_eq!(Arc::strong_count(&keys), 1);
    assert_eq!(Arc::strong_count(&journal), 1);
    let saved = journal.saved().await.model.expect("a model is saved");
    assert_eq!(saved.addresses.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn refusal_waits_for_retiring_duplicates() {
    held_join_edit(false).await;
}

#[tokio::test(start_paused = true)]
async fn enabling_waits_for_retiring_off_knocks() {
    held_join_edit(true).await;
}

async fn held_join_edit(enable: bool) {
    use super::page_id;
    use crate::runtime::data::{MemoryClock, MemoryPicker};
    use crate::runtime::tests::scripted::{Call, ScriptNet};
    use crate::runtime::{
        RequestAction::{Read, Refuse, Switch},
        Runtime,
    };

    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(&keys, &[(1, "Home", RunState::Running)]).await;
    let address = state::AddressId::new(1);
    let host = model.address(address).unwrap().key();
    let key = crate::runtime::tests::key(199, 1);
    if !enable {
        model
            .apply(state::Command::ObserveRequest {
                address,
                key,
                first: 23,
            })
            .unwrap();
    }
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
        journal: journal.clone(),
        sent: 0,
    };
    app.ask(Action::PageReady).await;
    let requests = app.handle.requests();
    if enable {
        assert!(!requests.apply(address, Switch(false)).await.unwrap().on);
    }
    let release = net.hold_join(host);
    app.send(Action::AddressStop {
        address_id: page_id("1"),
    });
    settle().await;
    assert!(net.calls().contains(&Call::Join(host)));
    net.knocks(host, vec![(key, 71)], 9);
    let edit = requests.apply(address, if enable { Switch(true) } else { Refuse(key) });
    tokio::pin!(edit);
    // Submit before the read; the owner must still answer during join.
    let before = tokio::select! {
        biased;
        _ = &mut edit => panic!("edit crossed the final drain"),
        view = within(requests.apply(address, Read)) => view.unwrap(),
    };
    assert_eq!(before.on, !enable);
    assert_eq!(before.rows.is_empty(), enable);
    tokio::select! {
        biased;
        _ = &mut edit => panic!("parked edit completed before join"),
        second = within(requests.apply(address, Switch(false))) => {
            assert!(matches!(second, Err(ErrorCode::ContactBusy)));
        }
    }
    release.send(()).unwrap();
    let after = within(edit).await.unwrap();
    assert!(after.on && after.rows.is_empty());
    assert_eq!(after.overflow, if enable { 0 } else { 9 });
    within(app.handle.shutdown()).await;
    let saved = journal.saved().await.model.unwrap();
    assert!(saved.requests.is_empty());
    assert!(
        saved
            .addresses
            .iter()
            .any(|a| a.id == address && a.requests_on)
    );
    assert_eq!(journal.request_puts.load(SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn retirement_drains_rows_and_loss_without_waiting_for_the_observer_tick() {
    use super::page_id;
    use crate::runtime::data::{MemoryClock, MemoryPicker};
    use crate::runtime::tests::scripted::{Call, ScriptNet};
    use crate::runtime::{RequestAction::Read, Runtime};

    for mode in ["stop", "ended", "shutdown"] {
        let keys = Arc::<TestKeys>::default();
        let journal = Arc::<TestJournal>::default();
        let model = saved_addresses(&keys, &[(1, "Home", RunState::Running)]).await;
        let address = state::AddressId::new(1);
        let host = model.address(address).unwrap().key();
        let key = crate::runtime::tests::key(199, 1);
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
            journal: journal.clone(),
            sent: 0,
        };
        app.ask(Action::PageReady).await;
        net.knocks(host, vec![(key, 71)], 9);
        if mode != "shutdown" {
            if mode == "stop" {
                app.send(Action::AddressStop {
                    address_id: page_id("1"),
                });
            } else {
                net.drive(host, shaar::ServingState::Stopped);
            }
            settle().await;
            assert!(net.calls().contains(&Call::Join(host)));
            let view = app.handle.requests().apply(address, Read).await.unwrap();
            assert_eq!(view.overflow, 9);
            assert_eq!(view.rows.len(), 1);
            assert_eq!(view.rows[0].key, key);
        }
        within(app.handle.shutdown()).await;
        let saved = journal.saved().await.model.unwrap();
        assert_eq!(
            saved.requests,
            [state::RequestRow {
                address,
                key,
                first: 71
            }]
        );
        assert_eq!(journal.request_puts.load(SeqCst), 1);
    }
}
