//! The lifecycle of the addresses as the page drives it, on the gated scripted network.

mod gated;
mod races;
mod retry;

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use shaar::{PeerKey, SdkError, ServingState};

use self::gated::{GatedNet, boot};
use super::super::scripted::Call;
use super::super::{App, TestJournal, TestKeys, key, settle, within};
use super::{contacts_of, create, listed, named, page_id, refused, save, saved_addresses};
use crate::bridge::{
    Action, AddressState, AddressView, AddressesView, ErrorCode, Event, EventBody, Language,
};
use crate::core::contacts::{ContactId, ConversationId, TrustState};
use crate::core::state::{self, Command, Model, RunState, Snapshot};
use crate::runtime::data::KeyStore;

use AddressState::{Paused, Serving, Starting, Stopped, Stopping, Waiting};

/// A ready page with these addresses made and down.
async fn with_addresses(net: &GatedNet, names: &[&str]) -> App {
    let mut app = boot(net, Arc::default(), Arc::default());
    app.ask(Action::PageReady).await;
    for name in names {
        app.ask(create(name)).await;
    }
    app
}

async fn saved(journal: &TestJournal) -> Snapshot {
    journal.saved().await.model.expect("a model is saved")
}

async fn wishes(journal: &TestJournal) -> Vec<RunState> {
    let snapshot = saved(journal).await;
    snapshot
        .addresses
        .iter()
        .map(|found| found.wanted)
        .collect()
}

async fn first_host(app: &App) -> PeerKey {
    saved(&app.journal).await.addresses[0].key
}

fn keys_of(model: &Model) -> Vec<PeerKey> {
    model.addresses().map(|found| found.key()).collect()
}

fn start(id: &str) -> Action {
    Action::AddressStart {
        address_id: page_id(id),
    }
}

fn pause(id: &str) -> Action {
    Action::AddressPause {
        address_id: page_id(id),
    }
}

fn resume(id: &str) -> Action {
    Action::AddressResume {
        address_id: page_id(id),
    }
}

fn stop(id: &str) -> Action {
    Action::AddressStop {
        address_id: page_id(id),
    }
}

fn at(id: &str, name: &str, state: AddressState) -> AddressView {
    AddressView {
        id: page_id(id),
        name: named(name),
        state,
    }
}

fn home(state: AddressState) -> Vec<AddressView> {
    vec![at("1", "Home", state)]
}

fn pushed(addresses: Vec<AddressView>) -> Event {
    let view = AddressesView {
        addresses,
        router_mapping: false,
    };
    Event::push(EventBody::Addresses(view))
}

/// The page's states are `states`, and the hosts that exist are in them.
async fn agree(app: &mut App, net: &GatedNet, states: &[AddressState]) {
    let (_, events) = app.ask(Action::PageReady).await;
    let EventBody::Addresses(view) = &events[0].body else {
        panic!("the addresses come first");
    };
    let shown: Vec<AddressState> = view.addresses.iter().map(|found| found.state).collect();
    assert_eq!(shown, states);
    let snapshot = saved(&app.journal).await;
    for (address, state) in snapshot.addresses.iter().zip(states) {
        let host = match state {
            Serving => Some(ServingState::Serving),
            Paused => Some(ServingState::Paused),
            _ => None,
        };
        assert_eq!(net.host(address.key), host);
    }
}

/// Adds a contact with these keys to an address of a model.
fn befriend(model: &mut Model, address: u64, id: u64, keys: &[PeerKey], trust: TrustState) {
    let contact = ContactId::new(id);
    model
        .apply(Command::AddContact {
            id: contact,
            address: state::AddressId::new(address),
            conversation: ConversationId::new(id),
            name: named("Bob"),
            key: keys[0],
        })
        .expect("the contact is added");
    for &key in &keys[1..] {
        model
            .apply(Command::AddKey { contact, key })
            .expect("the key is added");
    }
    if trust != TrustState::Pending {
        model
            .apply(Command::SetTrust { contact, trust })
            .expect("the trust is set");
    }
}

#[tokio::test(start_paused = true)]
async fn start_pause_resume_and_stop_give_their_states() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;

    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [listed(id, home(Starting)), pushed(home(Serving))]);
    agree(&mut app, &net, &[Serving]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Running]);
    assert_eq!(net.admitted(host), Some(Vec::new()));

    let (id, events) = app.ask(pause("1")).await;
    assert_eq!(events, [listed(id, home(Paused))]);
    agree(&mut app, &net, &[Paused]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Paused]);

    let (id, events) = app.ask(resume("1")).await;
    assert_eq!(events, [listed(id, home(Serving))]);
    agree(&mut app, &net, &[Serving]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Running]);

    let (id, events) = app.ask(stop("1")).await;
    assert_eq!(events, [listed(id, home(Stopping)), pushed(home(Stopped))]);
    agree(&mut app, &net, &[Stopped]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Stopped]);

    let started = Call::Start { host, paused: true };
    assert_eq!(
        net.calls(),
        [
            started,
            Call::Resume(host),
            Call::Pause(host),
            Call::Resume(host),
            Call::Stop(host),
            Call::Join(host),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn repeated_commands_start_and_stop_once() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    app.ask(start("1")).await;
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [listed(id, home(Serving))]);

    app.ask(pause("1")).await;
    // A repeated pause asks the host again, so that a failed withdraw is retried.
    let (id, events) = app.ask(pause("1")).await;
    assert_eq!(events, [listed(id, home(Paused))]);
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [listed(id, home(Paused))]);

    app.ask(stop("1")).await;
    let (id, events) = app.ask(stop("1")).await;
    assert_eq!(events, [listed(id, home(Stopped))]);
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [listed(id, home(Starting)), pushed(home(Serving))]);
    agree(&mut app, &net, &[Serving]).await;

    let started = Call::Start { host, paused: true };
    assert_eq!(
        net.calls(),
        [
            started,
            Call::Resume(host),
            Call::Pause(host),
            Call::Pause(host),
            Call::Stop(host),
            Call::Join(host),
            started,
            Call::Resume(host),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_down_or_unknown_address_takes_no_toggle() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    for (action, code) in [
        (pause("1"), ErrorCode::AddressBusy),
        (resume("1"), ErrorCode::AddressBusy),
        (start("7"), ErrorCode::UnknownAddress),
        (pause("7"), ErrorCode::UnknownAddress),
        (resume("x"), ErrorCode::UnknownAddress),
        (stop("7"), ErrorCode::UnknownAddress),
    ] {
        let (id, events) = app.ask(action).await;
        assert_eq!(events, [refused(id, code)]);
    }
    let (id, events) = app.ask(stop("1")).await;
    assert_eq!(events, [listed(id, home(Stopped))]);
    assert!(net.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_ninth_live_address_is_refused() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"; 9]).await;
    for number in 1..=8 {
        app.ask(start(&number.to_string())).await;
    }
    let (id, events) = app.ask(start("9")).await;
    assert_eq!(events, [refused(id, ErrorCode::LimitExceeded)]);
    let mut states = [Serving; 9];
    states[8] = Stopped;
    agree(&mut app, &net, &states).await;
    let started = |call: &&Call| matches!(call, Call::Start { .. });
    assert_eq!(net.calls().iter().filter(started).count(), 8);
    assert_eq!(wishes(&app.journal).await[8], RunState::Stopped);

    app.ask(stop("1")).await;
    app.ask(start("9")).await;
    states[0] = Stopped;
    states[8] = Serving;
    agree(&mut app, &net, &states).await;
}

#[tokio::test(start_paused = true)]
async fn more_accepted_keys_than_the_host_admits_refuse_the_start() {
    let net = GatedNet::with_capacity(2);
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(
        &keys,
        &[
            (1, "Home", RunState::Stopped),
            (2, "Work", RunState::Stopped),
        ],
    )
    .await;
    let three = [key(41, 1), key(41, 2), key(41, 3)];
    befriend(&mut model, 1, 1, &three, TrustState::Accepted);
    let mut two = [key(41, 4), key(41, 5)];
    befriend(&mut model, 2, 2, &two, TrustState::Accepted);
    befriend(&mut model, 2, 3, &[key(41, 6)], TrustState::Pending);
    save(&journal, &model);
    let hosts = keys_of(&model);
    let mut app = boot(&net, keys, journal);
    app.ask(Action::PageReady).await;

    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [refused(id, ErrorCode::LimitExceeded)]);
    assert!(net.calls().is_empty());

    app.ask(start("2")).await;
    agree(&mut app, &net, &[Stopped, Serving]).await;
    two.sort_unstable();
    assert_eq!(net.admitted(hosts[1]), Some(two.to_vec()));
}

#[tokio::test(start_paused = true)]
async fn a_saved_address_over_the_capacity_is_not_restarted() {
    let net = GatedNet::with_capacity(2);
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(&keys, &[(1, "Home", RunState::Running)]).await;
    let three = [key(42, 1), key(42, 2), key(42, 3)];
    befriend(&mut model, 1, 1, &three, TrustState::Accepted);
    save(&journal, &model);
    let mut app = boot(&net, keys, journal);
    settle().await;

    let (id, events) = app.ask(Action::PageReady).await;
    assert_eq!(events.len(), 3);
    assert_eq!(events[0], listed(id, home(Stopped)));
    assert_eq!(events[2], Event::push_error(ErrorCode::LimitExceeded));
    assert_eq!(wishes(&app.journal).await, [RunState::Stopped]);
    assert!(net.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn only_the_keys_of_accepted_contacts_are_admitted() {
    let net = GatedNet::default();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(&keys, &[(1, "Home", RunState::Stopped)]).await;
    befriend(
        &mut model,
        1,
        1,
        &[key(43, 1), key(43, 2)],
        TrustState::Accepted,
    );
    befriend(&mut model, 1, 2, &[key(43, 3)], TrustState::Accepted);
    befriend(&mut model, 1, 3, &[key(43, 4)], TrustState::Pending);
    befriend(&mut model, 1, 4, &[key(43, 5)], TrustState::Blocked);
    save(&journal, &model);
    let host = keys_of(&model)[0];
    let mut app = boot(&net, keys, journal);
    app.ask(Action::PageReady).await;
    app.ask(start("1")).await;

    let mut accepted = vec![key(43, 1), key(43, 2), key(43, 3)];
    accepted.sort_unstable();
    assert_eq!(net.admitted(host), Some(accepted));
}

#[tokio::test(start_paused = true)]
async fn a_start_that_failed_for_a_passing_reason_keeps_the_wish() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    net.inner.fail_start(host, || SdkError::Closed);

    let (id, events) = app.ask(start("1")).await;
    assert_eq!(
        events,
        [
            listed(id, home(Starting)),
            pushed(home(Waiting)),
            Event::push_error(ErrorCode::StartFailed),
        ]
    );
    agree(&mut app, &net, &[Waiting]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Running]);

    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [listed(id, home(Starting)), pushed(home(Serving))]);
}

#[tokio::test(start_paused = true)]
async fn a_failed_restart_is_reported_to_the_first_page() {
    let net = GatedNet::default();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let model = saved_addresses(&keys, &[(1, "Home", RunState::Running)]).await;
    save(&journal, &model);
    net.inner
        .fail_start(keys_of(&model)[0], || SdkError::Closed);
    let mut app = boot(&net, keys, journal);
    settle().await;

    let (id, events) = app.ask(Action::PageReady).await;
    assert_eq!(
        events,
        [
            listed(id, home(Waiting)),
            contacts_of("1", Vec::new()),
            Event::push_error(ErrorCode::StartFailed),
        ]
    );
    assert_eq!(wishes(&app.journal).await, [RunState::Running]);
}

#[tokio::test(start_paused = true)]
async fn a_key_that_cannot_be_loaded_fails_the_start() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let label = saved(&app.journal).await.addresses[0].key_label.clone();
    app.keys
        .memory
        .delete(&label)
        .await
        .expect("the key is gone");

    let (id, events) = app.ask(start("1")).await;
    assert_eq!(
        events,
        [
            listed(id, home(Starting)),
            pushed(home(Stopped)),
            Event::push_error(ErrorCode::Internal),
        ]
    );
    agree(&mut app, &net, &[Stopped]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Stopped]);
    assert!(net.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_host_that_ends_by_itself_is_joined_reported_and_waits() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    let ended = [
        pushed(home(Stopping)),
        pushed(home(Waiting)),
        Event::push_error(ErrorCode::Internal),
    ];

    app.ask(start("1")).await;
    net.inner.drive(host, ServingState::Stopped);
    assert_eq!(app.quiet().await, ended);
    agree(&mut app, &net, &[Waiting]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Running]);
    assert_eq!(net.calls().last(), Some(&Call::Join(host)));

    // The same with a pause that never answers.
    app.ask(start("1")).await;
    net.toggles.shut();
    app.ask(pause("1")).await;
    net.inner.drive(host, ServingState::Stopped);
    assert_eq!(app.quiet().await, ended);
    agree(&mut app, &net, &[Waiting]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Paused]);
}

#[tokio::test(start_paused = true)]
async fn a_toggle_in_flight_refuses_another_and_stalls_nothing() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    app.ask(start("1")).await;
    net.toggles.shut();
    let (id, events) = app.ask(pause("1")).await;
    assert_eq!(events, [listed(id, home(Paused))]);
    for action in [pause("1"), resume("1")] {
        let (id, events) = app.ask(action).await;
        assert_eq!(events, [refused(id, ErrorCode::AddressBusy)]);
    }

    app.ask(create("Work")).await;
    // The resume that opens a new host waits at the same gate.
    app.ask(start("2")).await;
    let (id, events) = app.ask(stop("1")).await;
    let both = |first, second| vec![at("1", "Home", first), at("2", "Work", second)];
    assert_eq!(
        events,
        [
            listed(id, both(Stopping, Starting)),
            pushed(both(Stopped, Starting)),
        ]
    );
    net.toggles.open();
    assert_eq!(app.quiet().await, [pushed(both(Stopped, Serving))]);
    agree(&mut app, &net, &[Stopped, Serving]).await;
    assert_eq!(
        wishes(&app.journal).await,
        [RunState::Stopped, RunState::Running]
    );
    assert!(net.calls().contains(&Call::Join(host)));
}

#[tokio::test(start_paused = true)]
async fn a_failed_toggle_or_join_is_reported() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    app.ask(start("1")).await;
    net.broken.store(true, SeqCst);
    let busy = Event::push_error(ErrorCode::AddressBusy);

    let (id, events) = app.ask(pause("1")).await;
    // The host never paused, and the page says so.
    let refused_pause = [
        listed(id, home(Paused)),
        pushed(home(Serving)),
        busy.clone(),
    ];
    assert_eq!(events, refused_pause);
    // The failed call is over, so the next one is taken.
    let (id, events) = app.ask(resume("1")).await;
    assert_eq!(events, [listed(id, home(Serving)), busy.clone()]);
    let (id, events) = app.ask(stop("1")).await;
    assert_eq!(
        events,
        [
            listed(id, home(Stopping)),
            pushed(home(Stopped)),
            Event::push_error(ErrorCode::Internal),
        ]
    );
    // The resume that opens a new host fails the same way.
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(
        events,
        [listed(id, home(Starting)), pushed(home(Paused)), busy]
    );
}

#[tokio::test(start_paused = true)]
async fn a_call_that_panics_frees_its_address() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let lost = Event::push_error(ErrorCode::Internal);

    net.panics.store(true, SeqCst);
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(
        events,
        [
            listed(id, home(Starting)),
            pushed(home(Waiting)),
            lost.clone(),
        ]
    );
    net.panics.store(false, SeqCst);
    app.ask(start("1")).await;

    net.panics.store(true, SeqCst);
    let (id, events) = app.ask(pause("1")).await;
    assert_eq!(
        events,
        [
            listed(id, home(Paused)),
            pushed(home(Serving)),
            lost.clone()
        ]
    );
    let (id, events) = app.ask(stop("1")).await;
    assert_eq!(
        events,
        [listed(id, home(Stopping)), pushed(home(Stopped)), lost]
    );
    net.panics.store(false, SeqCst);
    app.ask(start("1")).await;
    agree(&mut app, &net, &[Serving]).await;
}

#[tokio::test(start_paused = true)]
async fn a_start_waits_until_the_wish_is_saved() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    app.journal.held.store(true, SeqCst);
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [listed(id, home(Starting))]);
    assert!(net.calls().is_empty());
    app.journal.release();
    assert_eq!(app.quiet().await, [pushed(home(Serving))]);

    app.ask(stop("1")).await;
    app.journal.lose();
    assert_eq!(app.quiet().await, [Event::push_error(ErrorCode::NotSaved)]);
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [refused(id, ErrorCode::NotSaved)]);
}

#[tokio::test(start_paused = true)]
async fn what_runs_without_a_journal_is_answered_and_told_not_to_be_saved() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    app.ask(start("1")).await;
    app.journal.lose();
    app.quiet().await;
    let language = Action::LanguageSet {
        language: Language::He,
    };
    let mapping = Action::RouterMappingSet { enabled: true };
    // A page that is loaded again is told as well.
    for action in [
        pause("1"),
        resume("1"),
        stop("1"),
        mapping,
        language,
        Action::PageReady,
    ] {
        let name = format!("{action:?}");
        let (id, events) = app.ask(action).await;
        let answer = events
            .iter()
            .find(|event| event.request_id.as_ref() == Some(&id));
        let refused = matches!(
            answer.map(|event| &event.body),
            None | Some(EventBody::Error(_))
        );
        assert!(!refused, "{name}: {events:?}");
        let told = events.contains(&Event::push_error(ErrorCode::NotSaved));
        assert!(told, "{name}: {events:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_reload_restarts_what_was_left_running_or_paused() {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let model = saved_addresses(
        &keys,
        &[
            (1, "Home", RunState::Running),
            (2, "Work", RunState::Paused),
            (3, "Lab", RunState::Stopped),
        ],
    )
    .await;
    save(&journal, &model);
    let hosts = keys_of(&model);
    let left = [RunState::Running, RunState::Paused, RunState::Stopped];

    // Twice: a shutdown forgets nothing.
    for _ in 0..2 {
        let net = GatedNet::default();
        let mut app = boot(&net, Arc::clone(&keys), Arc::clone(&journal));
        settle().await;
        agree(&mut app, &net, &[Serving, Paused, Stopped]).await;
        let calls = net.calls();
        assert_eq!(calls.len(), 3);
        for &host in &hosts[..2] {
            assert!(calls.contains(&Call::Start { host, paused: true }));
        }
        assert!(calls.contains(&Call::Resume(hosts[0])));

        within(app.handle.shutdown()).await;
        for &host in &hosts {
            assert_eq!(net.host(host), None);
        }
        for &host in &hosts[..2] {
            assert!(net.calls().contains(&Call::Join(host)));
        }
        assert_eq!(wishes(&journal).await, left);
    }

    let net = GatedNet::default();
    let mut app = boot(&net, keys, journal);
    app.ask(Action::PageReady).await;
    app.ask(resume("2")).await;
    agree(&mut app, &net, &[Serving, Serving, Stopped]).await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_does_not_wait_for_a_toggle() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    app.ask(start("1")).await;
    net.toggles.shut();
    app.ask(pause("1")).await;

    let App {
        handle, journal, ..
    } = app;
    within(handle.shutdown()).await;

    let started = Call::Start { host, paused: true };
    assert_eq!(
        net.calls(),
        [
            started,
            Call::Resume(host),
            Call::Stop(host),
            Call::Join(host),
        ]
    );
    assert_eq!(net.host(host), None);
    assert_eq!(wishes(&journal).await, [RunState::Paused]);
}
