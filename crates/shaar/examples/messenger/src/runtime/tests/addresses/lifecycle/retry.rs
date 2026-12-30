//! An address that is down for a passing reason is tried again by itself.

use std::sync::Arc;
use std::time::Duration;

use shaar::network::NetworkError;
use shaar::startup::StartupError;
use shaar::{PeerKey, SdkError, ServingState};
use tokio::time::{Instant, sleep};

use super::super::super::scripted::Call;
use super::super::super::{App, TestJournal, TestKeys, settle, within};
use super::super::{listed, remove, save, saved_addresses};
use super::gated::{GatedNet, boot};
use super::{agree, first_host, home, keys_of, pause, pushed, start, stop, wishes, with_addresses};
use crate::bridge::{Action, AddressState, ErrorCode, Event};
use crate::core::proto::{RETRY_FIRST, RETRY_MAX};
use crate::core::state::RunState;

use AddressState::{Paused, Serving, Starting, Stopped, Waiting};

fn offline() -> SdkError {
    SdkError::Startup(StartupError::BootstrapUnresolved)
}

fn starts(net: &GatedNet) -> usize {
    let calls = net.calls();
    let started = calls
        .iter()
        .filter(|call| matches!(call, Call::Start { .. }));
    started.count()
}

/// Home with a start that has just failed for a passing reason.
async fn waiting(net: &GatedNet) -> (App, PeerKey) {
    let mut app = with_addresses(net, &["Home"]).await;
    let host = first_host(&app).await;
    net.inner.fail_start(host, offline);
    app.ask(start("1")).await;
    (app, host)
}

#[tokio::test(start_paused = true)]
async fn a_passing_failure_is_tried_again_after_the_pause_and_succeeds() {
    let net = GatedNet::default();
    let (mut app, _) = waiting(&net).await;
    agree(&mut app, &net, &[Waiting]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Running]);

    sleep(RETRY_FIRST - Duration::from_secs(5)).await;
    assert_eq!(starts(&net), 1, "not before the pause is over");
    sleep(Duration::from_secs(5)).await;
    app.quiet().await;
    assert_eq!(starts(&net), 2);
    agree(&mut app, &net, &[Serving]).await;
}

#[tokio::test(start_paused = true)]
async fn the_pause_grows_to_its_bound_and_the_error_is_told_once() {
    let net = GatedNet::default();
    let (mut app, host) = waiting(&net).await;
    let mut last = Instant::now();
    let mut gaps = Vec::new();
    for tried in 2..=8 {
        net.inner.fail_start(host, offline);
        within_pauses(&net, tried).await;
        gaps.push(last.elapsed());
        last = Instant::now();
        let events = app.quiet().await;
        let told = Event::push_error(ErrorCode::StartFailed);
        assert!(!events.contains(&told), "{events:?}");
    }
    let expected = [30, 60, 120, 240, 480, 600, 600].map(Duration::from_secs);
    // The first gap began while the start command was answered.
    let slack = Duration::from_secs(3);
    for (gap, pause) in gaps.iter().zip(expected) {
        assert!(*gap + slack >= pause && *gap <= pause + slack, "{gaps:?}");
    }
    assert_eq!(expected[6], RETRY_MAX);
}

/// Lets the time run until the start number `tried` is made.
async fn within_pauses(net: &GatedNet, tried: usize) {
    let limit = Instant::now() + RETRY_MAX + RETRY_FIRST;
    while starts(net) < tried {
        assert!(Instant::now() < limit, "no try number {tried}");
        sleep(Duration::from_secs(1)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_stop_during_the_wait_ends_the_tries() {
    let net = GatedNet::default();
    let (mut app, _) = waiting(&net).await;
    let (id, events) = app.ask(stop("1")).await;
    assert_eq!(events, [listed(id, home(Stopped))]);
    assert_eq!(wishes(&app.journal).await, [RunState::Stopped]);
    sleep(RETRY_MAX).await;
    assert_eq!(starts(&net), 1);
    agree(&mut app, &net, &[Stopped]).await;
}

#[tokio::test(start_paused = true)]
async fn a_start_by_the_user_tries_at_once_and_tells_its_failure() {
    let net = GatedNet::default();
    let (mut app, host) = waiting(&net).await;
    net.inner.fail_start(host, offline);
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(
        events,
        [
            listed(id, home(Starting)),
            pushed(home(Waiting)),
            Event::push_error(ErrorCode::StartFailed),
        ]
    );
    assert_eq!(starts(&net), 2);
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [listed(id, home(Starting)), pushed(home(Serving))]);
    sleep(RETRY_MAX).await;
    assert_eq!(starts(&net), 3, "the old wait is gone");
}

#[tokio::test(start_paused = true)]
async fn a_waiting_address_can_be_removed() {
    let net = GatedNet::default();
    let (mut app, _) = waiting(&net).await;
    let (id, events) = app.ask(remove("1")).await;
    assert_eq!(events, [listed(id, Vec::new())]);
    sleep(RETRY_MAX).await;
    assert_eq!(starts(&net), 1);
}

#[tokio::test(start_paused = true)]
async fn a_waiting_address_takes_no_toggle() {
    let net = GatedNet::default();
    let (mut app, _) = waiting(&net).await;
    let (_, events) = app.ask(pause("1")).await;
    assert_eq!(events.len(), 1);
    agree(&mut app, &net, &[Waiting]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Running]);
}

#[tokio::test(start_paused = true)]
async fn shutdown_and_a_new_run_keep_the_wish_and_a_paused_one_comes_back_paused() {
    let net = GatedNet::default();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let model = saved_addresses(&keys, &[(1, "Home", RunState::Paused)]).await;
    save(&journal, &model);
    let host = keys_of(&model)[0];
    net.inner.fail_start(host, offline);
    let app = boot(&net, Arc::clone(&keys), Arc::clone(&journal));
    settle().await;
    within(app.handle.shutdown()).await;
    assert_eq!(wishes(&journal).await, [RunState::Paused]);
    assert_eq!(starts(&net), 1);

    net.inner.fail_start(host, offline);
    let mut app = boot(&net, keys, journal);
    settle().await;
    app.ask(Action::PageReady).await;
    agree(&mut app, &net, &[Waiting]).await;
    sleep(RETRY_FIRST).await;
    app.quiet().await;
    agree(&mut app, &net, &[Paused]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Paused]);
}

#[tokio::test(start_paused = true)]
async fn a_lasting_failure_stops_the_address() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    net.inner
        .fail_start(host, || SdkError::Network(NetworkError::AllowlistTooLarge));
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(
        events,
        [
            listed(id, home(Starting)),
            pushed(home(Stopped)),
            Event::push_error(ErrorCode::LimitExceeded),
        ]
    );
    assert_eq!(wishes(&app.journal).await, [RunState::Stopped]);
    sleep(RETRY_MAX).await;
    assert_eq!(starts(&net), 1);
}

#[tokio::test(start_paused = true)]
async fn service_required_stops_the_address_without_retrying() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    net.inner
        .fail_start(host, || SdkError::Startup(StartupError::ServiceRequired));
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(
        events,
        [
            listed(id, home(Starting)),
            pushed(home(Stopped)),
            Event::push_error(ErrorCode::StartFailed),
        ]
    );
    assert_eq!(wishes(&app.journal).await, [RunState::Stopped]);
    assert_eq!(starts(&net), 1);
}

#[tokio::test(start_paused = true)]
async fn permanent_bootstrap_dns_failures_stop_the_address_without_retrying() {
    let cases: [(shaar::startup::BootstrapDnsFailure, fn() -> SdkError); 3] = [
        (shaar::startup::BootstrapDnsFailure::Closed, || {
            SdkError::Startup(StartupError::BootstrapDns(
                shaar::startup::BootstrapDnsFailure::Closed,
            ))
        }),
        (shaar::startup::BootstrapDnsFailure::InvalidCatalog, || {
            SdkError::Startup(StartupError::BootstrapDns(
                shaar::startup::BootstrapDnsFailure::InvalidCatalog,
            ))
        }),
        (shaar::startup::BootstrapDnsFailure::InvalidName, || {
            SdkError::Startup(StartupError::BootstrapDns(
                shaar::startup::BootstrapDnsFailure::InvalidName,
            ))
        }),
    ];
    for (failure, error) in cases {
        let net = GatedNet::default();
        let mut app = with_addresses(&net, &["Home"]).await;
        let host = first_host(&app).await;
        net.inner.fail_start(host, error);
        let (id, events) = app.ask(start("1")).await;
        assert_eq!(
            events,
            [
                listed(id, home(Starting)),
                pushed(home(Stopped)),
                Event::push_error(ErrorCode::StartFailed),
            ]
        );
        assert_eq!(wishes(&app.journal).await, [RunState::Stopped]);
        assert_eq!(starts(&net), 1, "{failure}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_host_that_keeps_ending_comes_back_after_a_growing_pause() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    app.ask(start("1")).await;
    let lost = Event::push_error(ErrorCode::Internal);

    net.inner.drive(host, ServingState::Stopped);
    assert!(app.quiet().await.contains(&lost));
    sleep(RETRY_FIRST).await;
    app.quiet().await;
    agree(&mut app, &net, &[Serving]).await;

    // It ends again soon: the run of failures goes on.
    net.inner.drive(host, ServingState::Stopped);
    assert!(!app.quiet().await.contains(&lost), "told once");
    sleep(RETRY_FIRST).await;
    assert_eq!(starts(&net), 2, "the second pause is longer");
    sleep(RETRY_FIRST).await;
    app.quiet().await;
    agree(&mut app, &net, &[Serving]).await;

    // Up for the longest pause, so the next end begins a new run.
    sleep(RETRY_MAX).await;
    net.inner.drive(host, ServingState::Stopped);
    assert!(app.quiet().await.contains(&lost));
    sleep(RETRY_FIRST).await;
    app.quiet().await;
    agree(&mut app, &net, &[Serving]).await;
}
