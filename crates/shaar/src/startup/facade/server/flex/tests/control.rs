//! Server control lifecycle: states, status watch, bounded events and stop
//! requests over the Direct and composed loopback fixtures.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::identity::{Identity, PeerKey};

use tokio::net::UdpSocket;
use tokio::sync::broadcast::error::TryRecvError;
use tokio::sync::{broadcast, watch};
use tokio::time::timeout;

use super::super::control::{ControlCell, EVENT_CAPACITY};
use crate::network::Allowlist;
use crate::startup::facade::RunningServer;
use crate::startup::facade::tests::composed::local_transit_listener_seed;
use crate::startup::facade::tests::composed::messenger::{
    Probe, start_composed_peer, transit_seed,
};
use crate::startup::facade::tests::direct::{WAIT, loopback, server_builder};
use crate::startup::role::server::dispatch::AdmissionGate;
use crate::{ControlError, ServerControl, ServerEvent, ServingState};

/// Starts one Direct Server with a never-dialed loopback target.
async fn start_direct() -> RunningServer {
    timeout(
        WAIT,
        server_builder()
            .forward_to("127.0.0.1:9".parse().expect("a loopback target"))
            .build()
            .expect("the test Server builds")
            .start(),
    )
    .await
    .expect("the direct Server starts in time")
    .expect("the direct Server starts")
}

/// Waits until the watch reads `expected`; bounded only to fail a hang.
async fn wait_state(status: &mut watch::Receiver<ServingState>, expected: ServingState) {
    timeout(WAIT, async {
        loop {
            let current = *status.borrow_and_update();
            if current == expected {
                return;
            }
            status
                .changed()
                .await
                .expect("the control cell stays alive");
        }
    })
    .await
    .expect("the state arrives in time");
}

/// Receives one event; a lagged or closed stream fails the test.
async fn next_event(events: &mut broadcast::Receiver<ServerEvent>) -> ServerEvent {
    timeout(WAIT, events.recv())
        .await
        .expect("the event arrives in time")
        .expect("the event stream stays open")
}

fn assert_control_traits<T: Clone + Send + Sync + 'static>() {}

fn assert_value_traits<T: Copy + Clone + PartialEq + Eq + std::fmt::Debug>() {}

/// A read right after a stop request may already see `Stopped`: the role
/// thread can finish an idle Server's whole teardown before the reader runs, so
/// the exact order is proved by the events, not by this synchronous read.
fn at_or_after_stopping(state: ServingState) -> bool {
    matches!(state, ServingState::Stopping | ServingState::Stopped)
}

#[test]
fn the_control_types_are_small_cloneable_values() {
    assert_control_traits::<ServerControl>();
    assert_value_traits::<ServingState>();
    assert_value_traits::<ServerEvent>();
}

#[test]
fn the_control_cell_follows_the_pause_resume_and_stop_table() {
    // Starting: pause and resume are refused before ready.
    let cell = ControlCell::new(AdmissionGate::new(), Allowlist::default());
    assert_eq!(cell.state(), ServingState::Starting);
    let mut events = cell.events();
    assert_eq!(
        cell.pause(),
        Err(ControlError::State(ServingState::Starting))
    );
    assert_eq!(
        cell.resume(),
        Err(ControlError::State(ServingState::Starting))
    );
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    // Ready: Starting -> Serving with one event and an open gate.
    cell.serving();
    assert_eq!(cell.state(), ServingState::Serving);
    assert!(cell.admission_open());
    assert_eq!(
        events.try_recv().expect("the Serving event"),
        ServerEvent::State(ServingState::Serving)
    );
    // Resume while Serving changes nothing and publishes nothing.
    assert_eq!(cell.resume(), Ok(()));
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    // Serving -> Paused closes the gate and publishes State(Paused); a
    // repeated pause is Ok, keeps the gate closed and publishes nothing.
    assert_eq!(cell.pause(), Ok(()));
    assert_eq!(cell.state(), ServingState::Paused);
    assert!(!cell.admission_open());
    assert_eq!(
        events.try_recv().expect("the Paused event"),
        ServerEvent::State(ServingState::Paused)
    );
    assert_eq!(cell.pause(), Ok(()));
    assert_eq!(cell.state(), ServingState::Paused);
    assert!(!cell.admission_open());
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    // Paused -> Serving opens the gate and publishes State(Serving).
    assert_eq!(cell.resume(), Ok(()));
    assert_eq!(cell.state(), ServingState::Serving);
    assert!(cell.admission_open());
    assert_eq!(
        events.try_recv().expect("the Serving event"),
        ServerEvent::State(ServingState::Serving)
    );
    assert_eq!(cell.resume(), Ok(()));
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    // Stop from Serving publishes Stopping; pause and resume are Closed and
    // emit nothing; the role end publishes Stopped once, then Closed stays.
    cell.request_stop();
    assert_eq!(cell.state(), ServingState::Stopping);
    assert_eq!(
        events.try_recv().expect("the Stopping event"),
        ServerEvent::State(ServingState::Stopping)
    );
    assert_eq!(cell.pause(), Err(ControlError::Closed));
    assert_eq!(cell.resume(), Err(ControlError::Closed));
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    cell.stopped();
    assert_eq!(cell.state(), ServingState::Stopped);
    assert_eq!(
        events.try_recv().expect("the Stopped event"),
        ServerEvent::State(ServingState::Stopped)
    );
    cell.stopped();
    cell.request_stop();
    assert_eq!(cell.pause(), Err(ControlError::Closed));
    assert_eq!(cell.resume(), Err(ControlError::Closed));
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    // A start-paused cell is born in Paused with a closed gate and no event;
    // ready does not move it, and a stop from Paused gives Stopping, Stopped.
    let paused = ControlCell::paused(AdmissionGate::closed(), Allowlist::default());
    assert_eq!(paused.state(), ServingState::Paused);
    assert!(!paused.admission_open());
    let mut paused_events = paused.events();
    assert!(matches!(paused_events.try_recv(), Err(TryRecvError::Empty)));
    paused.serving();
    assert_eq!(paused.state(), ServingState::Paused);
    assert!(matches!(paused_events.try_recv(), Err(TryRecvError::Empty)));
    paused.request_stop();
    assert_eq!(paused.state(), ServingState::Stopping);
    assert_eq!(
        paused_events.try_recv().expect("the Stopping event"),
        ServerEvent::State(ServingState::Stopping)
    );
    paused.stopped();
    assert_eq!(paused.state(), ServingState::Stopped);
    assert_eq!(
        paused_events.try_recv().expect("the Stopped event"),
        ServerEvent::State(ServingState::Stopped)
    );
    assert!(matches!(paused_events.try_recv(), Err(TryRecvError::Empty)));
    // A role that ends by itself while paused publishes only State(Stopped).
    let ended = ControlCell::paused(AdmissionGate::closed(), Allowlist::default());
    let mut ended_events = ended.events();
    ended.pause().expect("a repeated pause is Ok");
    ended.stopped();
    assert_eq!(ended.state(), ServingState::Stopped);
    assert_eq!(
        ended_events.try_recv().expect("the Stopped event"),
        ServerEvent::State(ServingState::Stopped)
    );
    assert!(matches!(ended_events.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn a_call_of_pause_holds_the_cell_until_a_resume() {
    let refused = Err(ControlError::State(ServingState::Paused));
    // Born paused: only started so, and not held.
    let cell = ControlCell::paused(AdmissionGate::closed(), Allowlist::default());
    assert!(!cell.held());
    assert_eq!(cell.resume_unheld(), Ok(()));
    assert_eq!(cell.state(), ServingState::Serving);
    // A pause from Serving holds.
    assert_eq!(cell.pause(), Ok(()));
    assert_eq!(cell.resume_unheld(), refused);
    assert_eq!(cell.state(), ServingState::Paused);
    assert!(!cell.admission_open());
    assert_eq!(cell.resume(), Ok(()));
    assert!(!cell.held());
    assert!(cell.admission_open());
    // So does a pause of a Server that is paused already.
    let born = ControlCell::paused(AdmissionGate::closed(), Allowlist::default());
    let mut events = born.events();
    assert_eq!(born.pause(), Ok(()));
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    assert_eq!(born.resume_unheld(), refused);
    assert!(!born.admission_open());
    assert_eq!(born.resume(), Ok(()));
    assert!(!born.held());
    born.request_stop();
    assert_eq!(born.resume_unheld(), Err(ControlError::Closed));
}

#[test]
fn the_event_stream_is_bounded_and_reports_lag() {
    let cell = ControlCell::new(AdmissionGate::new(), Allowlist::default());
    let mut events = cell.events();
    // One more event than the channel holds: the oldest is dropped for this
    // receiver, which reports the exact skip count and continues with the
    // retained events; `state()` stays authoritative throughout.
    for _ in 0..EVENT_CAPACITY + 1 {
        cell.publish_for_test(ServerEvent::State(ServingState::Serving));
    }
    assert!(matches!(
        events.try_recv(),
        Err(TryRecvError::Lagged(skipped)) if skipped == 1
    ));
    for _ in 0..EVENT_CAPACITY {
        assert!(matches!(
            events.try_recv(),
            Ok(ServerEvent::State(ServingState::Serving))
        ));
    }
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test]
async fn a_started_direct_server_reports_serving_and_keeps_its_local_addr() {
    let mut server = start_direct().await;
    let local = server
        .local_addr()
        .expect("a started Server has an address");
    let control = server.control();
    assert_eq!(control.state(), ServingState::Serving);
    let status = control.status();
    assert_eq!(*status.borrow(), ServingState::Serving);
    assert_eq!(server.local_addr(), Some(local));
    server.request_stop();
    timeout(WAIT, server.wait())
        .await
        .expect("the Server ends in time")
        .expect("the Server ends cleanly");
}

#[tokio::test]
async fn request_stop_on_the_running_server_publishes_stopping_then_stopped() {
    let mut server = start_direct().await;
    let control = server.control();
    let mut status = control.status();
    let mut events = control.events();
    assert_eq!(control.state(), ServingState::Serving);
    assert_eq!(*status.borrow_and_update(), ServingState::Serving);
    // The `Serving` event was published when the role announced ready, before
    // this receiver subscribed; a broadcast receiver starts at the current
    // tail, so only the later transitions arrive on `events`, while the watch
    // is the authoritative record of `Serving`.
    server.request_stop();
    assert!(at_or_after_stopping(control.state()));
    assert!(at_or_after_stopping(*status.borrow_and_update()));
    wait_state(&mut status, ServingState::Stopped).await;
    timeout(WAIT, server.wait())
        .await
        .expect("the Server ends in time")
        .expect("the Server ends cleanly");
    assert_eq!(control.state(), ServingState::Stopped);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopping)
    );
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopped)
    );
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test]
async fn request_stop_through_a_clone_stops_the_server_once() {
    let mut server = start_direct().await;
    let control = server.control();
    let clone = control.clone();
    let mut events = control.events();
    clone.request_stop();
    assert!(at_or_after_stopping(control.state()));
    // Repeating the request on any clone changes nothing and publishes no
    // repeated event.
    clone.request_stop();
    control.request_stop();
    timeout(WAIT, server.wait())
        .await
        .expect("the Server ends in time")
        .expect("the Server ends cleanly");
    assert_eq!(control.state(), ServingState::Stopped);
    assert_eq!(clone.state(), ServingState::Stopped);
    // A request after `Stopped` changes nothing either.
    clone.request_stop();
    assert_eq!(control.state(), ServingState::Stopped);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopping)
    );
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopped)
    );
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test]
async fn shutdown_ends_in_stopped_for_a_retained_control_clone() {
    let server = start_direct().await;
    let control = server.control();
    let mut events = control.events();
    assert_eq!(control.state(), ServingState::Serving);
    timeout(WAIT, server.shutdown())
        .await
        .expect("the Server shuts down in time")
        .expect("the Server shuts down cleanly");
    assert_eq!(control.state(), ServingState::Stopped);
    // A new status receiver sees the current value at once.
    assert_eq!(*control.status().borrow(), ServingState::Stopped);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopping)
    );
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopped)
    );
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test]
async fn a_role_that_ends_without_a_stop_request_reaches_stopped_directly() {
    let server = start_direct().await;
    let control = server.control();
    let mut events = control.events();
    let mut status = control.status();
    assert_eq!(control.state(), ServingState::Serving);
    // Dropping the handle is the existing best-effort stop of `Running::drop`;
    // no `request_stop` or `shutdown` is called, so the cell moves from
    // `Serving` straight to `Stopped` and never publishes `Stopping`.
    drop(server);
    wait_state(&mut status, ServingState::Stopped).await;
    assert_eq!(control.state(), ServingState::Stopped);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopped)
    );
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test]
async fn a_control_clone_moved_to_another_task_reads_and_stops_the_server() {
    let mut server = start_direct().await;
    let control = server.control();
    let mut events = control.events();
    let moved = control.clone();
    let task = tokio::spawn(async move {
        let before = moved.state();
        moved.request_stop();
        before
    });
    let before = timeout(WAIT, task)
        .await
        .expect("the spawned task finishes in time")
        .expect("the spawned task does not panic");
    assert_eq!(before, ServingState::Serving);
    timeout(WAIT, server.wait())
        .await
        .expect("the Server ends in time")
        .expect("the Server ends cleanly");
    assert_eq!(control.state(), ServingState::Stopped);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopping)
    );
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopped)
    );
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test]
async fn a_composed_peer_control_reports_the_same_lifecycle() {
    const TAG: u8 = 0x70;
    let bootstrap = UdpSocket::bind(loopback()).await.expect("bootstrap binds");
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().expect("bootstrap") else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(transit_seed(TAG)).await;
    let (probe, _signal) = Probe::new(None);
    let mut peer =
        start_composed_peer(TAG, Vec::new(), probe, bootstrap_address, transit_port).await;
    let control = peer.server_control();
    let mut status = control.status();
    let mut events = control.events();
    assert_eq!(control.state(), ServingState::Serving);
    assert_eq!(*status.borrow(), ServingState::Serving);
    peer.request_stop();
    assert!(at_or_after_stopping(control.state()));
    wait_state(&mut status, ServingState::Stopped).await;
    assert_eq!(control.state(), ServingState::Stopped);
    assert_eq!(peer.server_control().state(), ServingState::Stopped);
    // An unacknowledged publication can fail during shutdown. Only this
    // lifecycle assertion filters publication events; lag still fails the test.
    let mut states = Vec::new();
    loop {
        match events.try_recv() {
            Ok(ServerEvent::State(state)) => states.push(state),
            Ok(ServerEvent::Publication(_)) => {}
            Err(TryRecvError::Empty) => break,
            Err(error) => panic!("lost lifecycle events: {error}"),
        }
    }
    assert_eq!(states, [ServingState::Stopping, ServingState::Stopped]);
    timeout(WAIT, peer.wait())
        .await
        .expect("the Peer joins in time")
        .expect("the Peer joins cleanly");
    assert_eq!(control.state(), ServingState::Stopped);
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

/// One peer key from a fixed seed, distinct per byte.
fn observer_key(byte: u8) -> PeerKey {
    PeerKey::of(&Identity::from_seed([byte; 32]))
}

#[test]
fn repeated_refusal_observer_installation_reads_the_one_live_table_log() {
    let (listed, unlisted) = (observer_key(1), observer_key(2));
    let table = Allowlist::new(&[listed]).expect("the live table builds");
    let control = ServerControl::from_cell(Arc::new(ControlCell::new(
        AdmissionGate::new(),
        table.clone(),
    )));
    assert!(table.contains(&listed) && !table.contains(&unlisted));
    let first = control.refusal_observer();
    table.record_unlisted(unlisted);
    let again = control.refusal_observer();
    // The record taken before the reinstall is drained via the second
    // receiver; the first sees the same log, already drained.
    assert_eq!(again.take().len(), 1);
    assert!(first.take().is_empty());
    // Vice versa: the same key denied again coalesces into one queued record
    // that the first receiver drains and the second does not see twice.
    table.record_unlisted(unlisted);
    table.record_unlisted(unlisted);
    assert_eq!(first.take().len(), 1);
    assert!(again.take().is_empty());
}
