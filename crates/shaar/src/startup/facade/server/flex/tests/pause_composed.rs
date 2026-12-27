//! Pause, resume and start-paused tests over the composed fake-DHT fixture.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use tokio::sync::broadcast;
use tokio::time::timeout;

use crate::identity::PeerKey;
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::native_discovery::runtime::publisher::PublicationStatus;
use crate::startup::facade::RunningServer;
use crate::startup::facade::tests::composed::local_transit_listener_seed;
use crate::startup::facade::tests::direct::WAIT;
use crate::startup::resources::{Maintenance, PublicationControl};
use crate::{ControlError, PublicationFailure, ServerEvent, ServingState};

use super::pause_fixture::{
    QUIET, assert_native_refused, at_or_after_stopping, clean_shutdown, composed_identity,
    composed_key, composed_server, decode_record, next_event, pause_transit_seed,
    start_composed_recording, wait_publication, wait_state,
};

#[tokio::test]
async fn composed_pause_withdraws_and_resume_republishes_a_newer_record() {
    let mut bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(pause_transit_seed(0x01)).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let builder = composed_server(
        composed_identity(0x01),
        &[composed_key(0x02)],
        bootstrap_address,
        transit_port,
        calls,
    );
    let (server, first_addresses, first_sequence) =
        start_composed_recording(builder, &mut bootstrap).await;
    let resources = server
        .resources()
        .expect("the composed Server retains its resources")
        .clone();
    let control = server.control();
    let mut status = control.status();
    let mut events = control.events();
    assert_eq!(control.state(), ServingState::Serving);
    assert_eq!(*status.borrow_and_update(), ServingState::Serving);
    let published = wait_publication(&resources, |status| {
        matches!(status, PublicationStatus::Published { .. })
    })
    .await;
    let generation = published.generation();
    timeout(WAIT, control.pause())
        .await
        .expect("pause resolves in time")
        .expect("pause resolves after the withdraw");
    assert_eq!(control.state(), ServingState::Paused);
    assert_eq!(*status.borrow_and_update(), ServingState::Paused);
    let unavailable = wait_publication(&resources, |status| {
        matches!(status, PublicationStatus::Unavailable { .. })
    })
    .await;
    assert_eq!(unavailable.generation(), generation + 1);
    bootstrap.assert_no_put_for(QUIET).await;
    let resumed = timeout(WAIT, control.resume());
    let capture = async {
        let (source, transaction, signed, _item) = timeout(WAIT, bootstrap.capture_put_record())
            .await
            .expect("the resumed PUT arrives in time");
        bootstrap.acknowledge(source, &transaction).await;
        decode_record(&signed)
    };
    let (resumed, (addresses, second_sequence)) = tokio::join!(resumed, capture);
    resumed
        .expect("resume resolves in time")
        .expect("resume resolves with the publish result");
    assert_eq!(
        addresses, first_addresses,
        "resume publishes the current list"
    );
    assert!(
        second_sequence > first_sequence,
        "resume signs a strictly newer sequence: {second_sequence} <= {first_sequence}"
    );
    assert_eq!(control.state(), ServingState::Serving);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Paused)
    );
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Serving)
    );
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::Publication(crate::PublicationOutcome::Published)
    );
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    clean_shutdown(server).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn start_paused_composed_server_publishes_nothing_without_resume() {
    let mut bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(pause_transit_seed(0x11)).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let server_identity = composed_identity(0x11);
    let builder = composed_server(
        server_identity.clone(),
        &[composed_key(0x12)],
        bootstrap_address,
        transit_port,
        calls,
    )
    .start_paused();
    let mut server = timeout(
        WAIT,
        builder.build().expect("the test Server builds").start(),
    )
    .await
    .expect("the start-paused composed Server starts in time")
    .expect("the start-paused composed Server starts");
    let control = server.control();
    let mut status = control.status();
    let mut events = control.events();
    assert_eq!(control.state(), ServingState::Paused);
    assert_eq!(*status.borrow_and_update(), ServingState::Paused);
    assert!(server.local_addr().is_some(), "start-paused still binds");
    assert_eq!(server.key(), PeerKey::of(&server_identity));
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    bootstrap.assert_no_put_for(QUIET).await;
    server.request_stop();
    assert!(at_or_after_stopping(control.state()));
    wait_state(&mut status, ServingState::Stopped).await;
    timeout(WAIT, server.wait())
        .await
        .expect("the Server ends in time")
        .expect("the Server ends cleanly");
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopping)
    );
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopped)
    );
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    bootstrap.assert_no_put_for(QUIET).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_dropped_pause_future_leaves_the_server_paused_and_completes_the_withdraw() {
    let mut bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(pause_transit_seed(0x21)).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let builder = composed_server(
        composed_identity(0x21),
        &[composed_key(0x22)],
        bootstrap_address,
        transit_port,
        calls,
    );
    let (server, _addresses, _sequence) = start_composed_recording(builder, &mut bootstrap).await;
    let resources = server
        .resources()
        .expect("the composed Server retains its resources")
        .clone();
    let control = server.control();
    let mut status = control.status();
    let mut events = control.events();
    let published = wait_publication(&resources, |status| {
        matches!(status, PublicationStatus::Published { .. })
    })
    .await;
    let generation = published.generation();
    {
        // One poll sends the command; the future is then dropped, whether or
        // not the withdraw already finished.
        let mut pause = Box::pin(control.pause());
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let _ = Future::poll(pause.as_mut(), &mut context);
    }
    assert_eq!(control.state(), ServingState::Paused);
    assert_eq!(*status.borrow_and_update(), ServingState::Paused);
    let unavailable = wait_publication(&resources, |status| {
        matches!(status, PublicationStatus::Unavailable { .. })
    })
    .await;
    assert_eq!(
        unavailable.generation(),
        generation + 1,
        "the dropped pause's withdraw completed"
    );
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Paused)
    );
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    bootstrap.assert_no_put_for(QUIET).await;
    clean_shutdown(server).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_withdraw_against_a_closed_owner_is_typed_and_a_second_pause_retries() {
    let bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(pause_transit_seed(0x31)).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let builder = composed_server(
        composed_identity(0x31),
        &[composed_key(0x32), composed_key(0x33)],
        bootstrap_address,
        transit_port,
        Arc::clone(&calls),
    );
    let server = timeout(
        WAIT,
        builder.build().expect("the test Server builds").start(),
    )
    .await
    .expect("the composed Server starts in time")
    .expect("the composed Server starts");
    let resources = server
        .resources()
        .expect("the composed Server retains its resources")
        .clone();
    let commands = resources
        .maintenance_commands_for_tests()
        .expect("the live composition hands out its maintenance commands");
    Maintenance::fault_for_tests(&commands).await;
    let control = server.control();
    let mut status = control.status();
    let mut events = control.events();
    assert_eq!(control.state(), ServingState::Serving);
    let first = timeout(WAIT, control.pause())
        .await
        .expect("the first pause resolves in time");
    assert_eq!(
        first,
        Err(ControlError::Publication(PublicationFailure::Closed)),
        "a withdraw against a terminal owner is the typed publication failure"
    );
    assert_eq!(control.state(), ServingState::Paused);
    assert_eq!(*status.borrow_and_update(), ServingState::Paused);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Paused)
    );
    assert_native_refused(composed_identity(0x33), &server, &calls, 0).await;
    let second = timeout(WAIT, control.pause())
        .await
        .expect("the second pause resolves in time");
    assert_eq!(
        second,
        Err(ControlError::Publication(PublicationFailure::Closed)),
        "the second pause retried the withdraw"
    );
    assert_eq!(control.state(), ServingState::Paused);
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    let _ = timeout(WAIT, server.shutdown())
        .await
        .expect("the shutdown of a faulted composition completes in time");
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

/// A pause overtaking a resume whose PUT is still held withdraws the resumed
/// generation and reports `ControlError::Superseded` through `ServerControl`.
#[tokio::test]
async fn a_pause_overtaking_a_held_resume_supersedes_it_through_server_control() {
    let mut bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(pause_transit_seed(0x41)).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let builder = composed_server(
        composed_identity(0x41),
        &[composed_key(0x42)],
        bootstrap_address,
        transit_port,
        calls,
    );
    let (server, first_addresses, first_sequence) =
        start_composed_recording(builder, &mut bootstrap).await;
    let resources = server
        .resources()
        .expect("the composed Server retains its resources")
        .clone();
    let control = server.control();
    let published = wait_publication(&resources, |status| {
        matches!(status, PublicationStatus::Published { .. })
    })
    .await;
    let withdrawn_generation = published.generation() + 1;
    timeout(WAIT, control.pause())
        .await
        .expect("pause resolves in time")
        .expect("pause resolves after the withdraw");
    assert_eq!(control.state(), ServingState::Paused);
    let unavailable = wait_publication(&resources, |status| {
        matches!(status, PublicationStatus::Unavailable { .. })
    })
    .await;
    assert_eq!(unavailable.generation(), withdrawn_generation);
    // Resume starts a fresh PUT and stays pending while the peer holds it.
    let mut resume = Box::pin(control.resume());
    let (_source, _transaction, signed, _item) = timeout(WAIT, async {
        tokio::select! {
            biased;
            result = &mut resume => {
                panic!("the resume resolved before its PUT was held: {result:?}")
            }
            held = bootstrap.capture_put_record() => held,
        }
    })
    .await
    .expect("the resumed PUT arrives in time");
    let (addresses, sequence) = decode_record(&signed);
    assert_eq!(
        addresses, first_addresses,
        "the resume publishes the current list"
    );
    assert!(
        sequence > first_sequence,
        "the resumed PUT is signed strictly newer"
    );
    let pending = wait_publication(&resources, |status| {
        matches!(status, PublicationStatus::Pending { .. })
    })
    .await;
    let pending_generation = pending.generation();
    let (paused, resumed) = timeout(WAIT, async { tokio::join!(control.pause(), &mut resume) })
        .await
        .expect("the overtaking pause resolves in time");
    paused.expect("the later pause withdraws");
    assert_eq!(
        resumed,
        Err(ControlError::Superseded),
        "the overtaken resume reports the typed Superseded error"
    );
    assert_eq!(control.state(), ServingState::Paused);
    let after = wait_publication(&resources, |status| {
        matches!(
            status,
            PublicationStatus::Unavailable { generation } if *generation > pending_generation
        )
    })
    .await;
    assert_eq!(
        after.generation(),
        pending_generation + 1,
        "the later pause revoked the pending generation exactly once"
    );
    bootstrap.assert_no_put_for(QUIET).await;
    clean_shutdown(server).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

/// A Server whose first record is published, with the publication control
/// that its `ServerControl` uses.
async fn published_server(
    tag: u8,
) -> (
    LoopbackPeer,
    RunningServer,
    PublicationControl,
    u64,
    impl Future<Output = ()>,
) {
    let mut bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(pause_transit_seed(tag)).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let builder = composed_server(
        composed_identity(tag),
        &[composed_key(tag + 1)],
        bootstrap_address,
        transit_port,
        calls,
    );
    let (server, _addresses, _sequence) = start_composed_recording(builder, &mut bootstrap).await;
    let resources = server
        .resources()
        .expect("the composed Server retains its resources")
        .clone();
    let published = wait_publication(&resources, |status| {
        matches!(status, PublicationStatus::Published { .. })
    })
    .await;
    let publication = server
        .control()
        .cell
        .publication()
        .expect("the composed Server has a publication control")
        .clone();
    let close = async move {
        timeout(WAIT, transit.close())
            .await
            .expect("the transit closes in time")
            .expect("the transit closes");
    };
    (
        bootstrap,
        server,
        publication,
        published.generation(),
        close,
    )
}

/// The two halves of `pause` are split around a whole `resume`: the pause
/// commits first and its command arrives last.
#[tokio::test]
async fn a_late_pause_command_does_not_withdraw_a_resumed_server() {
    let (mut bootstrap, server, publication, generation, close) = published_server(0xA1).await;
    let control = server.control();
    control.cell.pause().expect("the pause commits");
    timeout(WAIT, control.resume())
        .await
        .expect("resume resolves in time")
        .expect("resume resolves");
    let overtaken = timeout(WAIT, publication.pause())
        .await
        .expect("the late command resolves in time");
    overtaken.expect("an overtaken pause answers Ok");
    assert_eq!(control.state(), ServingState::Serving);
    let resources = server.resources().expect("resources").clone();
    let after = wait_publication(&resources, |status| {
        matches!(status, PublicationStatus::Published { .. })
    })
    .await;
    assert_eq!(after.generation(), generation, "nothing was withdrawn");
    bootstrap.assert_no_put_for(QUIET).await;
    clean_shutdown(server).await;
    close.await;
}

/// The mirror order: a resume commits first and its command arrives after a
/// whole `pause`.
#[tokio::test]
async fn a_late_resume_command_does_not_publish_a_paused_server() {
    let (mut bootstrap, server, publication, generation, close) = published_server(0xB1).await;
    let control = server.control();
    timeout(WAIT, control.pause())
        .await
        .expect("pause resolves in time")
        .expect("pause resolves");
    control.cell.resume().expect("the resume commits");
    timeout(WAIT, control.pause())
        .await
        .expect("the later pause resolves in time")
        .expect("the later pause resolves");
    let overtaken = timeout(WAIT, publication.resume())
        .await
        .expect("the late command resolves in time")
        .map_err(ControlError::from);
    assert_eq!(overtaken, Err(ControlError::Superseded));
    assert_eq!(control.state(), ServingState::Paused);
    let resources = server.resources().expect("resources").clone();
    let after = wait_publication(&resources, |status| {
        matches!(status, PublicationStatus::Unavailable { .. })
    })
    .await;
    assert_eq!(after.generation(), generation + 1, "one withdraw only");
    bootstrap.assert_no_put_for(QUIET).await;
    clean_shutdown(server).await;
    close.await;
}

/// An overtaken command whose caller dropped it is still ignored.
#[tokio::test]
async fn a_dropped_overtaken_pause_leaves_the_record_published() {
    let (mut bootstrap, server, publication, generation, close) = published_server(0xC1).await;
    let control = server.control();
    control.cell.pause().expect("the pause commits");
    timeout(WAIT, control.resume())
        .await
        .expect("resume resolves in time")
        .expect("resume resolves");
    {
        let mut late = Box::pin(publication.pause());
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let _ = Future::poll(late.as_mut(), &mut context);
    }
    // Commands are taken in order: this one is answered after the dropped one.
    timeout(WAIT, control.resume())
        .await
        .expect("the barrier resolves in time")
        .expect("the record is still published");
    let resources = server.resources().expect("resources").clone();
    let after = wait_publication(&resources, |status| {
        matches!(status, PublicationStatus::Published { .. })
    })
    .await;
    assert_eq!(after.generation(), generation, "nothing was withdrawn");
    bootstrap.assert_no_put_for(QUIET).await;
    clean_shutdown(server).await;
    close.await;
}

/// Startup refuses to serve when the publication observer receipt is lost.
#[tokio::test]
async fn server_start_refuses_a_lost_publication_observer_receipt() {
    use crate::startup::tests::resources::{Seed, Wide, identity};
    let bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(address) = bootstrap.address else {
        unreachable!("IPv4 fixture");
    };
    let (transit, port) = local_transit_listener_seed(Wide(0x7C, 0x41).bytes()).await;
    let build = || {
        composed_server(
            identity(Wide(0x7C, 0x40)),
            &[],
            address,
            port,
            Arc::new(AtomicUsize::new(0)),
        )
        .build()
        .unwrap()
    };
    let outcome = timeout(
        WAIT * 4,
        PublicationControl::suppressed_ack_scope(true, build().start()),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, Err(crate::SdkError::Closed)));
    let server = timeout(WAIT * 4, build().start()).await.unwrap().unwrap();
    clean_shutdown(server).await;
    timeout(WAIT, transit.close()).await.unwrap().unwrap();
}
