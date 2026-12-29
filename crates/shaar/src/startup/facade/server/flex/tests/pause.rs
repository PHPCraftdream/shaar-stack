//! Pause, resume and start-paused tests over the Direct loopback fixture and
//! the public control types.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast;
use tokio::time::timeout;

use crate::identity::PeerKey;
use crate::startup::facade::Peer;
use crate::startup::facade::tests::direct::{
    WAIT, client_of, exchange, key as direct_key, loopback, pong_handler,
};
use crate::{
    AccessError, AllowList, ControlError, PublicationFailure, SdkError, Server, ServerBuilder,
    ServerEvent, ServingState,
};

use super::pause_fixture::{
    assert_direct_refused, at_or_after_stopping, clean_shutdown, next_event, pause_direct_identity,
    start_direct_with, wait_state,
};

#[tokio::test]
async fn contact_pause_is_per_key_keeps_live_sessions_and_resumes_admission() {
    Box::pin(async {
        use crate::startup::facade::tests::Flake959Guard;

        let mut flake =
            Flake959Guard::new("setup", || "per-contact inbound pause on loopback".into());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = start_direct_with(0x09, Arc::clone(&calls), &[2, 3], false).await;
        let paused_key = direct_key(2);
        let other_key = direct_key(3);
        assert_eq!(
            server.pause_contact(direct_key(8)),
            Err(AccessError::UnknownKey)
        );
        let control = server.control();
        assert_eq!(
            control.pause_contact(direct_key(8)),
            Err(AccessError::UnknownKey)
        );
        flake.mark("initial_sessions");
        let existing = client_of(2, &server)
            .await
            .expect("initial contact connects");
        let mut opened = timeout(WAIT, existing.connect_with_path())
            .await
            .expect("existing stream opens in time")
            .expect("existing stream opens");
        opened
            .stream_mut()
            .write_all(b"before")
            .await
            .expect("initial request bytes write");
        control
            .pause_contact(paused_key)
            .expect("known contact pauses");
        assert!(control.is_contact_paused(paused_key));
        assert!(!server.is_contact_paused(other_key));
        opened
            .stream_mut()
            .write_all(b"-still-open")
            .await
            .expect("same live stream accepts bytes after pause");
        opened
            .stream_mut()
            .shutdown()
            .await
            .expect("same stream request finishes");
        let mut reply = Vec::new();
        opened
            .stream_mut()
            .read_to_end(&mut reply)
            .await
            .expect("same stream reply reads");
        assert_eq!(
            reply,
            format!("pong:before-still-open:{paused_key}").as_bytes()
        );
        let active = client_of(3, &server).await.expect("other contact connects");
        assert_eq!(
            exchange(&active, b"other-serves").await,
            format!("pong:other-serves:{other_key}").into_bytes()
        );
        flake.mark("paused_refusal");
        assert_direct_refused(2, &server, &calls, 2).await;
        control
            .resume_contact(paused_key)
            .expect("known contact resumes");
        assert!(!server.is_contact_paused(paused_key));
        let _ = timeout(WAIT, existing.shutdown()).await;
        flake.mark("resumed_reconnect");
        let reconnected = client_of(2, &server)
            .await
            .expect("contact reconnects after resume");
        assert_eq!(
            exchange(&reconnected, b"reconnected").await,
            format!("pong:reconnected:{paused_key}").into_bytes()
        );
        let _ = timeout(WAIT, active.shutdown()).await;
        let _ = timeout(WAIT, reconnected.shutdown()).await;
        clean_shutdown(server).await;
    })
    .await;
}

#[tokio::test]
async fn direct_pause_keeps_live_sessions_and_refuses_new_clients_until_resume() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_direct_with(0x01, Arc::clone(&calls), &[2, 3, 4], false).await;
    let control = server.control();
    let mut status = control.status();
    let mut events = control.events();
    assert_eq!(control.state(), ServingState::Serving);
    assert_eq!(*status.borrow_and_update(), ServingState::Serving);
    let client = client_of(2, &server).await.expect("the live client starts");
    assert_eq!(
        exchange(&client, b"live").await,
        format!("pong:live:{}", direct_key(2)).into_bytes()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    control.pause().await.expect("pause resolves");
    assert_eq!(control.state(), ServingState::Paused);
    assert_eq!(*status.borrow_and_update(), ServingState::Paused);
    assert_eq!(
        exchange(&client, b"still-live").await,
        format!("pong:still-live:{}", direct_key(2)).into_bytes()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_direct_refused(3, &server, &calls, 2).await;
    control.resume().await.expect("resume resolves");
    assert_eq!(control.state(), ServingState::Serving);
    assert_eq!(*status.borrow_and_update(), ServingState::Serving);
    let reopened = client_of(4, &server)
        .await
        .expect("the new client starts after resume");
    assert_eq!(
        exchange(&reopened, b"reopened").await,
        format!("pong:reopened:{}", direct_key(4)).into_bytes()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Paused)
    );
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Serving)
    );
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    let _ = timeout(WAIT, client.shutdown()).await;
    let _ = timeout(WAIT, reopened.shutdown()).await;
    clean_shutdown(server).await;
}

#[tokio::test]
async fn start_paused_direct_server_is_paused_from_birth_and_resume_serves() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_direct_with(0x02, Arc::clone(&calls), &[2, 3], true).await;
    let control = server.control();
    let mut status = control.status();
    let mut events = control.events();
    assert_eq!(control.state(), ServingState::Paused);
    assert_eq!(*status.borrow_and_update(), ServingState::Paused);
    assert!(server.local_addr().is_some(), "start-paused still binds");
    assert_eq!(server.key(), PeerKey::of(&pause_direct_identity(0x02)));
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    assert_direct_refused(2, &server, &calls, 0).await;
    control.resume().await.expect("resume resolves");
    assert_eq!(control.state(), ServingState::Serving);
    assert_eq!(*status.borrow_and_update(), ServingState::Serving);
    let client = client_of(3, &server)
        .await
        .expect("the client starts after resume");
    assert_eq!(
        exchange(&client, b"after").await,
        format!("pong:after:{}", direct_key(3)).into_bytes()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Serving),
        "no Serving event before the first resume"
    );
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    let _ = timeout(WAIT, client.shutdown()).await;
    clean_shutdown(server).await;
}

#[tokio::test]
async fn start_paused_direct_server_stops_without_serving() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut server = start_direct_with(0x03, calls, &[2], true).await;
    let control = server.control();
    let mut status = control.status();
    let mut events = control.events();
    assert_eq!(control.state(), ServingState::Paused);
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    server.request_stop();
    assert!(at_or_after_stopping(control.state()));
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
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn stop_from_paused_publishes_stopping_then_stopped_and_resume_is_closed() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_direct_with(0x04, calls, &[2], false).await;
    let control = server.control();
    let mut events = control.events();
    control.pause().await.expect("pause resolves");
    assert_eq!(control.state(), ServingState::Paused);
    timeout(WAIT, server.shutdown())
        .await
        .expect("the Server shuts down in time")
        .expect("the Server shuts down cleanly");
    assert_eq!(control.state(), ServingState::Stopped);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Paused)
    );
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
    assert_eq!(control.resume().await, Err(ControlError::Closed));
    assert_eq!(control.pause().await, Err(ControlError::Closed));
}

#[tokio::test]
async fn a_role_that_ends_while_paused_publishes_only_stopped() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_direct_with(0x05, calls, &[2], false).await;
    let control = server.control();
    control.pause().await.expect("pause resolves");
    let mut status = control.status();
    let mut events = control.events();
    assert_eq!(control.state(), ServingState::Paused);
    assert_eq!(*status.borrow_and_update(), ServingState::Paused);
    drop(server);
    wait_state(&mut status, ServingState::Stopped).await;
    assert_eq!(control.state(), ServingState::Stopped);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Stopped)
    );
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn peer_request_stop_works_from_paused() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = Server::builder(pause_direct_identity(0xA1))
        .allow(AllowList::new([direct_key(2)]).expect("the test allowlist is valid"))
        .bind(loopback())
        .handler(pong_handler(calls))
        .start_paused()
        .build()
        .expect("the test Server builds");
    let mut peer = timeout(WAIT, Peer::start(server))
        .await
        .expect("the Peer starts in time")
        .expect("the Peer starts from Paused");
    let control = peer.server_control();
    let mut status = control.status();
    let mut events = control.events();
    assert_eq!(control.state(), ServingState::Paused);
    assert!(peer.local_addr().is_some());
    peer.request_stop();
    assert!(at_or_after_stopping(control.state()));
    wait_state(&mut status, ServingState::Stopped).await;
    timeout(WAIT, peer.wait())
        .await
        .expect("the Peer joins in time")
        .expect("the Peer joins cleanly");
    assert_eq!(control.state(), ServingState::Stopped);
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
}

#[tokio::test]
async fn concurrent_clones_pause_and_resume_publish_one_event_each() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = start_direct_with(0x06, calls, &[2], false).await;
    let control = server.control();
    let first = control.clone();
    let second = control.clone();
    let mut events = control.events();
    let (a, b) = tokio::join!(first.pause(), second.pause());
    assert_eq!((a, b), (Ok(()), Ok(())));
    assert_eq!(control.state(), ServingState::Paused);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Paused)
    );
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    let (a, b) = tokio::join!(first.resume(), second.resume());
    assert_eq!((a, b), (Ok(()), Ok(())));
    assert_eq!(control.state(), ServingState::Serving);
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::State(ServingState::Serving)
    );
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    clean_shutdown(server).await;
}

#[tokio::test]
async fn a_pause_racing_a_stop_never_publishes_paused_after_stopping() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut server = start_direct_with(0x07, calls, &[2], false).await;
    let control = server.control();
    let mut status = control.status();
    let mut events = control.events();
    let pausing = control.clone();
    let stopping = control.clone();
    let pause_task = tokio::spawn(async move { pausing.pause().await });
    let stop_task = tokio::spawn(async move { stopping.request_stop() });
    let (paused, stopped) = timeout(WAIT, async { tokio::join!(pause_task, stop_task) })
        .await
        .expect("both tasks finish in time");
    let paused = paused.expect("the pause task does not panic");
    stopped.expect("the stop task does not panic");
    wait_state(&mut status, ServingState::Stopped).await;
    timeout(WAIT, server.wait())
        .await
        .expect("the Server ends in time")
        .expect("the Server ends cleanly");
    assert_eq!(control.state(), ServingState::Stopped);
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        seen.push(event);
    }
    match paused {
        Ok(()) => assert_eq!(
            seen,
            vec![
                ServerEvent::State(ServingState::Paused),
                ServerEvent::State(ServingState::Stopping),
                ServerEvent::State(ServingState::Stopped),
            ]
        ),
        Err(ControlError::Closed) => assert_eq!(
            seen,
            vec![
                ServerEvent::State(ServingState::Stopping),
                ServerEvent::State(ServingState::Stopped),
            ]
        ),
        Err(other) => panic!("unexpected pause error: {other:?}"),
    }
    let mut stopping_seen = false;
    for event in &seen {
        if *event == ServerEvent::State(ServingState::Stopping) {
            stopping_seen = true;
        } else if *event == ServerEvent::State(ServingState::Paused) {
            assert!(
                !stopping_seen,
                "State(Paused) after State(Stopping): {seen:?}"
            );
        }
    }
}

#[test]
fn control_error_and_state_traits_and_text() {
    fn assert_error<T>()
    where
        T: Send + Sync + 'static + std::fmt::Debug + std::fmt::Display + std::error::Error,
    {
    }
    fn assert_state<T>()
    where
        T: Send
            + Sync
            + 'static
            + Copy
            + Clone
            + PartialEq
            + Eq
            + std::fmt::Debug
            + std::fmt::Display,
    {
    }
    assert_error::<ControlError>();
    assert_error::<PublicationFailure>();
    assert_state::<ServingState>();
    let _builder: ServerBuilder = Server::builder(pause_direct_identity(0xA2)).start_paused();
    assert_eq!(
        ControlError::Closed.to_string(),
        "the Server is stopping or has stopped"
    );
    assert_eq!(
        ControlError::Superseded.to_string(),
        "a later pause overtook this resume"
    );
    assert_eq!(
        ControlError::State(ServingState::Starting).to_string(),
        "the Server cannot pause or resume while starting"
    );
    assert_eq!(
        ControlError::Publication(PublicationFailure::Timeout).to_string(),
        "publication control failed: the publication request timed out"
    );
    assert_eq!(
        PublicationFailure::Closed.to_string(),
        "the publication owner is closed"
    );
    assert_eq!(
        PublicationFailure::Timeout.to_string(),
        "the publication request timed out"
    );
    assert_eq!(
        PublicationFailure::Failed.to_string(),
        "the publication request failed"
    );
    assert_eq!(
        PublicationFailure::NoAddress.to_string(),
        "there is no address to publish"
    );
    assert_eq!(ServingState::Paused.to_string(), "paused");
    let wrapped = ControlError::Publication(PublicationFailure::Failed);
    assert_eq!(
        std::error::Error::source(&wrapped).map(|error| error.to_string()),
        Some("the publication request failed".to_owned())
    );
    assert!(std::error::Error::source(&ControlError::Closed).is_none());
    assert!(std::error::Error::source(&PublicationFailure::Closed).is_none());
}

#[tokio::test]
async fn run_refuses_a_start_paused_server_before_any_bind() {
    let held = tokio::net::UdpSocket::bind(loopback())
        .await
        .expect("the held socket binds");
    let taken = held.local_addr().expect("the held socket has an address");
    let server = Server::builder(pause_direct_identity(0xA3))
        .allow(AllowList::new([direct_key(2)]).expect("the test allowlist is valid"))
        .bind(taken)
        .forward_to("127.0.0.1:9".parse().expect("a loopback target"))
        .start_paused()
        .build()
        .expect("the test Server builds");
    let outcome = timeout(WAIT, server.run(async {}))
        .await
        .expect("run refuses at once");
    assert!(
        matches!(outcome, Err(SdkError::Setup(_))),
        "a start-paused Server cannot run without a control handle: {outcome:?}"
    );
    drop(held);
}
