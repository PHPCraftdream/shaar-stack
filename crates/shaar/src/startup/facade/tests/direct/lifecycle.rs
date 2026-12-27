use super::*;

#[tokio::test]
async fn a_panicking_handler_ends_its_stream_only() {
    let first = Arc::new(AtomicBool::new(true));
    let server = server_builder()
        .handler(move |_peer: PeerKey, mut stream: ServiceStream| {
            let first = Arc::clone(&first);
            async move {
                assert!(!first.swap(false, Ordering::SeqCst), "first stream panics");
                let mut request = Vec::new();
                stream.read_to_end(&mut request).await.unwrap();
                stream.write_all(&request).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        })
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let mut server = server;
    let client = client_of(2, &server).await.unwrap();
    // The handler's panic resets the first stream, possibly before the client has read the
    // READY status: every step of this attempt may fail, none is asserted.
    let _ = timeout(WAIT, async {
        if let Ok(mut stream) = client.connect().await {
            let _ = stream.write_all(b"x").await;
            let _ = stream.shutdown().await;
            let mut sink = Vec::new();
            let _ = stream.read_to_end(&mut sink).await;
        }
    })
    .await;
    assert_eq!(exchange(&client, b"alive").await, b"alive");
    assert!(
        timeout(Duration::from_millis(300), server.wait())
            .await
            .is_err(),
        "the Server must keep running"
    );
    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
}

/// A `wait` future that was polled while the role ran and then dropped (the
/// wait branch of `tokio::select!` is polled first, the ready branch wins)
/// does not lose the outcome: after `request_stop`, a later `wait` returns it.
#[tokio::test]
async fn a_dropped_wait_future_can_be_resumed_after_request_stop() {
    let (target, _) = echo_target().await;
    let server = server_builder()
        .forward_to(target)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let client = client_of(2, &server).await.unwrap();
    assert_eq!(exchange(&client, b"up").await, b"up");
    // Poll a `wait` while the role runs, then drop it: the roles keep running.
    let mut server = server;
    let mut client = client;
    let dropped_client = tokio::select! {
        biased;
        outcome = client.wait() => {
            panic!("the running Client must not end yet: {outcome:?}");
        }
        () = std::future::ready(()) => true,
    };
    assert!(dropped_client, "the Client wait future is dropped");
    let dropped_server = tokio::select! {
        biased;
        outcome = server.wait() => {
            panic!("the running Server must not end yet: {outcome:?}");
        }
        () = std::future::ready(()) => true,
    };
    assert!(dropped_server, "the Server wait future is dropped");
    // The dropped waits cancel nothing: both roles are still fully usable.
    assert_eq!(exchange(&client, b"alive").await, b"alive");
    // A cancelled wait resumes: request_stop twice, wait returns Ok each time.
    client.request_stop();
    client.request_stop();
    assert!(
        timeout(WAIT, client.wait()).await.expect("ends").is_ok(),
        "the resumed Client wait reports the real outcome"
    );
    server.request_stop();
    server.request_stop();
    assert!(
        timeout(WAIT, server.wait()).await.expect("ends").is_ok(),
        "the resumed Server wait reports the real outcome"
    );
}

#[tokio::test]
async fn shutdown_ends_the_server_and_later_streams_fail() {
    let (target, _) = echo_target().await;
    let server = server_builder()
        .forward_to(target)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let client = client_of(2, &server).await.unwrap();
    assert_eq!(exchange(&client, b"up").await, b"up");
    let mut status = client.status();
    assert_eq!(
        *status.borrow_and_update(),
        crate::ClientStatus::Running {
            path: Some(crate::StreamPath::Native),
        }
    );
    server.shutdown().await.unwrap();
    timeout(WAIT, status.changed())
        .await
        .expect("session loss")
        .unwrap();
    assert_eq!(*status.borrow(), crate::ClientStatus::Ended);
    let late = timeout(WAIT, client.connect()).await.expect("answers");
    assert!(matches!(late, Err(crate::SdkError::Closed)));
    // The Client notices the lost session and ends with an error.
    let mut client = client;
    let outcome = timeout(WAIT, client.wait()).await.expect("ends");
    assert!(outcome.is_err());
    assert_eq!(*client.status().borrow(), crate::ClientStatus::Ended);
}

#[tokio::test]
async fn run_serves_on_the_callers_runtime_until_the_shutdown_future_completes() {
    let (target, _) = echo_target().await;
    let server = server_builder().forward_to(target).build().unwrap();
    let outcome = timeout(
        WAIT,
        server.run(tokio::time::sleep(Duration::from_millis(300))),
    )
    .await
    .expect("ends at the shutdown future");
    assert!(outcome.is_ok(), "{outcome:?}");
}

#[tokio::test]
async fn the_direct_client_can_also_listen_for_local_tcp_connections() {
    let (target, accepted) = echo_target().await;
    let server = server_builder()
        .forward_to(target)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let client = Client::builder(identity(2), server.key())
        .server_address(server.local_addr().unwrap())
        .listen(loopback())
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let listen = client.local_addr().expect("a listener was requested");
    assert!(listen.ip().is_loopback() && listen.port() != 0);
    let mut local = timeout(WAIT, tokio::net::TcpStream::connect(listen))
        .await
        .expect("connects in time")
        .unwrap();
    local.write_all(b"via tcp").await.unwrap();
    local.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(WAIT, local.read_to_end(&mut reply))
        .await
        .expect("reply")
        .unwrap();
    assert_eq!(reply, b"via tcp");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
}

/// The admission gate refuses NEW sessions while the same live session keeps
/// serving; the refusal is the typed AccessDenied an unknown key gets.
#[tokio::test]
async fn a_closed_admission_gate_refuses_new_clients_while_a_live_session_continues() {
    use crate::startup::role::server::dispatch::AdmissionGate;

    let calls = Arc::new(AtomicUsize::new(0));
    let gate = AdmissionGate::new();
    let server = Server::builder(fresh_identity())
        .allow(AllowList::new([key(2), key(4), key(5)]).unwrap())
        .bind(loopback())
        .handler(pong_handler(Arc::clone(&calls)))
        .build()
        .unwrap()
        .with_admission_gate(gate.clone())
        .start()
        .await
        .unwrap();
    assert!(
        server.resources().is_none(),
        "a Direct Server has no publication resources"
    );
    let client = client_of(2, &server).await.unwrap();
    assert_eq!(
        exchange(&client, b"live").await,
        format!("pong:live:{}", key(2)).into_bytes()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    gate.close();
    // The SAME live session keeps exchanging bytes on its admitted stream path.
    assert_eq!(
        exchange(&client, b"still-live").await,
        format!("pong:still-live:{}", key(2)).into_bytes()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    // A NEW client is refused with the same typed AccessDenied an unknown key gets.
    let refused = match timeout(WAIT, client_of(4, &server))
        .await
        .expect("the refused client start resolves in time")
    {
        Err(error) => error,
        Ok(mut late) => timeout(WAIT, late.wait())
            .await
            .expect("the refused client role ends in time")
            .expect_err("the paused Server refuses the new client"),
    };
    assert!(
        matches!(&refused, SdkError::AccessDenied),
        "the paused refusal is the typed AccessDenied: {refused}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the handler count did not grow"
    );
    gate.open();
    let reopened = client_of(5, &server).await.unwrap();
    assert_eq!(
        exchange(&reopened, b"reopened").await,
        format!("pong:reopened:{}", key(5)).into_bytes()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, reopened.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
}

/// Holds its stream open until the session ends.
async fn hold(_: PeerKey, mut stream: ServiceStream) {
    let _ = stream.read_to_end(&mut Vec::new()).await;
}

/// The close of a Direct lane's session has reached the client before the next open: a
/// stream opened before the close has ended, so nothing here depends on timing.
#[tokio::test]
async fn a_peer_lane_names_a_close_that_came_before_the_open_and_dials_again() {
    use crate::{Peer, PeerError, PeerTarget, SessionClose};

    let own = fresh_identity();
    let caller = PeerKey::of(&own);
    let far = fresh_identity();
    let serve = || {
        let server = server_builder_for(far.clone())
            .allow(AllowList::new([caller]).unwrap())
            .handler(hold)
            .build()
            .unwrap();
        timeout(WAIT, server.start())
    };
    let at = |server: &RunningServer| {
        let address = server.local_addr().expect("a started Server is bound");
        PeerTarget::direct(server.key(), address)
    };
    let server = serve().await.expect("started in time").unwrap();
    let target = at(&server);
    let own_server = server_builder_for(own).handler(hold).build().unwrap();
    let peer = timeout(WAIT, Peer::start(own_server))
        .await
        .expect("started in time")
        .unwrap();
    let open = async |target: PeerTarget| {
        timeout(WAIT, peer.connect(target))
            .await
            .expect("the open is answered")
    };

    // A denial: the first open ends the lane, the second dials again and is denied too.
    let mut held = open(target).await.expect("admitted").into_stream();
    server
        .control()
        .remove_key(caller, SessionClose::CloseLive)
        .expect("removed");
    let ended = timeout(WAIT, held.read(&mut [0])).await;
    assert!(ended.expect("the close arrives").is_err());
    for attempt in 0..2 {
        let refused = open(target).await;
        assert!(
            matches!(refused, Err(SdkError::AccessDenied)),
            "attempt {attempt}: {refused:?}"
        );
    }
    server.control().allow_key(caller).expect("allowed again");
    let mut held = open(target).await.expect("a new lane").into_stream();

    // A plain close: the destination is down, and the next open dials where it came back.
    timeout(WAIT, server.shutdown())
        .await
        .expect("stopped in time")
        .unwrap();
    let ended = timeout(WAIT, held.read(&mut [0])).await;
    assert!(ended.expect("the close arrives").is_err());
    let down = open(target).await;
    assert!(
        matches!(down, Err(SdkError::Peer(PeerError::PeerDown))),
        "{down:?}"
    );
    let server = serve().await.expect("started in time").unwrap();
    let again = open(at(&server)).await;
    assert!(again.is_ok(), "{again:?}");

    drop(again);
    let control = peer.server_control();
    timeout(WAIT, peer.shutdown())
        .await
        .expect("stopped in time")
        .unwrap();
    assert_eq!(control.state(), crate::ServingState::Stopped);
    timeout(WAIT, server.shutdown())
        .await
        .expect("stopped in time")
        .unwrap();
}
