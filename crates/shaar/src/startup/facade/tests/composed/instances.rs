use super::*;

#[tokio::test]
async fn composed_connect_and_the_listener_report_a_remote_budget_refusal() {
    use std::num::NonZeroU32;

    use crate::startup::facade::ProgramBudget;

    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener(0x47).await;
    let budget =
        ProgramBudget::isolated(NonZeroU32::new(1)).expect("create isolated one-stream budget");
    let calls = Arc::new(AtomicUsize::new(0));
    let server = timeout(
        WAIT,
        composed_server_builder(
            0x49,
            0x4A,
            b"unused",
            Arc::clone(&calls),
            bootstrap_address,
            transit_port,
        )
        .budget(budget, 1)
        .build()
        .unwrap()
        .start(),
    )
    .await
    .expect("composed Server starts")
    .unwrap();
    let address = server.local_addr().unwrap();
    let address = if address.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
    } else {
        address
    };
    let client_builder = Client::builder(identity(0x4A), server.key())
        .server_address(address)
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap_address.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
            ygg_listen: None,
            ygg_listen_keys: None,
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
            relay: None,
        }))
        .fallback(Fallback::Standby)
        .listen(loopback())
        .build()
        .unwrap();
    let client = timeout(WAIT, client_builder.start())
        .await
        .expect("composed Client starts")
        .unwrap();
    let held = timeout(WAIT, client.connect_with_path())
        .await
        .expect("first acknowledged open resolves")
        .expect("first stream is admitted");
    // A local TCP hop carries no typed error: a refusal closes it.
    let port = client.local_addr().expect("a listener was requested");
    let mut plain = timeout(WAIT, tokio::net::TcpStream::connect(port))
        .await
        .expect("the local hop resolves")
        .expect("the local hop succeeds before remote admission");
    // The Server may close the hop before this write lands.
    let _ = plain.write_all(b"plain-hop-refused-remotely").await;
    let mut observed = Vec::new();
    let io_result = timeout(WAIT, plain.read_to_end(&mut observed))
        .await
        .expect("remote refusal closes the local hop");
    assert!(io_result.is_err() || observed.is_empty());
    assert!(
        calls.load(Ordering::SeqCst) <= 1,
        "the refused plain open reached no second handler"
    );
    assert!(matches!(
        timeout(WAIT, client.connect())
            .await
            .expect("the refused connect resolves"),
        Err(SdkError::Forward(ForwardError::LimitReached))
    ));
    assert!(matches!(
        timeout(WAIT, client.connect_with_path())
            .await
            .expect("tracked refusal resolves"),
        Err(SdkError::Forward(ForwardError::LimitReached))
    ));
    drop(held);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client closes")
        .unwrap();
    timeout(WAIT, server.shutdown())
        .await
        .expect("server closes")
        .unwrap();
    timeout(WAIT, transit.close()).await.unwrap().unwrap();
    drop(bootstrap);
}

#[tokio::test]
async fn two_composed_servers_keep_keys_allowlists_and_lifetimes_independent() {
    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener(COMPOSED_TRANSIT).await;

    let calls_a = Arc::new(AtomicUsize::new(0));
    let calls_b = Arc::new(AtomicUsize::new(0));
    let server_a = timeout(
        WAIT,
        composed_server(
            COMPOSED_SERVER_A,
            COMPOSED_CLIENT_A,
            b"reply from composed A",
            Arc::clone(&calls_a),
            bootstrap_address,
            transit_port,
        )
        .start(),
    )
    .await
    .expect("composed Server A starts in time")
    .unwrap();
    let client_a = client_of(COMPOSED_CLIENT_A, &server_a).await.unwrap();
    assert_eq!(
        exchange(&client_a, b"request A").await,
        b"reply from composed A"
    );
    assert_eq!(calls_a.load(Ordering::SeqCst), 1);

    let server_b = timeout(
        WAIT,
        composed_server(
            COMPOSED_SERVER_B,
            COMPOSED_CLIENT_B,
            b"reply from composed B",
            Arc::clone(&calls_b),
            bootstrap_address,
            transit_port,
        )
        .start(),
    )
    .await
    .expect("composed Server B starts in time")
    .unwrap();
    let client_b = client_of(COMPOSED_CLIENT_B, &server_b).await.unwrap();
    assert_eq!(
        exchange(&client_b, b"request B").await,
        b"reply from composed B"
    );
    assert_eq!(calls_b.load(Ordering::SeqCst), 1);

    crossed_client_is_refused(COMPOSED_CLIENT_B, &server_a, &calls_a, 1).await;
    crossed_client_is_refused(COMPOSED_CLIENT_A, &server_b, &calls_b, 1).await;
    assert_eq!(calls_a.load(Ordering::SeqCst), 1);
    assert_eq!(calls_b.load(Ordering::SeqCst), 1);

    client_a.shutdown().await.unwrap();
    server_a.shutdown().await.unwrap();
    assert_eq!(
        exchange(&client_b, b"B after A closes").await,
        b"reply from composed B"
    );
    assert_eq!(calls_b.load(Ordering::SeqCst), 2);

    let duplicate_error = timeout(
        WAIT,
        composed_server(
            COMPOSED_SERVER_B,
            COMPOSED_CLIENT_B,
            b"duplicate must not serve",
            Arc::clone(&calls_b),
            bootstrap_address,
            transit_port,
        )
        .start(),
    )
    .await
    .expect("same-key start failure resolves");
    assert!(
        matches!(
            duplicate_error,
            Err(SdkError::Address(AddressError::KeyInUse))
        ),
        "expected the process-wide key lease refusal, got {duplicate_error:?}"
    );
    assert_eq!(
        exchange(&client_b, b"B after duplicate start").await,
        b"reply from composed B"
    );
    assert_eq!(calls_b.load(Ordering::SeqCst), 3);

    client_b.shutdown().await.unwrap();
    server_b.shutdown().await.unwrap();
    transit.close().await.unwrap();
    drop(bootstrap);
}

#[tokio::test]
async fn two_composed_servers_keep_the_second_alive_when_the_first_shuts_down() {
    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener(REVERSE_TRANSIT).await;

    let calls_b = Arc::new(AtomicUsize::new(0));
    let server_b = timeout(
        WAIT,
        composed_server(
            REVERSE_SERVER_B,
            REVERSE_CLIENT_B,
            b"reverse-order reply from B",
            Arc::clone(&calls_b),
            bootstrap_address,
            transit_port,
        )
        .start(),
    )
    .await
    .expect("composed Server B starts in time")
    .unwrap();
    let client_b = client_of(REVERSE_CLIENT_B, &server_b).await.unwrap();
    assert_eq!(
        exchange(&client_b, b"B before A starts").await,
        b"reverse-order reply from B"
    );
    assert_eq!(calls_b.load(Ordering::SeqCst), 1);

    let calls_a = Arc::new(AtomicUsize::new(0));
    let server_a = timeout(
        WAIT,
        composed_server(
            REVERSE_SERVER_A,
            REVERSE_CLIENT_A,
            b"reverse-order reply from A",
            Arc::clone(&calls_a),
            bootstrap_address,
            transit_port,
        )
        .start(),
    )
    .await
    .expect("composed Server A starts in time")
    .unwrap();
    let client_a = client_of(REVERSE_CLIENT_A, &server_a).await.unwrap();
    assert_eq!(
        exchange(&client_a, b"A before B shutdown").await,
        b"reverse-order reply from A"
    );
    assert_eq!(calls_a.load(Ordering::SeqCst), 1);

    client_b.shutdown().await.unwrap();
    server_b.shutdown().await.unwrap();
    assert_eq!(
        exchange(&client_a, b"A after B shutdown").await,
        b"reverse-order reply from A"
    );
    assert_eq!(calls_a.load(Ordering::SeqCst), 2);

    client_a.shutdown().await.unwrap();
    server_a.shutdown().await.unwrap();
    transit.close().await.unwrap();
    drop(bootstrap);
}

#[tokio::test]
async fn weighted_composed_servers_enforce_shared_budget_and_reopen_after_release() {
    use std::num::NonZeroU32;
    use tokio::sync::{mpsc, oneshot};

    use crate::startup::facade::{OpenedStream, ProgramBudget};

    // A distinct, unused cohort for this weighted-budget case.
    const SERVER_A: u8 = 0x31;
    const CLIENT_A: u8 = 0x32;
    const SERVER_B: u8 = 0x33;
    const CLIENT_B: u8 = 0x34;
    const TRANSIT: u8 = 0x35;

    fn gated_server(
        server_seed: u8,
        client_seed: u8,
        bootstrap_address: SocketAddrV4,
        transit_port: u16,
        ready: mpsc::Sender<oneshot::Sender<()>>,
        done: mpsc::Sender<()>,
    ) -> crate::startup::facade::ServerBuilder {
        Server::builder(identity(server_seed))
            .allow(AllowList::new([key(client_seed)]).unwrap())
            .handler(move |_peer, mut stream: ServiceStream| {
                let ready = ready.clone();
                let done = done.clone();
                async move {
                    let (release, released) = oneshot::channel();
                    if ready.send(release).await.is_err() || released.await.is_err() {
                        return;
                    }
                    let mut request = Vec::new();
                    if !matches!(
                        timeout(WAIT, stream.read_to_end(&mut request)).await,
                        Ok(Ok(_))
                    ) {
                        return;
                    }
                    let mut reply = b"reply:".to_vec();
                    reply.extend_from_slice(&request);
                    if !matches!(timeout(WAIT, stream.write_all(&reply)).await, Ok(Ok(()))) {
                        return;
                    }
                    let _ = timeout(WAIT, stream.shutdown()).await;
                    drop(stream);
                    done.send(()).await.expect("test awaits handler drop");
                }
            })
            .network(Network::Custom(NetworkSpec {
                bootstrap: vec![bootstrap_address.to_string()],
                ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
                ygg_listen: None,
                ygg_listen_keys: None,
                ygg_advertise: None,
                bootstrap_dns: None,
                pkarr_relays: None,
                relay: None,
            }))
            .fallback(Fallback::Signal)
            .publish_address(PublishAddress::Off)
    }

    async fn handler_ready(rx: &mut mpsc::Receiver<oneshot::Sender<()>>) -> oneshot::Sender<()> {
        timeout(WAIT, rx.recv())
            .await
            .expect("handler acceptance handshake arrives")
            .expect("handler channel remains open")
    }

    async fn opened_exchange(mut stream: OpenedStream, request: &[u8]) -> Vec<u8> {
        stream.stream_mut().write_all(request).await.unwrap();
        stream.stream_mut().shutdown().await.unwrap();
        let mut reply = Vec::new();
        timeout(WAIT, stream.stream_mut().read_to_end(&mut reply))
            .await
            .expect("re-admitted exchange completes")
            .unwrap();
        reply
    }

    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener(TRANSIT).await;
    let budget =
        ProgramBudget::isolated(NonZeroU32::new(8)).expect("create isolated eight-stream budget");
    let (ready_a_tx, mut ready_a_rx) = mpsc::channel(8);
    let (ready_b_tx, mut ready_b_rx) = mpsc::channel(8);
    let (done_tx, mut done_rx) = mpsc::channel(8);
    let server_a = timeout(
        WAIT,
        gated_server(
            SERVER_A,
            CLIENT_A,
            bootstrap_address,
            transit_port,
            ready_a_tx,
            done_tx.clone(),
        )
        .budget(budget.clone(), 3)
        .build()
        .unwrap()
        .start(),
    )
    .await
    .expect("composed Server A starts")
    .unwrap();
    let server_b = timeout(
        WAIT,
        gated_server(
            SERVER_B,
            CLIENT_B,
            bootstrap_address,
            transit_port,
            ready_b_tx,
            done_tx.clone(),
        )
        .budget(budget.clone(), 1)
        .build()
        .unwrap()
        .start(),
    )
    .await
    .expect("composed Server B starts")
    .unwrap();
    let client_a = client_of(CLIENT_A, &server_a).await.unwrap();
    let client_b = client_of(CLIENT_B, &server_b).await.unwrap();

    // B alone holds two: its third open is refused by B's own share, since six of the eight are free.
    let mut held_b = Vec::new();
    let mut releases = Vec::new();
    for _ in 0..2 {
        let stream = timeout(WAIT, client_b.connect_with_path())
            .await
            .expect("B stream open resolves")
            .expect("B stream is admitted");
        releases.push(handler_ready(&mut ready_b_rx).await);
        held_b.push(stream);
    }
    assert!(matches!(
        timeout(WAIT, client_b.connect_with_path())
            .await
            .expect("B third open resolves"),
        Err(SdkError::Forward(ForwardError::LimitReached))
    ));
    // A takes its six with B holding two; the seventh is refused.
    let mut held_a = Vec::new();
    for _ in 0..6 {
        let stream = timeout(WAIT, client_a.connect_with_path())
            .await
            .expect("A stream open resolves")
            .expect("A stream is admitted");
        releases.push(handler_ready(&mut ready_a_rx).await);
        held_a.push(stream);
    }
    assert!(matches!(
        timeout(WAIT, client_a.connect_with_path())
            .await
            .expect("A seventh open resolves"),
        Err(SdkError::Forward(ForwardError::LimitReached))
    ));

    for (index, stream) in held_a.iter_mut().enumerate() {
        stream
            .stream_mut()
            .write_all(format!("A-held-{index}").as_bytes())
            .await
            .unwrap();
        stream.stream_mut().shutdown().await.unwrap();
    }
    for (index, stream) in held_b.iter_mut().enumerate() {
        stream
            .stream_mut()
            .write_all(format!("B-held-{index}").as_bytes())
            .await
            .unwrap();
        stream.stream_mut().shutdown().await.unwrap();
    }
    for release in releases {
        release
            .send(())
            .expect("handler is held at its confirmation gate");
    }
    for (index, mut stream) in held_a.into_iter().enumerate() {
        let mut reply = Vec::new();
        timeout(WAIT, stream.stream_mut().read_to_end(&mut reply))
            .await
            .expect("A held reply arrives")
            .unwrap();
        assert_eq!(reply, format!("reply:A-held-{index}").as_bytes());
    }
    for (index, mut stream) in held_b.into_iter().enumerate() {
        let mut reply = Vec::new();
        timeout(WAIT, stream.stream_mut().read_to_end(&mut reply))
            .await
            .expect("B held reply arrives")
            .unwrap();
        assert_eq!(reply, format!("reply:B-held-{index}").as_bytes());
    }

    timeout(WAIT, done_rx.recv())
        .await
        .expect("all eight held handlers drop in time")
        .expect("handler confirms its stream was dropped");
    // A combined completion channel is bounded to the eight admitted handlers.
    // Check the first receive above plus seven remaining confirmations.
    for _ in 1..8 {
        timeout(WAIT, done_rx.recv())
            .await
            .expect("held handler drop confirmation arrives")
            .expect("handler confirms its stream was dropped");
    }

    let reopened_a = timeout(WAIT, client_a.connect_with_path())
        .await
        .expect("A re-admission resolves")
        .expect("A re-admits after release");
    let reopened_b = timeout(WAIT, client_b.connect_with_path())
        .await
        .expect("B re-admission resolves")
        .expect("B re-admits after release");
    let release_a = handler_ready(&mut ready_a_rx).await;
    let release_b = handler_ready(&mut ready_b_rx).await;
    release_a.send(()).unwrap();
    release_b.send(()).unwrap();
    assert_eq!(
        opened_exchange(reopened_a, b"A-reopened").await,
        b"reply:A-reopened"
    );
    assert_eq!(
        opened_exchange(reopened_b, b"B-reopened").await,
        b"reply:B-reopened"
    );
    for _ in 0..2 {
        timeout(WAIT, done_rx.recv())
            .await
            .expect("reopened handler drop confirmation arrives")
            .expect("reopened handler confirms its stream was dropped");
    }

    client_a.shutdown().await.unwrap();
    client_b.shutdown().await.unwrap();
    server_a.shutdown().await.unwrap();
    server_b.shutdown().await.unwrap();
    transit.close().await.unwrap();
    drop(bootstrap);
}
