use super::*;

use crate::identity::Identity;

#[tokio::test]
async fn signed_listener_reaches_live_server_only_with_standby() {
    use crate::native_discovery::runtime::owner::LoopbackPeer;
    use crate::startup::facade::tests::Flake959Guard;
    use crate::startup::tests::resources::published_on_watch;
    use iroh::{EndpointAddr, TransportAddr};
    use iroh_base::EndpointId;

    let served = std::cell::Cell::new(0);
    let removed = std::cell::Cell::new(0);
    let counts = std::cell::Cell::new(None);
    let mut guard = Flake959Guard::new("listener_setup", || {
        format!(
            "signed_replies={} native_only_replies={} peer_counts={:?}",
            served.get(),
            removed.get(),
            counts.get()
        )
    });
    timeout(Duration::from_secs(180), async {
        let mut publisher = LoopbackPeer::bind().await;
        let reservation = TcpListener::bind(loopback()).await.unwrap();
        let listener = format!("tcp://{}", reservation.local_addr().unwrap());
        // A second advertisement witnesses accidental dialing even without a payload.
        let witness = TcpListener::bind(loopback()).await.unwrap();
        let witness_uri = format!("tcp://{}", witness.local_addr().unwrap());
        let silent = UdpSocket::bind(loopback()).await.unwrap();
        let dead = tokio::net::TcpSocket::new_v4().unwrap();
        dead.bind(loopback()).unwrap();
        let server_id = Identity::from_seed(gate_seed(0x91));
        let endpoint = EndpointId::from_bytes(&server_id.public_key_bytes()).unwrap();
        let signal = Identity::from_seed(gate_seed(0x92));
        let standby = Identity::from_seed(gate_seed(0x93));
        let server = Server::builder(server_id.clone())
            .allow(AllowList::new([PeerKey::of(&signal), PeerKey::of(&standby)]).unwrap())
            .handler(|_peer, mut stream: ServiceStream| async move {
                let mut request = Vec::new();
                if stream.read_to_end(&mut request).await.is_ok() && request == b"request" {
                    let _ = stream.write_all(b"signed listener").await;
                    let _ = stream.shutdown().await;
                }
            })
            .network(Network::Custom(NetworkSpec {
                bootstrap: vec![publisher.address.to_string()],
                ygg_listen: Some(vec![listener.clone()]),
                ygg_advertise: Some(vec![listener, witness_uri]),
                ..NetworkSpec::default()
            }))
            .fallback(Fallback::Standby)
            .publish_address(PublishAddress::Plain)
            .build()
            .unwrap();
        drop(reservation);
        guard.mark("server_start");
        let server = server.start().await.unwrap();
        let resources = server.resources().unwrap();
        guard.mark("initial_put");
        let (source, transaction, initial, _) = publisher.capture_put_record().await;
        publisher.acknowledge(source, &transaction).await;
        published_on_watch(resources).await;

        // Only replace the native snapshot. The live Server signs the replacement
        // with its configured advertisements; neither Client sees the initial PUT.
        guard.mark("silent_native_put");
        let address = silent.local_addr().unwrap();
        let snapshot = EndpointAddr::from_parts(endpoint, [TransportAddr::Ip(address)]);
        let capture = async {
            let (source, transaction, _, item) = publisher
                .capture_put_record_after(initial.timestamp().as_micros())
                .await;
            publisher.acknowledge(source, &transaction).await;
            item
        };
        let (submitted, item) = tokio::join!(
            resources.submit_watcher_snapshot_for_tests(snapshot),
            capture
        );
        submitted.unwrap();
        for (identity, mode) in [(signal, Fallback::Signal), (standby, Fallback::Standby)] {
            let mut resolver = LoopbackPeer::bind().await;
            // A dead pinned relay disables relay-less Ygg punch coordination.
            let client = Client::builder(identity, server.key())
                .network(Network::Custom(NetworkSpec {
                    bootstrap: vec![resolver.address.to_string()],
                    ygg_peers: vec![format!("tcp://{}", dead.local_addr().unwrap())],
                    relay: Some((
                        "12D3KooWRhxsqdyvN1Cy4HDzPjKtdscPa9XUyqoqJwHSsGY8LQTQ".into(),
                        address,
                    )),
                    ..NetworkSpec::default()
                }))
                .fallback(mode)
                .build()
                .unwrap();
            let before = served.get();
            let replacement = std::cell::OnceCell::new();
            let replies = async {
                let target = n0_mainline::MutableItem::target_from_key(item.key(), None);
                loop {
                    let (source, transaction) = resolver.capture_get(target).await;
                    if let Some(newer) = replacement.get() {
                        resolver.reply_get(source, &transaction, newer).await;
                        removed.set(removed.get() + 1);
                    } else {
                        resolver.reply_get(source, &transaction, &item).await;
                        served.set(served.get() + 1);
                    }
                }
            };
            let exercise = async {
                guard.mark(match mode {
                    Fallback::Signal => "signal_open",
                    Fallback::Standby => "standby_open",
                });
                let client = client.start().await.unwrap();
                let opened = client.connect_with_path().await;
                assert!(served.get() > before, "Client must resolve the signed PUT");
                if mode == Fallback::Signal {
                    assert!(matches!(
                        opened,
                        Err(SdkError::Forward(ForwardError::PathUnavailable))
                    ));
                    let _ = client.shutdown().await;
                } else {
                    let opened = opened.unwrap();
                    assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
                    guard.mark("standby_witness");
                    let (witness_link, _) = timeout(WAIT, witness.accept()).await.unwrap().unwrap();
                    drop(witness_link);
                    guard.mark("standby_exchange");
                    let mut stream = opened.into_stream();
                    stream.write_all(b"request").await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    stream.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply, b"signed listener");
                    drop(stream);

                    guard.mark("standby_learned");
                    let resources = client.resources();
                    let bridge = resources.ygg_bridge_for_tests().unwrap();
                    let learned = bridge.peer_counts().await;
                    counts.set(Some(learned));
                    assert_eq!(learned, (1, 2));
                    let advertised = resources.resolve(endpoint).await.unwrap();
                    assert_eq!(advertised.sequence(), item.seq());
                    assert_eq!(advertised.ygg_peers().len(), 2);
                    drop(advertised);

                    // Switch only the wire response. The running dialer's maintenance
                    // attempts must get past the positive cache and reconcile the winner.
                    let newer = LoopbackPeer::native_only_item(&server_id, address);
                    assert_eq!(newer.key(), item.key());
                    let sequence = newer.seq();
                    assert!(sequence > item.seq());
                    assert!(replacement.set(newer).is_ok());
                    guard.mark("standby_native_only_get");
                    while removed.get() == 0 {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    guard.mark("standby_removal");
                    loop {
                        let current = bridge.peer_counts().await;
                        counts.set(Some(current));
                        assert_eq!(current.0, 1, "configured peer must survive");
                        if current == (1, 0) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    // Only inspect the winning record after removal; this read cannot drive it.
                    guard.mark("standby_winner");
                    let winner = resources.resolve(endpoint).await.unwrap();
                    assert_eq!(winner.sequence(), sequence);
                    assert!(winner.ygg_peers().is_empty());
                    assert_eq!(winner.addresses(), &[address]);
                    drop(winner);
                    drop(bridge);
                    guard.mark("standby_shutdown");
                    client.shutdown().await.unwrap();
                }
            };
            tokio::select! {
                biased;
                _ = witness.accept(), if mode == Fallback::Signal => panic!("Signal dialed a record peer"),
                _ = replies => unreachable!(),
                () = exercise => {}
            }
        }
        guard.mark("server_shutdown");
        server.shutdown().await.unwrap();
    })
    .await
    .expect("live signed-listener scenarios finish");
}

/// A unique multi-byte seed cohort for the admission-gate cases.
fn gate_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l2Gt");
    seed[4] = tag;
    seed
}

async fn gate_server(
    server_identity: Identity,
    client_keys: &[PeerKey],
    reply: &'static [u8],
    calls: Arc<AtomicUsize>,
    bootstrap: SocketAddrV4,
    transit_port: u16,
    gate: crate::startup::role::server::dispatch::AdmissionGate,
) -> RunningServer {
    Server::builder(server_identity)
        .allow(AllowList::new(client_keys.iter().copied()).unwrap())
        .handler(move |_peer, mut stream: ServiceStream| {
            let calls = Arc::clone(&calls);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let mut request = Vec::new();
                if !matches!(
                    timeout(WAIT, stream.read_to_end(&mut request)).await,
                    Ok(Ok(_))
                ) {
                    return;
                }
                if !matches!(timeout(WAIT, stream.write_all(reply)).await, Ok(Ok(()))) {
                    return;
                }
                let _ = timeout(WAIT, stream.shutdown()).await;
            }
        })
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.to_string()],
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
        .build()
        .unwrap()
        .with_publication_withheld(false)
        .with_admission_gate(gate)
        .start()
        .await
        .unwrap()
}

async fn gate_client(
    identity: Identity,
    server: &RunningServer,
) -> Result<RunningClient, SdkError> {
    let address = server
        .local_addr()
        .expect("a started Server has an address");
    let address = if address.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
    } else {
        address
    };
    Client::builder(identity, server.key())
        .server_address(address)
        .build()
        .expect("the direct Client builds")
        .start()
        .await
}

/// Tries a client the closed gate must refuse; the refusal may surface at the
/// `start` call, at `connect`, or as an empty stream; the oracle is the frozen
/// handler count. The role is shut down so no identity stays live.
async fn gate_refused_attempt(
    identity: Identity,
    server: &RunningServer,
    calls: &AtomicUsize,
    expected_calls: usize,
    context: &str,
) {
    let client = match timeout(WAIT, gate_client(identity, server))
        .await
        .expect("start resolves")
    {
        Err(error) if is_refusal(&error) => return,
        Err(error) => panic!("{context}: unexpected: {error}"),
        Ok(client) => client,
    };
    match timeout(WAIT, client.connect())
        .await
        .expect("the stream attempt resolves")
    {
        Err(error) => assert!(is_refusal(&error), "{context}: {error}"),
        Ok(mut stream) => {
            let exchange = async {
                stream.write_all(b"gate-crossed").await?;
                stream.shutdown().await?;
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await?;
                Ok::<_, std::io::Error>(reply)
            };
            if let Ok(Ok(reply)) = timeout(WAIT, exchange).await {
                assert!(
                    reply.is_empty(),
                    "{context}: a refused stream got a reply: {reply:?}"
                );
            }
        }
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        expected_calls,
        "handler count did not grow"
    );
    let _ = timeout(WAIT, client.shutdown()).await;
}

/// A live session keeps serving after the gate closes; a new client is refused.
#[tokio::test]
async fn composed_native_admission_closes_and_reopens_without_touching_live_sessions() {
    use crate::startup::role::server::dispatch::AdmissionGate;

    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(gate_seed(0x03)).await;
    let client_identity = Identity::from_seed(gate_seed(0x02));
    let refused_identity = Identity::from_seed(gate_seed(0x04));
    let reopened_identity = Identity::from_seed(gate_seed(0x05));
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = AdmissionGate::new();
    let allowed_keys = [
        PeerKey::of(&client_identity),
        PeerKey::of(&refused_identity),
        PeerKey::of(&reopened_identity),
    ];
    let server = gate_server(
        Identity::from_seed(gate_seed(0x01)),
        &allowed_keys,
        b"gate-reply",
        Arc::clone(&calls),
        bootstrap_address,
        transit_port,
        gate.clone(),
    )
    .await;
    let resources = server
        .resources()
        .expect("the composed Server retains its resources");
    assert!(
        resources.publication_control().is_some(),
        "publication control handed out"
    );
    let client = gate_client(client_identity.clone(), &server).await.unwrap();
    assert_eq!(exchange(&client, b"live").await, b"gate-reply");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    gate.close();
    assert_eq!(exchange(&client, b"still-live").await, b"gate-reply");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    gate_refused_attempt(refused_identity, &server, &calls, 2, "gate refuses new").await;
    gate.open();
    let reopened = gate_client(reopened_identity, &server).await.unwrap();
    assert_eq!(exchange(&reopened, b"reopened").await, b"gate-reply");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, reopened.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, transit.close()).await.unwrap().unwrap();
    drop(bootstrap);
}

/// A composed Server born with a closed gate refuses its first client.
#[tokio::test]
async fn composed_server_born_with_the_gate_closed_refuses_the_first_client() {
    use crate::startup::role::server::dispatch::AdmissionGate;

    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(gate_seed(0x13)).await;
    let client_identity = Identity::from_seed(gate_seed(0x12));
    let reopened_identity = Identity::from_seed(gate_seed(0x14));
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = AdmissionGate::closed();
    let allowed_keys = [
        PeerKey::of(&client_identity),
        PeerKey::of(&reopened_identity),
    ];
    let server = gate_server(
        Identity::from_seed(gate_seed(0x11)),
        &allowed_keys,
        b"born-closed",
        Arc::clone(&calls),
        bootstrap_address,
        transit_port,
        gate.clone(),
    )
    .await;
    gate_refused_attempt(client_identity, &server, &calls, 0, "born paused refuses").await;
    gate.open();
    let client = gate_client(reopened_identity, &server).await.unwrap();
    assert_eq!(exchange(&client, b"admitted").await, b"born-closed");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, server.shutdown()).await.unwrap().unwrap();
    timeout(WAIT, transit.close()).await.unwrap().unwrap();
    drop(bootstrap);
}

/// A panic of the composed Server role (here its log sink, inside the accept loop) ends the
/// Server although the application keeps every handle of it: `wait` returns, the handles
/// answer closed and the same key starts again.
#[tokio::test]
async fn a_panicked_composed_server_ends_with_its_handles_kept() {
    use crate::native_discovery::runtime::owner::RuntimeError;
    use crate::startup::facade::{ControlError, ServingState};

    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(gate_seed(0x23)).await;
    let client_identity = Identity::from_seed(gate_seed(0x22));
    let builder = || {
        Server::builder(Identity::from_seed(gate_seed(0x21)))
            .allow(AllowList::new([PeerKey::of(&client_identity)]).unwrap())
            .handler(|_peer, _stream: ServiceStream| async {})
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
    };
    let panicking = builder().log_sink(|line: &str| {
        assert_ne!(
            line, "shaar-server: route path=native",
            "the sink fails the role"
        );
    });
    let mut server = panicking.build().unwrap().start().await.unwrap();
    let control = server.control();
    let resources = server.resources().expect("composed").clone();
    let stack = server.attached_stack().expect("composed");

    // The admission of this Client panics the role, so its start may fail either way.
    let client = timeout(WAIT, gate_client(client_identity.clone(), &server))
        .await
        .expect("the client start resolves");
    let outcome = timeout(WAIT, server.wait()).await.expect("wait returns");
    assert!(
        matches!(outcome, Err(SdkError::RolePanicked)),
        "{outcome:?}"
    );
    assert_eq!(*control.status().borrow(), ServingState::Stopped);
    assert!(matches!(control.pause().await, Err(ControlError::Closed)));
    let looked = timeout(WAIT, resources.resolve(key(0x24).to_iroh()))
        .await
        .expect("the lookup answers");
    assert!(matches!(looked, Err(RuntimeError::Closed)));
    if let Ok(client) = client {
        let _ = timeout(WAIT, client.shutdown()).await;
    }

    let second = builder().build().unwrap();
    let second = timeout(WAIT, second.start())
        .await
        .expect("the second start resolves")
        .expect("a second Server starts");
    timeout(WAIT, second.shutdown()).await.unwrap().unwrap();
    drop((server, stack));
    timeout(WAIT, transit.close()).await.unwrap().unwrap();
}

#[tokio::test]
async fn composed_live_ygg_admission_allows_only_configured_key() {
    fn upper_hex(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|byte| format!("{byte:02X}")).collect()
    }

    async fn proxy_frame(socket: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
        let mut header = [0u8; 6];
        socket.read_exact(&mut header).await?;
        if &header[..4] != b"meta" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bad Ygg frame header",
            ));
        }
        let length = u16::from_be_bytes([header[4], header[5]]) as usize;
        let mut frame = Vec::with_capacity(6 + length);
        frame.extend_from_slice(&header);
        frame.resize(6 + length, 0);
        socket.read_exact(&mut frame[6..]).await?;
        Ok(frame)
    }

    async fn observe(listener: TcpListener, target: SocketAddr) -> std::io::Result<usize> {
        let (mut dialer, _) = listener.accept().await.expect("dialer connects to proxy");
        let mut server = tokio::net::TcpStream::connect(target)
            .await
            .expect("proxy connects to Ygg listener");
        // Ygg's TCP links write their meta frame before reading the peer frame.
        let dialer_frame = proxy_frame(&mut dialer)
            .await
            .expect("dialer sends a valid meta frame");
        let server_frame = proxy_frame(&mut server)
            .await
            .expect("server sends a valid meta frame");
        dialer
            .write_all(&server_frame)
            .await
            .expect("forward server meta frame to dialer");
        server
            .write_all(&dialer_frame)
            .await
            .expect("forward dialer meta frame to server");
        let mut byte = [0u8; 1];
        server.read(&mut byte).await
    }

    fn live_seed(tag: u8) -> [u8; 32] {
        std::array::from_fn(|index| tag.wrapping_add((index as u8).wrapping_mul(29)))
    }

    let allowed_seed = live_seed(0x61);
    let refused_seed = live_seed(0x73);
    let allowed = Identity::from_seed(allowed_seed);
    let refused = Identity::from_seed(refused_seed);
    let server_identity = Identity::from_seed(gate_seed(0x8D));
    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let bootstrap_address = bootstrap.local_addr().unwrap();
    let reservation = TcpListener::bind(loopback()).await.unwrap();
    let target = reservation.local_addr().unwrap();
    let allowed_listener = TcpListener::bind(loopback()).await.unwrap();
    let allowed_proxy = allowed_listener.local_addr().unwrap();
    let refused_listener = TcpListener::bind(loopback()).await.unwrap();
    let refused_proxy = refused_listener.local_addr().unwrap();
    let server = Server::builder(server_identity)
        .allow(AllowList::new([PeerKey::of(&refused)]).unwrap())
        .handler(|_peer, _stream: ServiceStream| async {})
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap_address.to_string()],
            ygg_peers: Vec::new(),
            ygg_listen: Some(vec![format!("tcp://{target}")]),
            ygg_listen_keys: Some(vec![upper_hex(&allowed.public_key_bytes())]),
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
            relay: None,
        }))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
        .build()
        .unwrap();
    drop(reservation);
    let server = timeout(WAIT, server.start())
        .await
        .expect("server start resolves")
        .unwrap();
    let make_dialer = |seed: [u8; 32], proxy: SocketAddr| YggConfig {
        seed,
        listen: Vec::new(),
        peers: vec![format!("tcp://{proxy}")],
        allowed_public_keys: Vec::new(),
        group_password: None,
    };
    let allowed_observation = timeout(WAIT, observe(allowed_listener, target));
    let refused_observation = timeout(WAIT, observe(refused_listener, target));
    let allowed_transport = timeout(
        WAIT,
        YggTransport::start(make_dialer(allowed_seed, allowed_proxy)),
    )
    .await
    .expect("allowed dialer start resolves")
    .unwrap();
    let refused_transport = timeout(
        WAIT,
        YggTransport::start(make_dialer(refused_seed, refused_proxy)),
    )
    .await
    .expect("refused dialer start resolves")
    .unwrap();
    let (allowed_observation, refused_observation) =
        tokio::join!(allowed_observation, refused_observation);
    let allowed_close = timeout(WAIT, allowed_transport.close()).await;
    let refused_close = timeout(WAIT, refused_transport.close()).await;
    let server_close = timeout(WAIT, server.shutdown()).await;
    assert!(
        matches!(allowed_close, Ok(Ok(()))),
        "allowed transport close: {allowed_close:?}"
    );
    assert!(
        matches!(refused_close, Ok(Ok(()))),
        "refused transport close: {refused_close:?}"
    );
    assert!(
        matches!(server_close, Ok(Ok(()))),
        "server close: {server_close:?}"
    );
    assert!(
        matches!(allowed_observation, Ok(Ok(1))),
        "allowed dialer did not receive one byte: {allowed_observation:?}"
    );
    assert!(
        match &refused_observation {
            Ok(Ok(0)) => true,
            Ok(Err(error)) => error.kind() == std::io::ErrorKind::ConnectionReset,
            _ => false,
        },
        "refused dialer must observe EOF/reset: {refused_observation:?}"
    );
}
