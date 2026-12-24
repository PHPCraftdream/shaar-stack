use super::*;

use crate::identity::Identity;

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
    Client::builder(identity, server.address())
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
