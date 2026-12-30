//! Which roles of one process may hold one key at the same time.

use super::*;

fn composed_client(
    identity: Identity,
    server: PeerKey,
    bootstrap: std::net::SocketAddrV4,
    port: u16,
) -> crate::startup::facade::Client {
    Client::builder(identity, server)
        .network(Network::Custom(NetworkSpec::new(
            vec![bootstrap.to_string()],
            vec![format!("tcp://127.0.0.1:{port}")],
        )))
        .fallback(Fallback::Signal)
        .build()
        .expect("composed Client builds")
}

async fn start_composed_client(
    identity: Identity,
    server: PeerKey,
    bootstrap: std::net::SocketAddrV4,
    port: u16,
) -> Result<RunningClient, SdkError> {
    timeout(
        WAIT,
        Box::pin(composed_client(identity, server, bootstrap, port).start()),
    )
    .await
    .expect("composed Client start deadline")
}

fn assert_client_key_in_use(result: Result<RunningClient, SdkError>) {
    assert!(matches!(
        result,
        Err(SdkError::Address(AddressError::KeyInUse))
    ));
}

#[tokio::test]
async fn composed_client_key_conflicts_map_to_address_error() {
    use crate::startup::facade::tests::Flake959Guard;

    let mut flake = Flake959Guard::new("bootstrap", || "composed key conflict".to_owned());
    let bootstrap = LoopbackPeer::bind().await;
    let std::net::SocketAddr::V4(addr) = bootstrap.address else {
        unreachable!("loopback bootstrap");
    };
    let (transit, port) = local_transit_listener_seed(lease_seed(0xB0)).await;
    let identity = lease_identity(0xB1);
    let remote = lease_key(0xB2);

    flake.mark("first_client");
    let first = start_composed_client(identity.clone(), remote, addr, port)
        .await
        .expect("first composed Client starts");
    flake.mark("duplicate_client");
    assert_client_key_in_use(start_composed_client(identity.clone(), remote, addr, port).await);
    shutdown_client(first).await;

    let server = timeout(
        WAIT,
        Box::pin(
            composed_builder(0xB1, &[remote], addr, port, Arc::new(AtomicUsize::new(0)))
                .build()
                .expect("Server builds")
                .start(),
        ),
    )
    .await
    .expect("Server start deadline")
    .expect("Server starts");
    assert_eq!(server.key(), lease_key(0xB1));
    assert_ne!(
        server.key(),
        remote,
        "the Client's target differs from its own identity"
    );
    assert_client_key_in_use(start_composed_client(identity, remote, addr, port).await);
    shutdown_server(server).await;
    transit.close().await.unwrap();
    drop(bootstrap);
}

#[tokio::test]
async fn direct_clients_can_share_a_key_with_a_live_server() {
    use crate::startup::facade::tests::Flake959Guard;

    let mut flake = Flake959Guard::new("setup", || "direct key sharing".to_owned());
    let identity = lease_identity(0xB6);
    let shared_key = PeerKey::of(&identity);
    let shared_server = start_pong(0xB6, &[lease_key(0xB7)]).await;
    let target = start_pong(0xB8, &[shared_key]).await;
    flake.mark("clients");
    let first = timeout(WAIT, Box::pin(start_client(identity.clone(), &target)))
        .await
        .expect("first Direct Client starts");
    let second = timeout(WAIT, Box::pin(start_client(identity, &target)))
        .await
        .expect("second Direct Client starts");
    flake.mark("exchange");
    assert_eq!(
        exchange(&first, b"one").await,
        format!("pong:one:{shared_key}").into_bytes()
    );
    assert_eq!(
        exchange(&second, b"two").await,
        format!("pong:two:{shared_key}").into_bytes()
    );
    shutdown_client(first).await;
    shutdown_client(second).await;
    shutdown_server(target).await;
    shutdown_server(shared_server).await;
}
