use super::*;

#[tokio::test(flavor = "current_thread")]
async fn joined_stop_closes_active_circuit_and_releases_listener_port() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let a_key = Keypair::generate_ed25519();
    let b_key = Keypair::generate_ed25519();
    let a_peer = a_key.public().to_peer_id();
    let b_peer = b_key.public().to_peer_id();
    let server = Server::start(relay_key, loopback(), [a_peer, b_peer], config(), || {})
        .await
        .expect("relay start");
    let address = server.address();
    let relay = RelayAddr::new(relay_peer, address).expect("relay endpoint");
    let a = client(a_key, vec![b_peer]).await;
    let mut b = client(b_key, vec![a_peer]).await;
    b.handle.reserve(relay).await.expect("reserve before stop");
    a.handle
        .connect_via(b_peer, relay)
        .await
        .expect("open active circuit");
    a.handle
        .send(
            b_peer,
            Datagram::new(b"link is live before stop").expect("valid packet"),
        )
        .await
        .expect("pre-stop packet");
    let before = wait_packet(&mut b.incoming).await;
    assert_eq!(
        before.packet.as_bytes(),
        b"link is live before stop",
        "pre-stop link observation: {before:?}"
    );

    server
        .stop()
        .await
        .expect("stop joins and closes all relay-owned links");
    wait_no_links(&a.handle).await;
    wait_no_links(&b.handle).await;
    let post_stop = a
        .handle
        .send(
            b_peer,
            Datagram::new(b"after joined stop").expect("valid packet"),
        )
        .await;
    assert!(
        post_stop.is_err(),
        "post-stop active circuit send: {post_stop:?}"
    );
    wait_no_leases(&b.handle).await;
    let restarted = Server::start(
        Keypair::generate_ed25519(),
        address,
        [a_peer, b_peer],
        config(),
        || {},
    )
    .await;
    assert!(
        restarted.is_ok(),
        "listener port reuse result: {:?}",
        restarted.as_ref().err().map(io::Error::to_string)
    );
    restarted
        .unwrap_or_else(|error| panic!("listener was not reusable: {error}"))
        .stop()
        .await
        .expect("joined restarted server stop");
    close_clients(vec![a, b]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn configured_circuit_duration_expires_without_a_paused_clock() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let a_key = Keypair::generate_ed25519();
    let b_key = Keypair::generate_ed25519();
    let a_peer = a_key.public().to_peer_id();
    let b_peer = b_key.public().to_peer_id();
    let server = Server::start(
        relay_key,
        loopback(),
        [a_peer, b_peer],
        Config {
            max_circuit_duration: Duration::from_secs(2),
            ..config()
        },
        || {},
    )
    .await
    .expect("short-duration relay start");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay endpoint");
    let a = client(a_key, vec![b_peer]).await;
    let mut b = client(b_key, vec![a_peer]).await;
    b.handle
        .reserve(relay)
        .await
        .expect("duration test reservation");
    a.handle
        .connect_via(b_peer, relay)
        .await
        .expect("duration test circuit");
    a.handle
        .send(
            b_peer,
            Datagram::new(b"duration starts with live payload").expect("valid payload"),
        )
        .await
        .expect("pre-expiry payload");
    let received = wait_packet(&mut b.incoming).await;
    assert_eq!(
        received.packet.as_bytes(),
        b"duration starts with live payload",
        "pre-expiry packet: {received:?}"
    );

    wait_no_links(&a.handle).await;
    wait_no_links(&b.handle).await;
    let after = a
        .handle
        .send(
            b_peer,
            Datagram::new(b"after duration expiry").expect("valid payload"),
        )
        .await;
    assert!(
        after.is_err(),
        "duration-limited circuit remained usable: {after:?}; links={:?}; leases={:?}",
        a.handle.links().borrow(),
        b.handle.relay_leases().borrow()
    );
    a.handle
        .connect_via(b_peer, relay)
        .await
        .expect("same keys reopen after duration closure");
    a.handle
        .send(
            b_peer,
            Datagram::new(b"reopened after duration expiry").expect("valid payload"),
        )
        .await
        .expect("send after duration reopen");
    let reopened = wait_packet(&mut b.incoming).await;
    assert_eq!(
        reopened.packet.as_bytes(),
        b"reopened after duration expiry",
        "exact bytes after duration reopen: {reopened:?}"
    );
    a.handle
        .disconnect(b_peer)
        .await
        .expect("close reopened circuit");
    wait_no_links(&a.handle).await;
    wait_no_links(&b.handle).await;
    b.handle
        .release_relay(relay_peer)
        .await
        .expect("release after expiry");
    wait_no_leases(&b.handle).await;
    server.stop().await.expect("relay stop after duration test");
    close_clients(vec![a, b]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn reservation_expiration_can_be_verified_with_real_time() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let peer_key = Keypair::generate_ed25519();
    let peer = peer_key.public().to_peer_id();
    let server = Server::start(
        relay_key,
        loopback(),
        [peer],
        Config {
            reservation_duration: Duration::from_secs(8),
            ..config()
        },
        || {},
    )
    .await
    .expect("short reservation relay start");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay endpoint");
    let first_client = client(peer_key, vec![]).await;
    let first = first_client
        .handle
        .reserve(relay)
        .await
        .expect("short real reservation");
    assert_eq!(first.relay(), relay, "lease before renewal");
    let mut leases = first_client.handle.relay_leases();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let observed = leases.borrow_and_update().clone();
            if observed
                .iter()
                .any(|lease| lease.relay() == relay && lease.expires_at() > first.expires_at())
            {
                break;
            }
            leases
                .changed()
                .await
                .expect("lease watch remains open during renewal");
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "real-time reservation renewal deadline; observed leases: {:?}",
            leases.borrow()
        )
    });
    first_client
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release renewed reservation");
    wait_no_leases(&first_client.handle).await;
    server.stop().await.expect("server stop");
    close_clients(vec![first_client]).await;
}
