use super::*;

#[tokio::test(flavor = "current_thread")]
async fn different_sources_share_destination_until_total_circuit_cap() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let source_keys: Vec<_> = (0..3).map(|_| Keypair::generate_ed25519()).collect();
    let source_peers: Vec<_> = source_keys
        .iter()
        .map(|key| key.public().to_peer_id())
        .collect();
    let target_key = Keypair::generate_ed25519();
    let target_peer = target_key.public().to_peer_id();
    let server = Server::start(
        relay_key,
        loopback(),
        source_peers.iter().copied().chain([target_peer]),
        Config {
            max_circuits: 2,
            max_circuits_per_source: 1,
            ..config()
        },
        || {},
    )
    .await
    .expect("relay starts with independent source and total caps");
    let relay = RelayAddr::new(relay_peer, server.address()).expect("relay endpoint");
    let mut sources = Vec::new();
    for key in source_keys {
        sources.push(client(key, vec![target_peer]).await);
    }
    let target = client(target_key, source_peers).await;
    target
        .handle
        .reserve(relay)
        .await
        .expect("shared target reservation");

    for source in &sources[..2] {
        let opened = source.handle.connect_via(target_peer, relay).await;
        assert!(
            opened.is_ok(),
            "distinct source should open to same destination beyond per-source cap; links={:?}; leases={:?}",
            source.handle.links().borrow(),
            target.handle.relay_leases().borrow()
        );
    }
    let denied = sources[2].handle.connect_via(target_peer, relay).await;
    assert!(
        denied.is_err(),
        "third circuit should hit total cap; source links={:?}; target links={:?}; leases={:?}",
        sources[2].handle.links().borrow(),
        target.handle.links().borrow(),
        target.handle.relay_leases().borrow()
    );

    for source in &sources[..2] {
        source
            .handle
            .disconnect(target_peer)
            .await
            .expect("disconnect circuit");
        wait_no_links(&source.handle).await;
    }
    wait_no_links(&target.handle).await;
    target
        .handle
        .release_relay(relay_peer)
        .await
        .expect("release shared reservation");
    wait_no_leases(&target.handle).await;
    server.stop().await.expect("relay shutdown");
    close_clients(sources).await;
    close_clients(vec![target]).await;
}
