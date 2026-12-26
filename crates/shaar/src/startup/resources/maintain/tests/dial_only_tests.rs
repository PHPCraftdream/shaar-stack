//! The maintenance of a plain Client: lookups work, and no record is ever stored.

use super::*;

/// The publisher's refresh window.
const WINDOW: Duration = Duration::from_secs(60);

#[tokio::test]
async fn a_dial_only_maintenance_never_puts_while_its_lookup_works() {
    let mut peer = LoopbackPeer::bind().await;
    let bootstrap = match peer.address {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => panic!("IPv4 loopback bootstrap"),
    };
    // The record the Client looks up, signed and stored by a publishing owner.
    let mut service = RuntimeOwner::start_mirrored(
        Identity::from_seed([0xC7; 32]),
        "127.0.0.1:0".parse().expect("Mainline bind"),
        &[bootstrap],
        None,
        &[],
        None,
    )
    .await
    .expect("publishing owner");
    let listed: SocketAddr = "127.0.0.1:45000".parse().expect("listed address");
    let (stored, item) = tokio::time::timeout(BUDGET, async {
        tokio::join!(service.replace(vec![TransportAddr::Ip(listed)]), async {
            let (source, transaction, _signed, item) = peer.capture_put_record().await;
            peer.acknowledge(source, &transaction).await;
            item
        })
    })
    .await
    .expect("the service record is stored");
    stored.expect("publication");
    service.close().await.expect("publishing owner closes");

    let identity = Identity::from_seed([0xC8; 32]);
    let native = SignaledEndpoint::bind(
        &identity,
        "127.0.0.1:0".parse().expect("loopback native bind"),
        "127.0.0.1:0".parse().expect("signaling bind"),
        &[],
        Limits::default(),
    )
    .await
    .expect("native endpoint for the endpoint watcher");
    let owner = RuntimeOwner::start_mirrored(
        identity,
        "127.0.0.1:0".parse().expect("Mainline bind"),
        &[bootstrap],
        None,
        &[],
        None,
    )
    .await
    .expect("dial-only owner");
    let mut idle = owner.reflexive_control().idle_watch_for_tests();
    let mut maintenance = Maintenance::spawn_dial_only(owner, native.native_addr_watcher(), None);
    for expected in [true, false] {
        maintenance.client_idle.send_replace(expected);
        drop(
            tokio::time::timeout(BUDGET, idle.wait_for(|state| state.1 == expected))
                .await
                .expect("idle forwarding")
                .expect("live resolver"),
        );
    }

    // Several refresh windows: the peer answers every query and returns only on a PUT.
    let windows = async {
        for _ in 0..5 {
            tokio::time::pause();
            tokio::time::advance(WINDOW).await;
            tokio::time::resume();
            tokio::time::sleep(QUIET).await;
        }
    };
    tokio::select! {
        () = windows => {}
        _ = peer.capture_put_record() => panic!("a plain Client published a record"),
    }

    let commands = maintenance.commands.clone();
    let lookup = Maintenance::resolve_until(
        &commands,
        endpoint_id_of(0xC7),
        false,
        Instant::now() + BUDGET,
    );
    let resolved = tokio::select! {
        resolved = lookup => resolved.expect("the lookup answers"),
        () = peer.serve_record(&item) => unreachable!("the record server never ends"),
    };
    assert_eq!(resolved.addresses(), [listed]);
    drop(resolved);

    // Nothing waits for a record that never existed.
    let control = PublicationControl::from_commands(commands.clone());
    tokio::time::timeout(BUDGET, async {
        let status = Maintenance::query_status(&commands).await;
        assert!(
            matches!(status, Some(PublicationStatus::Pending { generation: 0 })),
            "no publication was ever begun: {status:?}"
        );
        control.pause().await.expect("pause answers");
        control.resume().await.expect("resume answers");
        maintenance.signal_stop();
        assert!(maintenance.wait_watcher_stopped().await);
        let Some(MaintenanceJoin::Exit(exit)) = maintenance.join_task().await else {
            panic!("the maintenance task hands its owner back");
        };
        let mut owner = exit.owner;
        owner.withdraw().await.expect("withdraw answers");
        owner.close().await.expect("owner joined cleanly");
    })
    .await
    .expect("the ordered close is prompt");
    native.close().await.expect("native endpoint joined");
}
