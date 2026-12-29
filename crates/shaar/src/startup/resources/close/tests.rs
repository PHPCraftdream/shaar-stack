use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::AtomicBool;

use libp2p_identity::PeerId;
use shaar_p2p::RelayAddr;
use tokio::sync::watch;

use super::super::Status;
use super::*;
use crate::config::PublishAddress;
use crate::network::RelayFixture;
use crate::startup::resources::maintain::Maintenance;
use crate::startup::tests::resources::reserve_udp_port;

fn loopback_relay() -> RelayAddr {
    // RFC 8032 style identity multihash prefix plus a fixture key; the
    // value only fills SharedState and is never dialed in these tests.
    let mut multihash = vec![0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
    multihash.extend_from_slice(&[0xC4; 32]);
    let peer = PeerId::from_bytes(&multihash).expect("fixture relay peer id");
    RelayAddr::new(peer, "192.0.2.20:7000".parse().unwrap()).expect("fixture relay address")
}

fn shared_with(resources: StartupResources) -> Arc<SharedState> {
    let (status_tx, status_rx) = watch::channel(Status::Pending);
    let (completion_tx, _) = watch::channel(None);
    Arc::new(SharedState {
        own_key: [0; 32],
        trial_world_for_tests: std::sync::OnceLock::new(),
        configured_relay: Some(loopback_relay()),
        slot: std::sync::Mutex::new(super::super::CompositionSlot {
            resources: Some(resources),
            closing: None,
            orphan_native: Vec::new(),
            orphan_ygg: Vec::new(),
        }),
        status_tx,
        status_rx,
        first_close_error: std::sync::Mutex::new(None),
        completion_tx,
        close_fault_for_tests: AtomicBool::new(false),
        native_close_fault_for_tests: AtomicBool::new(false),
        mainline_close_skip_for_tests: AtomicBool::new(false),
        payload_fault_for_tests: AtomicBool::new(false),
        cleanup_hold_armed_for_tests: AtomicBool::new(false),
        cleanup_hold_observer_for_tests: std::sync::Mutex::new(None),
        mainline_actor_id_for_tests: std::sync::Mutex::new(None),
        publication_watch_for_tests: std::sync::Mutex::new(None),
    })
}

/// Real Mainline owner withdrawn through a dead command channel proves
/// shutdown converges instead of blocking native transfer forever.
#[tokio::test]
async fn closed_owner_withdrawal_drives_shutdown_then_permits_quiescence() {
    let peer = LoopbackPeer::bind().await; // kept alive as the DHT bootstrap
    let bootstrap = match peer.address {
        SocketAddr::V4(address) => address,
        _ => panic!("loopback peer must be IPv4"),
    };
    let identity = Identity::from_seed([0xC5; 32]);
    let owner = RuntimeOwner::start(
        identity.clone(),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        &[bootstrap],
    )
    .await
    .expect("mainline owner starts");
    let endpoint = SignaledEndpoint::bind(
        &identity,
        SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &[],
        Limits::default(),
    )
    .await
    .expect("native endpoint binds");
    let shared = shared_with(StartupResources {
        endpoint: Some(endpoint),
        native_transferred: false,
        native_quiesced: false,
        maintenance: None,
        owner: Some(owner),
        withdrawal_done: false,
        ygg: None,
    });

    // Terminate the publisher first so withdrawal answers Closed through
    // the same dead command channel a terminal publication failure
    // produces.
    let mut owner = {
        let mut slot = slot_lock(&shared.slot);
        slot.resources
            .as_mut()
            .expect("slot installed")
            .owner
            .take()
            .expect("owner installed")
    };
    owner.close().await.expect("mainline closes");
    slot_lock(&shared.slot)
        .resources
        .as_mut()
        .expect("slot installed")
        .owner = Some(owner);

    let quiescence = quiesce_native(&shared);
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&quiescence);
    let complete = quiescence.await;
    assert!(complete, "a joined closed owner proves publication stopped");
    let slot = slot_lock(&shared.slot);
    let resources = slot.resources.as_ref().expect("slot retained");
    assert!(resources.withdrawal_done && resources.native_quiesced);
    assert!(resources.owner.is_none(), "closed owner is not retained");
    let endpoint = resources
        .endpoint
        .as_ref()
        .expect("native endpoint stays owned");
    assert_ne!(
        endpoint.signaling_addr().port(),
        0,
        "usable signaling endpoint survives quiesce"
    );
    assert!(shared.first_error().is_none(), "no fabricated close error");
}

/// The fault seam drives the REAL maintenance loop; the wrapper recovers
/// the owner and hands it back, and the joins happen through the
/// production `RuntimeOwner::close` — abort-only Drop never claims
/// completion.
#[tokio::test]
async fn faulted_maintenance_retains_owner_and_joined_close_releases_resources() {
    let peer = LoopbackPeer::bind().await; // kept alive as the DHT bootstrap
    let bootstrap = match peer.address {
        SocketAddr::V4(address) => address,
        _ => panic!("loopback peer must be IPv4"),
    };
    let identity = Identity::from_seed([0xC6; 32]);
    // A reserved explicit Mainline bind: rebinding this exact socket is
    // the independent backend-release oracle for the joined close.
    let mainline_port = reserve_udp_port();
    let owner = RuntimeOwner::start(
        identity.clone(),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, mainline_port),
        &[bootstrap],
    )
    .await
    .expect("mainline owner starts");
    // Loopback on a reserved port: no other case takes it before the rebind below.
    let endpoint = SignaledEndpoint::bind(
        &identity,
        SocketAddr::from((Ipv4Addr::LOCALHOST, reserve_udp_port())),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &[],
        Limits::default(),
    )
    .await
    .expect("native endpoint binds");
    let native_addr = endpoint.local_addr();
    let watcher = endpoint.native_addr_watcher();
    let maintenance = Maintenance::spawn(owner, watcher, PublishAddress::Off, false);
    let commands = maintenance.commands.clone();
    let shared = shared_with(StartupResources {
        endpoint: Some(endpoint),
        native_transferred: false,
        native_quiesced: false,
        maintenance: Some(maintenance),
        owner: None,
        withdrawal_done: false,
        ygg: None,
    });

    // Fault the REAL maintenance loop; the wrapper recovers the owner.
    Maintenance::fault_for_tests(&commands).await;
    // The configured Mainline socket is really held before close, so the
    // rebind assertion below cannot pass vacuously.
    let occupied = std::net::UdpSocket::bind(("127.0.0.1", mainline_port))
        .expect_err("retained Mainline owner holds its configured socket");
    assert_eq!(occupied.kind(), std::io::ErrorKind::AddrInUse);

    let first = run_ordered_close(&shared, None, None).await;
    assert!(
        first,
        "faulted exit hands the owner back and the joined close completes"
    );
    assert_eq!(
        shared.first_error(),
        Some(StartupError::Close {
            stage: "address-maintenance",
        })
    );
    {
        let slot = slot_lock(&shared.slot);
        let resources = slot.resources.as_ref().expect("slot retained");
        assert!(
            resources.owner.is_none(),
            "owner dropped only AFTER its close() joined publisher and dht"
        );
        assert!(
            resources.maintenance.is_none()
                && resources.endpoint.is_none()
                && resources.ygg.is_none(),
            "joined close releases every retained resource"
        );
        assert!(
            slot.closing.is_none(),
            "no closing claims leak past restore"
        );
    }
    // Independent release oracles after the actual joins: BOTH the
    // explicitly configured Mainline actor socket and the native
    // endpoint socket rebind. The Mainline rebind is the backend proof;
    // the native rebind alone proves nothing about Mainline.
    let rebound_mainline = std::net::UdpSocket::bind(("127.0.0.1", mainline_port))
        .expect("joined close released the Mainline actor socket");
    drop(rebound_mainline);
    std::net::UdpSocket::bind(native_addr).expect("native UDP owner closed");

    let second = run_ordered_close(&shared, None, None).await;
    assert!(
        second,
        "repeat close converges without repolling consumed handles"
    );
    assert_eq!(
        shared.first_error(),
        Some(StartupError::Close {
            stage: "address-maintenance",
        })
    );
}

/// A close that joins every resource but retains its terminal error no
/// longer blocks native transfer: the join is the cleanup proof.
/// Post-failure usability is proven by an actual relay reservation round
/// trip through the real signaling route, not a cached address.
#[tokio::test]
async fn joined_close_error_after_terminal_withdrawal_permits_quiescence() {
    let peer = LoopbackPeer::bind().await; // kept alive as the DHT bootstrap
    let bootstrap = match peer.address {
        SocketAddr::V4(address) => address,
        _ => panic!("loopback peer must be IPv4"),
    };
    let identity = Identity::from_seed([0xC7; 32]);
    let owner = RuntimeOwner::start(
        identity.clone(),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        &[bootstrap],
    )
    .await
    .expect("mainline owner starts");
    let endpoint = SignaledEndpoint::bind(
        &identity,
        SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &[],
        Limits::default(),
    )
    .await
    .expect("native endpoint binds");
    let shared = shared_with(StartupResources {
        endpoint: Some(endpoint),
        native_transferred: false,
        native_quiesced: false,
        maintenance: None,
        owner: Some(owner),
        withdrawal_done: false,
        ygg: None,
    });

    // The aborted publisher makes `close_inner` retain `RuntimeError::Closed`
    // after clearing both handles.
    let mut owner = {
        let mut slot = slot_lock(&shared.slot);
        slot.resources
            .as_mut()
            .expect("slot installed")
            .owner
            .take()
            .expect("owner installed")
    };
    owner.abort_publisher_for_tests();
    owner
        .close()
        .await
        .expect_err("aborted publisher retains a terminal close error");
    slot_lock(&shared.slot)
        .resources
        .as_mut()
        .expect("slot installed")
        .owner = Some(owner);

    let complete = quiesce_native(&shared).await;
    assert!(
        complete,
        "a finished join proves publication stopped despite its retained error"
    );
    {
        let slot = slot_lock(&shared.slot);
        let resources = slot.resources.as_ref().expect("slot retained");
        assert!(resources.withdrawal_done && resources.native_quiesced);
        assert!(resources.owner.is_none(), "closed owner is not retained");
        let endpoint = resources
            .endpoint
            .as_ref()
            .expect("native endpoint stays owned");
        assert_ne!(
            endpoint.signaling_addr().port(),
            0,
            "usable signaling endpoint survives the retained close error"
        );
    }
    // Post-failure usability: an actual relay reservation round trip
    // through the still-owned signaling endpoint. The slot guard is
    // dropped before the awaits; the endpoint stays in the slot.
    let fixture = RelayFixture::start().await;
    let fixture_relay = fixture.address;
    let operations = {
        let slot = slot_lock(&shared.slot);
        slot.resources
            .as_ref()
            .expect("slot retained")
            .endpoint
            .as_ref()
            .expect("native endpoint stays owned")
            .relay_operations()
            .expect("a carrier")
    };
    let lease = tokio::time::timeout(MAINTENANCE_BOUND, operations.reserve(fixture_relay))
        .await
        .expect("relay reserve completes")
        .expect("the endpoint still operates its signaling after the terminal failure");
    assert_eq!(lease.relay(), fixture_relay);
    operations
        .release(fixture_relay)
        .await
        .expect("relay release");
    fixture.close().await;
    assert_eq!(
        shared.first_error(),
        Some(StartupError::Close { stage: "mainline" }),
        "the retained close error stays recorded"
    );
}

/// Regression (first privileged punch dispatch): after startup the owner lives
/// in the maintenance task, so the retained composition must still report the
/// voted public address; without it the punch offers zero candidates.
#[tokio::test]
async fn public_address_follows_the_vote_watch_once_the_owner_moved_into_maintenance() {
    let mut maintenance = Maintenance::spawn_failing_for_tests();
    let (votes_tx, votes) = watch::channel::<Option<std::net::IpAddr>>(None);
    maintenance.votes = votes;
    let (owner_commands, _requests) = tokio::sync::mpsc::channel(1);
    let resources = super::super::SharedResources {
        shared: shared_with(StartupResources {
            endpoint: None,
            native_transferred: false,
            native_quiesced: false,
            maintenance: Some(maintenance),
            owner: None,
            withdrawal_done: false,
            ygg: None,
        }),
        owner_commands: owner_commands.downgrade(),
    };
    assert_eq!(resources.public_address(), None, "no vote yet");
    let vote: std::net::IpAddr = "203.0.113.2".parse().expect("documentation address");
    votes_tx.send_replace(Some(vote));
    assert_eq!(resources.public_address(), Some(vote));
    votes_tx.send_replace(None);
    assert_eq!(resources.public_address(), None, "a withdrawn vote is gone");
}

/// HINT-1: punch candidates fall back to the single-source hint while publication keeps reading
/// the confirmed vote only; a confirmed vote wins over the hint.
#[tokio::test]
async fn punch_address_prefers_the_confirmed_vote_and_falls_back_to_the_hint() {
    let mut maintenance = Maintenance::spawn_failing_for_tests();
    let (votes_tx, votes) = watch::channel::<Option<std::net::IpAddr>>(None);
    let (hint_tx, hint) = watch::channel::<Option<std::net::IpAddr>>(None);
    maintenance.votes = votes;
    maintenance.hint = hint;
    let (owner_commands, _requests) = tokio::sync::mpsc::channel(1);
    let resources = super::super::SharedResources {
        shared: shared_with(StartupResources {
            endpoint: None,
            native_transferred: false,
            native_quiesced: false,
            maintenance: Some(maintenance),
            owner: None,
            withdrawal_done: false,
            ygg: None,
        }),
        owner_commands: owner_commands.downgrade(),
    };
    assert_eq!(resources.punch_address(), None, "nothing observed yet");
    // OWN-ADDRESS-5: what a device sees adds its port only to an address that others confirm.
    let local: std::net::SocketAddr = "10.0.0.5:4000".parse().expect("a socket address");
    let outer = resources
        .outer_address()
        .expect("the maintenance is present");
    let see = |text: &str| {
        let peer = crate::identity::PeerKey::of(&crate::Identity::generate());
        let question = outer.ask(peer).expect("a new key is asked");
        question.finish(Ok(text.parse().expect("a socket address")));
    };
    see("8.9.10.11:5000");
    assert_eq!(
        resources.punch_candidates(local),
        [local],
        "nobody confirms"
    );
    let wildcard: std::net::SocketAddr = "0.0.0.0:4000".parse().expect("a socket address");
    // #1002: before that the address toward the router is offered alone, and answered alone only
    // to a peer beside it.
    let home = crate::network::home_address();
    let own = home.map(|home| std::net::SocketAddr::new(home.into(), 4000));
    let alone: Vec<_> = own.into_iter().collect();
    assert_eq!(resources.punch_candidates(wildcard), alone);
    let public = home.is_some_and(crate::config::address_scope::is_public_ipv4);
    if !public {
        let far = ["8.8.8.8:1".parse().expect("a socket address")];
        assert!(resources.answer_candidates(wildcard, &far).is_empty());
        assert!(resources.answer_candidates(wildcard, &[]).is_empty());
        assert_eq!(resources.answer_candidates(wildcard, &alone), alone);
    }
    for (confirmed, seen, offered) in [
        (
            "8.9.10.11",
            "8.9.10.11:5000",
            &["8.9.10.11:4000", "10.0.0.5:4000", "8.9.10.11:5000"][..],
        ),
        (
            "8.9.10.11",
            "8.9.10.11:4000",
            &["8.9.10.11:4000", "10.0.0.5:4000"],
        ),
        (
            "8.9.10.12",
            "8.9.10.11:5000",
            &["8.9.10.12:4000", "10.0.0.5:4000"],
        ),
    ] {
        see(seen);
        hint_tx.send_replace(Some(confirmed.parse().expect("an address")));
        let texts: Vec<String> = resources
            .punch_candidates(local)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(texts, offered, "confirmed {confirmed}, seen {seen}");
        assert_eq!(resources.public_address(), None, "it is never published");
    }
    // A socket on all addresses offers the one toward the router, after the public ones.
    let mut expected: Vec<std::net::SocketAddr> =
        vec!["8.9.10.12:4000".parse().expect("a socket address")];
    expected.extend(own);
    assert_eq!(resources.punch_candidates(wildcard), expected);
    assert_eq!(resources.answer_candidates(wildcard, &[]), expected);
    let hinted: std::net::IpAddr = "203.0.113.2".parse().expect("documentation address");
    hint_tx.send_replace(Some(hinted));
    assert_eq!(
        resources.punch_address(),
        Some(hinted),
        "the hint feeds punch"
    );
    assert_eq!(
        resources.public_address(),
        None,
        "the hint is never the published vote"
    );
    let confirmed: std::net::IpAddr = "203.0.113.3".parse().expect("documentation address");
    votes_tx.send_replace(Some(confirmed));
    assert_eq!(
        resources.punch_address(),
        Some(confirmed),
        "a confirmed vote wins"
    );
    assert_eq!(resources.public_address(), Some(confirmed));
}
