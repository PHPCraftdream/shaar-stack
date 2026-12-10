#![forbid(unsafe_code)]

use super::*;
use std::{error::Error, net::IpAddr};
use tokio::net::UdpSocket;

use crate::identity::PeerKey;

fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn key(seed: u8) -> PeerKey {
    PeerKey::from_bytes(identity(seed).public_key_bytes()).expect("public fixture key")
}

async fn bind(seed: u8, allowed: &[PeerKey], sessions: usize) -> Endpoint {
    Endpoint::bind(
        &identity(seed),
        "127.0.0.1:0".parse().unwrap(),
        Allowlist::new(allowed).unwrap(),
        Limits::new(sessions).unwrap(),
    )
    .await
    .expect("bind SDK endpoint")
}

#[test]
fn endpoint_stays_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Endpoint>();
}

#[test]
fn policy_bounds_and_native_address_denial() {
    for limit in [0, 33, usize::MAX] {
        assert!(matches!(
            Limits::new(limit),
            Err(NetworkError::InvalidLimits)
        ));
    }
    for limit in [1, 32] {
        assert_eq!(Limits::new(limit).unwrap().sessions, limit);
    }
    assert_eq!(Limits::default().sessions, 32);
    let a = key(67);
    let b = key(68);
    let list = Allowlist::new(&[b, a, b]).unwrap();
    assert!(list.contains(&a));
    assert!(list.contains(&b));
    assert!(!list.contains(&key(69)));
    assert!(!Allowlist::default().contains(&a));
    assert!(Allowlist::new(&[a; 256]).unwrap().contains(&a));
    assert!(matches!(
        Allowlist::new(&[a; 257]),
        Err(NetworkError::AllowlistTooLarge)
    ));
    for ip in ["fd15:70a:510b::1", "fd15:70a:510b:ffff:ffff:ffff:ffff:ffff"] {
        assert!(!policy::native_ip(ip.parse::<IpAddr>().unwrap()));
    }
    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "fd15:70a:510c::1"] {
        assert!(policy::native_ip(ip.parse::<IpAddr>().unwrap()));
    }
    for address in [
        "127.0.0.1:0",
        "0.0.0.0:1",
        "[::]:1",
        "224.0.0.1:1",
        "[ff02::1]:1",
        "255.255.255.255:1",
        "[fd15:70a:510b::1]:1",
    ] {
        assert!(!policy::dial_address(address.parse().unwrap()));
    }
    assert!(policy::dial_address("127.0.0.1:1".parse().unwrap()));
    assert!(NetworkError::Capacity.source().is_none());
    assert_eq!(
        NetworkError::AccessDenied.to_string(),
        "peer is not allowed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn authenticated_sessions_hold_slots_and_close_releases_udp_with_handles_alive() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(67, &[key(68)], 1).await;
        let client = bind(68, &[], 1).await;
        assert_eq!(server.id(), key(67));
        let server_address = server.local_addr();
        let client_address = client.local_addr();
        let (accepted, connected) =
            tokio::join!(server.accept(), client.connect(key(67), server_address));
        let accepted = accepted.unwrap();
        let connected = connected.unwrap();
        assert_eq!(accepted.peer_id(), key(68));
        assert_eq!(connected.peer_id(), key(67));
        assert_eq!(accepted.connection.alpn(), ALPN);
        assert_eq!(connected.connection.alpn(), ALPN);
        assert_eq!(server.slots.available_permits(), 0);
        assert_eq!(client.slots.available_permits(), 0);
        let observer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(matches!(
            client
                .connect(key(69), observer.local_addr().unwrap())
                .await,
            Err(NetworkError::Capacity)
        ));
        let mut packet = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), observer.recv_from(&mut packet))
                .await
                .is_err()
        );
        tokio::join!(server.close(), client.close());
        let _server_rebound = UdpSocket::bind(server_address)
            .await
            .expect("server UDP released");
        let _client_rebound = UdpSocket::bind(client_address)
            .await
            .expect("client UDP released");
        assert!(matches!(accepted.closed().await, NetworkError::Closed));
        assert!(matches!(connected.closed().await, NetworkError::Closed));
        drop((accepted, connected));
    })
    .await
    .expect("SDK sessions/shutdown deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn denied_peer_never_receives_an_inbound_session_and_releases_slot() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(67, &[key(69)], 1).await;
        let client = bind(68, &[], 1).await;
        let address = server.local_addr();
        let (accepted, connected) = tokio::join!(server.accept(), client.connect(key(67), address));
        assert!(matches!(accepted, Err(NetworkError::AccessDenied)));
        assert_eq!(server.slots.available_permits(), 1);
        if let Ok(session) = connected {
            assert!(matches!(session.closed().await, NetworkError::AccessDenied));
            session.close();
        }
        assert_eq!(client.slots.available_permits(), 1);
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("SDK access-denial deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_pinned_key_cannot_authenticate_the_real_server() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(67, &[key(68)], 1).await;
        let client = bind(68, &[], 1).await;
        let address = server.local_addr();
        let (accepted, connected) = tokio::join!(server.accept(), client.connect(key(69), address));
        assert!(connected.is_err());
        assert!(accepted.is_err());
        assert_eq!(client.slots.available_permits(), 1);
        assert_eq!(server.slots.available_permits(), 1);
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("SDK pinned-key rejection deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_outbound_handshake_returns_slot_after_observed_initial() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let client = bind(68, &[], 1).await;
        let observer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packet = [0u8; 2048];
        let mut attempt = Box::pin(client.connect(key(67), observer.local_addr().unwrap()));
        tokio::select! {
            result = &mut attempt => panic!("completed before any peer response: {result:?}"),
            packet = observer.recv_from(&mut packet) => assert!(packet.unwrap().0 >= 1200),
        }
        assert_eq!(client.slots.available_permits(), 0);
        drop(attempt);
        assert_eq!(client.slots.available_permits(), 1);
        client.close().await;
    })
    .await
    .expect("SDK cancelled handshake deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn inbound_handshake_deadline_returns_slot_without_a_completed_peer() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(67, &[key(68)], 1).await;
        let client = bind(68, &[], 1).await;
        let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packet = [0u8; 2048];
        let mut attempt = Box::pin(client.connect(key(67), proxy.local_addr().unwrap()));
        let size = tokio::select! {
            result = &mut attempt => panic!("completed before any peer response: {result:?}"),
            packet = proxy.recv_from(&mut packet) => packet.unwrap().0,
        };
        proxy
            .send_to(&packet[..size], server.local_addr())
            .await
            .unwrap();
        assert!(matches!(server.accept().await, Err(NetworkError::Deadline)));
        assert_eq!(server.slots.available_permits(), 1);
        drop(attempt);
        assert_eq!(client.slots.available_permits(), 1);
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("SDK stalled inbound handshake deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn saturated_inbound_is_refused_and_dropped_sessions_allow_a_new_peer() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(67, &[key(68), key(69)], 1).await;
        let first = bind(68, &[], 1).await;
        let next = bind(69, &[], 1).await;
        let address = server.local_addr();
        let (accepted, connected) = tokio::join!(server.accept(), first.connect(key(67), address));
        let accepted = accepted.unwrap();
        let connected = connected.unwrap();
        let (rejected, refused) = tokio::join!(server.accept(), next.connect(key(67), address));
        assert!(matches!(rejected, Err(NetworkError::Capacity)));
        assert!(refused.is_err());
        assert_eq!(next.slots.available_permits(), 1);
        accepted.close();
        connected.close();
        assert_eq!(server.slots.available_permits(), 1);
        assert_eq!(first.slots.available_permits(), 1);
        let (accepted, connected) = tokio::join!(server.accept(), next.connect(key(67), address));
        let accepted = accepted.unwrap();
        let connected = connected.unwrap();
        assert_eq!(accepted.peer_id(), key(69));
        drop((accepted, connected));
        tokio::join!(server.close(), first.close(), next.close());
    })
    .await
    .expect("SDK inbound saturation/reuse deadline");
}

/// Finding 3 regression: the native saturation preflight (`has_capacity`) refuses a connection
/// without charging or dropping a permit; only the first session's close returns the slot.
#[tokio::test(flavor = "multi_thread")]
async fn saturated_native_preflight_never_charges_or_drops_a_real_permit() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(76, &[key(77), key(78)], 1).await;
        let first = bind(77, &[], 1).await;
        let second = bind(78, &[], 1).await;
        let address = server.local_addr();
        let (accepted, connected) = tokio::join!(server.accept(), first.connect(key(76), address));
        let accepted = accepted.unwrap();
        let connected = connected.unwrap();
        assert_eq!(server.slots.available_permits(), 0);
        let (rejected, refused) = tokio::join!(server.accept(), second.connect(key(76), address));
        assert!(
            matches!(rejected, Err(NetworkError::Capacity)),
            "the saturated pool refuses the second native connection"
        );
        assert!(refused.is_err());
        assert_eq!(second.slots.available_permits(), 1);
        for _ in 0..10 {
            assert_eq!(server.slots.available_permits(), 0);
            tokio::task::yield_now().await;
        }
        accepted.close();
        connected.close();
        assert_eq!(server.slots.available_permits(), 1);
        let (accepted, connected) = tokio::join!(server.accept(), second.connect(key(76), address));
        let accepted = accepted.unwrap();
        let connected = connected.unwrap();
        assert_eq!(accepted.peer_id(), key(78));
        drop((accepted, connected));
        tokio::join!(server.close(), first.close(), second.close());
    })
    .await
    .expect("saturated native preflight deadline");
}

/// Finding 3 oracle complement: the preflight must not even TRANSIENTLY call
/// `admit()`; while armed, every successful `admit()` increments synchronously;
/// the read-only probe leaves the count at zero.
#[tokio::test(flavor = "multi_thread")]
async fn preflight_probe_is_read_only_and_never_holds_a_permit() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(79, &[key(80)], 2).await;
        let first = bind(80, &[], 1).await;
        let address = server.local_addr();
        let (accepted, connected) = tokio::join!(server.accept(), first.connect(key(79), address));
        let accepted = accepted.unwrap();
        let connected = connected.unwrap();
        assert_eq!(server.slots.available_permits(), 1);
        // A silent second peer: its Initial reaches the server through a one-way proxy.
        let second = bind(81, &[], 1).await;
        let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packet = [0u8; 2048];
        let mut attempt = Box::pin(second.connect(key(79), proxy.local_addr().unwrap()));
        let size = tokio::select! {
            result = &mut attempt => panic!("completed before any peer response: {result:?}"),
            packet = proxy.recv_from(&mut packet) => packet.unwrap().0,
        };
        proxy.send_to(&packet[..size], address).await.unwrap();
        let (probe_tx, probe_rx) = tokio::sync::oneshot::channel();
        let admit_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        super::preflight_oracle::arm_preflight_oracle_for_tests(
            address,
            probe_tx,
            Arc::clone(&admit_calls),
        );
        let slots = server.slots.clone();
        let handle = tokio::spawn(async move {
            // The silent peer answers nothing: the parked handshake ends at the deadline.
            let outcome = server.accept().await;
            let counted = admit_calls.load(std::sync::atomic::Ordering::SeqCst);
            super::preflight_oracle::disarm_preflight_oracle_for_tests();
            assert_eq!(counted, 0, "the preflight called admit() while armed");
            assert_eq!(slots.available_permits(), 1);
            assert!(
                matches!(outcome, Err(NetworkError::Deadline)),
                "the silent peer ends at the handshake deadline: {outcome:?}"
            );
            drop((accepted, connected));
            server.close().await;
        });
        // Bounded probe observation: the accept loop reaches the read-only probe.
        tokio::time::timeout(Duration::from_secs(10), probe_rx)
            .await
            .expect("the preflight probe signal arrives")
            .expect("the probe sender lives");
        // Await the deadline naturally: dropping `attempt` first cancels the
        // connect and can turn the Deadline outcome into a handshake error.
        handle.await.expect("the oracle accept task joins");
        drop(attempt);
        second.close().await;
        first.close().await;
    })
    .await
    .expect("read-only preflight oracle deadline");
}

/// A dropped accept future parks the attempt; a later call completes the same handshake.
#[tokio::test(flavor = "multi_thread")]
async fn dropped_accept_retains_the_in_flight_handshake() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(67, &[key(68)], 1).await;
        let client = bind(68, &[], 1).await;
        let address = server.local_addr();
        let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packet = [0u8; 2048];
        let mut attempt = Box::pin(client.connect(key(67), proxy.local_addr().unwrap()));
        let (size, peer) = tokio::select! {
            result = &mut attempt => panic!("completed before any peer response: {result:?}"),
            packet = proxy.recv_from(&mut packet) => packet.unwrap(),
        };
        proxy.send_to(&packet[..size], address).await.unwrap();
        let slots = server.slots.clone();
        let mut accept = Box::pin(server.accept());
        tokio::select! {
            result = &mut accept => panic!("completed without a reachable client: {result:?}"),
            _ = async {
                loop {
                    let (_, source) = proxy.recv_from(&mut packet).await.unwrap();
                    if source == address { break; }
                }
            } => {}
        }
        assert_eq!(slots.available_permits(), 1);
        drop(accept);
        assert_eq!(server.slots.available_permits(), 1);
        let relay = tokio::spawn(async move {
            let mut packet = [0u8; 2048];
            loop {
                let Ok((size, source)) = proxy.recv_from(&mut packet).await else {
                    break;
                };
                let target = if source == address { peer } else { address };
                if proxy.send_to(&packet[..size], target).await.is_err() {
                    break;
                }
            }
        });
        let (accepted, connected) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(server.accept(), &mut attempt)
        })
        .await
        .expect("retained handshake completes after the accept future was dropped");
        let accepted = accepted.unwrap();
        let connected = connected.unwrap();
        assert_eq!(accepted.peer_id(), key(68));
        assert_eq!(server.slots.available_permits(), 0);
        relay.abort();
        drop((accepted, connected, attempt));
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("SDK inbound accept-cancellation deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn silent_initial_does_not_stall_a_second_peer() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut server = bind(67, &[key(68)], 2).await;
        let legit = bind(68, &[], 1).await;
        let address = server.local_addr();
        let silent = bind(69, &[], 1).await;
        let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packet = [0u8; 2048];
        let mut attempt = Box::pin(silent.connect(key(67), proxy.local_addr().unwrap()));
        let size = tokio::select! {
            result = &mut attempt => panic!("completed before any peer response: {result:?}"),
            packet = proxy.recv_from(&mut packet) => packet.unwrap().0,
        };
        proxy.send_to(&packet[..size], address).await.unwrap();
        assert_eq!(server.slots.available_permits(), 2);
        let (accepted, connected) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server.accept(), legit.connect(key(67), address))
        })
        .await
        .expect("second peer admitted below the handshake deadline");
        let accepted = accepted.unwrap();
        let connected = connected.unwrap();
        assert_eq!(accepted.peer_id(), key(68));
        assert_eq!(accepted.connection.alpn(), ALPN);
        assert_eq!(server.slots.available_permits(), 1);
        drop((accepted, connected, attempt));
        tokio::join!(server.close(), legit.close(), silent.close());
    })
    .await
    .expect("silent-Initial concurrency deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_handshake_cap_bounds_silent_initials() {
    tokio::time::timeout(Duration::from_secs(60), async {
        const EXCESS: usize = 2;
        let mut server = bind(67, &[key(68)], 8).await;
        let address = server.local_addr();
        let cap = server.pending_cap;
        let count = cap + EXCESS;
        let mut silent_peers = Vec::new();
        for seed in 70..(70 + count as u8) {
            let client = bind(seed, &[], 1).await;
            let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut packet = [0u8; 2048];
            {
                let mut attempt = Box::pin(client.connect(key(67), proxy.local_addr().unwrap()));
                let size = tokio::select! {
                    result = &mut attempt => {
                        panic!("completed before any peer response: {result:?}")
                    }
                    packet = proxy.recv_from(&mut packet) => packet.unwrap().0,
                };
                proxy.send_to(&packet[..size], address).await.unwrap();
            }
            silent_peers.push((client, proxy));
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), server.accept()).await;
        assert_eq!(server.pending.len(), cap);
        assert_eq!(server.slots.available_permits(), 8);
        let direct = bind(68, &[], 1).await;
        let refused = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::select! {
                result = direct.connect(key(67), address) => result,
                accepted = server.accept() => panic!("unexpected admission: {accepted:?}"),
            }
        })
        .await
        .expect("over-cap attempt refused promptly");
        assert!(refused.is_err());
        assert_eq!(server.pending.len(), cap);
        drop(silent_peers);
        drop(refused);
        tokio::join!(server.close(), direct.close());
    })
    .await
    .expect("pending cap deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unoffered_alpn_cannot_produce_an_sdk_session() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let mut server = bind(67, &[key(68)], 1).await;
        let raw = iroh::Endpoint::builder(presets::Minimal)
            .secret_key(identity(68).transport_key())
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .unwrap();
        let remote =
            EndpointAddr::from_parts(key(67).to_iroh(), [TransportAddr::Ip(server.local_addr())]);
        let (accepted, connected) =
            tokio::join!(server.accept(), raw.connect(remote, b"shaar/tcp/1"));
        assert!(accepted.is_err());
        // The server only offers `shaar/tcp/2`: the dial fails while connecting.
        assert!(matches!(
            &connected,
            Err(iroh::endpoint::ConnectError::Connecting { .. })
        ));
        assert_eq!(server.slots.available_permits(), 1);
        tokio::join!(server.close(), raw.close());
    })
    .await
    .expect("SDK ALPN rejection deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_addresses_fail_before_admission_or_socket_binding() {
    let invalid = "[fd15:70a:510b::1]:0".parse().unwrap();
    assert!(matches!(
        Endpoint::bind(
            &identity(67),
            invalid,
            Allowlist::default(),
            Limits::default()
        )
        .await,
        Err(NetworkError::InvalidAddress)
    ));
    let client = bind(68, &[], 1).await;
    assert!(matches!(
        client.connect(key(67), "0.0.0.0:1".parse().unwrap()).await,
        Err(NetworkError::InvalidAddress)
    ));
    assert_eq!(client.slots.available_permits(), 1);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn backend_metadata_exhaustion_is_capacity_not_a_generic_connect_failure() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let inner = iroh::Endpoint::builder(presets::Minimal)
            .secret_key(identity(68).transport_key())
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .connection_limit(0)
            .bind()
            .await
            .unwrap();
        let address = inner.bound_sockets()[0];
        let client = Endpoint {
            inner,
            address,
            allowlist: Allowlist::default(),
            slots: Arc::new(Semaphore::new(1)),
            custom: None,
            pending_cap: 1,
            pending: Pending::new(),
        };
        let observer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(matches!(
            client
                .connect(key(67), observer.local_addr().unwrap())
                .await,
            Err(NetworkError::Capacity)
        ));
        assert_eq!(client.slots.available_permits(), 1);
        let mut bytes = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), observer.recv_from(&mut bytes))
                .await
                .is_err()
        );
        client.close().await;
    })
    .await
    .expect("SDK metadata capacity mapping deadline");
}

fn any_ip(port: u16) -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], port))
}

async fn bind_unspecified(seed: u8) -> Endpoint {
    Endpoint::bind(
        &identity(seed),
        any_ip(0),
        Allowlist::default(),
        Limits::new(1).unwrap(),
    )
    .await
    .expect("bind on the unspecified address")
}

#[test]
fn the_bind_attempts_follow_the_key_order_only_for_a_zero_port_off_loopback() {
    let who = identity(70);
    let order = ports::order(&who.public_key_bytes());
    let attempts = bind_attempts(&who, any_ip(0));
    assert_eq!(attempts.len(), ports::PORT_COUNT + 1);
    for (attempt, port) in attempts.iter().zip(order) {
        assert_eq!(*attempt, any_ip(port));
    }
    assert_eq!(
        *attempts.last().unwrap(),
        any_ip(0),
        "an ephemeral port is the last resort"
    );
    let lan = SocketAddr::from(([192, 0, 2, 10], 0));
    assert_eq!(bind_attempts(&who, lan)[0].ip(), lan.ip());
    // An explicit port and any loopback address are tried as they are.
    assert_eq!(bind_attempts(&who, any_ip(5000)), [any_ip(5000)]);
    let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
    assert_eq!(bind_attempts(&who, loopback), [loopback]);
}

#[test]
fn the_key_of_the_order_is_the_key_the_peers_dial() {
    let who = identity(71);
    assert_eq!(
        who.transport_key().public().as_bytes(),
        &who.public_key_bytes()
    );
}

#[tokio::test]
async fn a_zero_port_takes_a_port_this_case_does_not_hold_or_the_fallback() {
    let who = identity(72);
    let order = ports::order(&who.public_key_bytes());
    // Hold every port of the set this test can take (a port lost to a sibling is not probed again).
    let mut held = Vec::new();
    for &port in &order {
        if let Ok(socket) = UdpSocket::bind(any_ip(port)).await {
            held.push((port, socket));
        }
    }
    let endpoint = bind_unspecified(72).await;
    let port = endpoint.local_addr().port();
    assert!(
        !held.iter().any(|(held_port, _)| *held_port == port),
        "the endpoint took port {port}, which this test holds"
    );
    if held.len() == ports::PORT_COUNT {
        assert!(!ports::PORTS.contains(&port), "took held port {port}");
    }
    endpoint.close().await;
    drop(held);
}

#[tokio::test]
async fn a_busy_first_port_is_skipped_for_the_next_of_the_order() {
    let who = identity(73);
    let order = ports::order(&who.public_key_bytes());
    let blocker = UdpSocket::bind(any_ip(order[0])).await.ok();
    let endpoint = bind_unspecified(73).await;
    let port = endpoint.local_addr().port();
    if blocker.is_some() {
        assert_ne!(port, order[0], "the endpoint took the port this test holds");
    }
    let at = order.iter().position(|&candidate| candidate == port);
    if blocker.is_some() {
        assert!(
            at.is_none_or(|at| at >= 1),
            "port {port} is in the set at or before the skipped position"
        );
    }
    endpoint.close().await;
}

#[tokio::test]
async fn an_explicit_port_is_kept_and_a_full_set_falls_back_to_an_ephemeral_port() {
    let probe = UdpSocket::bind(any_ip(0)).await.unwrap();
    let explicit = probe.local_addr().unwrap().port();
    drop(probe);
    let kept = Endpoint::bind(
        &identity(74),
        any_ip(explicit),
        Allowlist::default(),
        Limits::new(1).unwrap(),
    )
    .await
    .expect("bind on an explicit port");
    assert_eq!(kept.local_addr().port(), explicit);
    kept.close().await;

    // With every port of the set held, the endpoint takes an ephemeral port: a
    // port this test could not hold may be free again by the fallback.
    let mut held = Vec::new();
    let mut busy = Vec::new();
    for &port in &ports::PORTS {
        match UdpSocket::bind(any_ip(port)).await {
            Ok(socket) => held.push(socket),
            Err(_) => busy.push(port),
        }
    }
    let fallback = bind_unspecified(75).await;
    let port = fallback.local_addr().port();
    assert!(
        !ports::PORTS.contains(&port) || busy.contains(&port),
        "port {port} is in the set, was held by this test \
         ({} held, {} busy), and the endpoint took it",
        held.len(),
        busy.len()
    );
    fallback.close().await;
    drop(held);
}
