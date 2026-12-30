//! The composed messenger Peer over the real loopback fixtures: record
//! resolution through the Server's own Mainline lookup, a Direct dial of the
//! found address, a key without a record, and a stopped Peer. The resolved
//! address dials only the Direct lane; key-directed punching, relay
//! negotiation and Yggdrasil standby for the dialed leg are not part of this
//! step.

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::messenger::{
    Probe, WAIT, assert_reply, composed_peer_server, key, start_composed_peer, start_peer,
    start_peer_at, stop, target, transit_seed,
};
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::startup::facade::{Peer, PeerError, PeerTarget, SdkError, Server, StreamPath};

/// Starts `server` as a Peer while capturing and acknowledging its first
/// signed publication; returns the Peer, the published item and the record's
/// native addresses in record order.
async fn start_recording(
    server: Server,
    bootstrap: &mut LoopbackPeer,
) -> (Peer, n0_mainline::MutableItem, Vec<SocketAddr>) {
    let mut starting = Box::pin(Peer::start(server));
    let mut capture = Box::pin(bootstrap.capture_put_record());
    let mut started = None;
    let mut held = None;
    timeout(WAIT * 4, async {
        while started.is_none() || held.is_none() {
            tokio::select! {
                result = &mut starting, if started.is_none() => {
                    started = Some(result.expect("the composed Peer starts"));
                }
                record = &mut capture, if held.is_none() => held = Some(record),
            }
        }
    })
    .await
    .expect("the composed Peer start and its first publication are both observed");
    drop(starting);
    drop(capture);
    let peer = started.expect("the start result is retained");
    let (source, transaction, signed, item) = held.expect("the first publication is captured");
    timeout(WAIT, bootstrap.acknowledge(source, &transaction))
        .await
        .expect("the first publication is acknowledged");
    let record = iroh_dns::endpoint_info::EndpointInfo::from_pkarr_signed_packet(&signed)
        .expect("the captured PUT is a signed endpoint record");
    let addresses = record.ip_addrs().copied().collect::<Vec<_>>();
    assert!(
        !addresses.is_empty(),
        "the published record carries the Server's native addresses"
    );
    (peer, item, addresses)
}

/// Answers every GET for `key` with the empty token-only reply, so the walk
/// completes as a real cache miss; other queries are answered as usual.
async fn empty_server(peer: &mut LoopbackPeer, key: &[u8; 32], served: &std::cell::Cell<u32>) {
    let target = n0_mainline::MutableItem::target_from_key(key, None);
    loop {
        let (source, transaction) = peer.capture_get(target).await;
        served.set(served.get() + 1);
        peer.reply_empty_get(source, &transaction).await;
    }
}

#[tokio::test]
async fn composed_peer_resolves_a_published_record_and_dials_the_found_address() {
    const A: u8 = 0x50;
    const B: u8 = 0x51;
    let mut bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = super::local_transit_listener_seed(transit_seed(3)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let (b_probe, _b_signal) = Probe::new(None);

    let b_server = composed_peer_server(
        B,
        vec![key(A)],
        b_probe.clone(),
        bootstrap_address,
        transit_port,
    );
    let (mut peer_b, item_b, expected) = start_recording(b_server, &mut bootstrap).await;
    let a_server = composed_peer_server(A, vec![key(B)], a_probe, bootstrap_address, transit_port);
    let mut peer_a = timeout(WAIT, Peer::start(a_server))
        .await
        .expect("the composed Peer A starts in time")
        .expect("the composed Peer A starts");

    let resolved = timeout(WAIT, async {
        tokio::select! {
            result = peer_a.resolve(key(B)) => result,
            _ = bootstrap.serve_record(&item_b) => {
                unreachable!("the record responder runs until the resolve completes")
            }
        }
    })
    .await
    .expect("the lookup finishes within the bound")
    .expect("B's published record resolves");
    assert!(!resolved.is_empty(), "B's record carries a native address");
    assert!(
        resolved.iter().all(|target| target.key() == key(B)),
        "every returned target carries B's key"
    );
    let addresses: Vec<SocketAddr> = resolved
        .iter()
        .map(|target| {
            target
                .address()
                .expect("a resolved target carries a native address")
        })
        .collect();
    assert_eq!(
        addresses, expected,
        "resolve returns exactly the record's addresses in record order"
    );
    let found = resolved[0];
    assert_eq!(
        found.address(),
        Some(expected[0]),
        "the found address is B's published native address"
    );

    let opened = timeout(WAIT, peer_a.connect(found))
        .await
        .expect("the open resolves in time")
        .expect("the composed Peer dials the resolved Direct target");
    assert_eq!(
        opened.path(),
        StreamPath::Native,
        "the resolved open is native"
    );
    let payload: &[u8] = b"A->B by resolved address";
    let mut stream = opened.into_stream();
    let exchange = async {
        stream.write_all(payload).await.expect("request write");
        stream.shutdown().await.expect("request finish");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("reply read");
        reply
    };
    let reply = timeout(WAIT, exchange)
        .await
        .expect("the exchange finishes in time");
    assert_reply(&reply, key(A), payload);
    assert_eq!(b_probe.hits(), 1, "B served A's resolved stream");

    stop(&mut peer_a).await;
    stop(&mut peer_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn composed_peer_reports_a_missing_record_as_not_found_without_dialing() {
    const A: u8 = 0x54;
    const ALLOWED: u8 = 0x55;
    const MISSING: u8 = 0x52;
    let mut bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = super::local_transit_listener_seed(transit_seed(4)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let mut peer = start_composed_peer(
        A,
        vec![key(ALLOWED)],
        a_probe,
        bootstrap_address,
        transit_port,
    )
    .await;
    let missing = key(MISSING);
    let served = std::cell::Cell::new(0_u32);
    let outcome = timeout(WAIT, async {
        tokio::select! {
            result = peer.resolve(missing) => result,
            _ = empty_server(&mut bootstrap, missing.as_bytes(), &served) => {
                unreachable!("the empty responder serves until the resolve completes")
            }
        }
    })
    .await
    .expect("the lookup finishes within the bound");
    assert!(
        matches!(outcome, Err(SdkError::Peer(PeerError::NotFound))),
        "unexpected outcome: {outcome:?}"
    );
    assert!(
        served.get() >= 1,
        "the walk issued a real GET before missing the record"
    );
    assert_eq!(
        peer.destination_count(),
        0,
        "a failed resolve registered no destination lane"
    );
    stop(&mut peer).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_stopped_peer_refuses_resolve_and_connect_with_closed() {
    const A: u8 = 0x53;
    const KEY: u8 = 0x56;
    let bootstrap = tokio::net::UdpSocket::bind(super::loopback())
        .await
        .expect("the bootstrap binds");
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().expect("bootstrap address")
    else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = super::local_transit_listener_seed(transit_seed(5)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let mut peer =
        start_composed_peer(A, Vec::new(), a_probe, bootstrap_address, transit_port).await;
    peer.request_stop();
    let resolved = timeout(WAIT, peer.resolve(key(KEY)))
        .await
        .expect("the stopped resolve resolves")
        .expect_err("a stopped Peer refuses resolve");
    assert!(
        matches!(resolved, SdkError::Closed),
        "unexpected resolve error: {resolved}"
    );
    let target = PeerTarget::direct(key(KEY), "127.0.0.1:9".parse().unwrap());
    let connected = timeout(WAIT, peer.connect(target))
        .await
        .expect("the stopped connect resolves")
        .expect_err("a stopped Peer refuses connect");
    assert!(
        matches!(connected, SdkError::Closed),
        "unexpected connect error: {connected}"
    );
    assert_eq!(
        peer.destination_count(),
        0,
        "neither call registered a destination"
    );
    timeout(WAIT, peer.wait())
        .await
        .expect("the joined stop resolves in time")
        .expect("the joined stop is clean");
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn peer_away_and_back_rebuilds_the_direct_lane() {
    const A: u8 = 0x57;
    const B: u8 = 0x58;
    let (a_probe, _a_signal) = Probe::new(None);
    let (b_probe, _b_signal) = Probe::new(None);
    let mut a = start_peer(A, vec![key(B)], a_probe).await;
    let mut b = start_peer(B, vec![key(A)], b_probe.clone()).await;
    // B's own bound address: the restarted B2 binds exactly it.
    let destination = target(&b);
    let bind = destination
        .address()
        .expect("a Direct target carries its address");

    let first: &[u8] = b"one";
    let opened = timeout(WAIT, a.connect(destination))
        .await
        .expect("the first open resolves in time")
        .expect("the first open reaches B");
    assert_eq!(opened.path(), StreamPath::Native);
    let mut stream = opened.into_stream();
    let exchange = async {
        stream.write_all(first).await.expect("the request write");
        stream.shutdown().await.expect("the request finish");
        let mut reply = Vec::new();
        stream
            .read_to_end(&mut reply)
            .await
            .expect("the reply read");
        reply
    };
    let reply = timeout(WAIT, exchange)
        .await
        .expect("the first exchange finishes in time");
    assert_reply(&reply, key(A), first);
    assert_eq!(b_probe.hits(), 1, "B served A's first stream");
    assert_eq!(a.lane_builds(key(B)), 1, "A built one Direct lane for B");
    assert_eq!(a.destination_count(), 1, "A registered B once");
    stop(&mut b).await;

    // Dead-peer open: the WAIT * 4 bound is only a deadlock guard, never an
    // oracle. The Direct Client role ended with B, so the lane-death path
    // answers PeerDown at once; a rebuild against a dead peer could spend the
    // Direct Client dial budget of three 12 s attempts, inside this bound.
    let away = timeout(WAIT * 4, a.connect(destination))
        .await
        .expect("the open to the away peer answers in time")
        .expect_err("the away peer cannot be reached");
    assert!(
        matches!(&away, SdkError::Peer(PeerError::PeerDown)),
        "the away peer answers PeerDown: {away}"
    );
    assert!(
        !matches!(&away, SdkError::Closed),
        "the away peer is not a generic Closed: {away}"
    );
    assert_eq!(a.destination_count(), 1, "the lane stays registered");

    let (b2_probe, _b2_signal) = Probe::new(None);
    let mut b2 = start_peer_at(B, vec![key(A)], b2_probe.clone(), bind).await;
    let second: &[u8] = b"two";
    let opened = timeout(WAIT, a.connect(destination))
        .await
        .expect("the rebuilt open resolves in time")
        .expect("the rebuilt lane reaches B again");
    assert_eq!(opened.path(), StreamPath::Native);
    let mut stream = opened.into_stream();
    let exchange = async {
        stream.write_all(second).await.expect("the request write");
        stream.shutdown().await.expect("the request finish");
        let mut reply = Vec::new();
        stream
            .read_to_end(&mut reply)
            .await
            .expect("the reply read");
        reply
    };
    let reply = timeout(WAIT, exchange)
        .await
        .expect("the second exchange finishes in time");
    assert_reply(&reply, key(A), second);
    assert_eq!(b2_probe.hits(), 1, "B2 served A's returning stream");
    assert_eq!(a.lane_builds(key(B)), 2, "A rebuilt the Direct lane once");
    stop(&mut a).await;
    stop(&mut b2).await;
}

mod control_stop;
mod forget;
mod key_only;
mod lookups;
mod rotation;
mod standby;

mod own_listener {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};

    use super::super::messenger::{
        Probe, WAIT, assert_reply, composed_server_in, key, stop, transit_seed,
    };
    use super::key_only::{bootstrap_loopback, exchange};
    use crate::config::Fallback;
    use crate::startup::facade::{Client, Peer, PeerKey, PeerTarget, Server, StreamPath};
    use crate::startup::resources::hidden_home;

    pub(super) async fn probe(from: &Peer, to: u8) {
        let composition = from.composition().expect("a composed Peer");
        let reached = composition.ygg_bridge_probe_for_tests(*key(to).as_bytes(), WAIT);
        tokio::time::timeout(WAIT, reached)
            .await
            .expect("the probe ends in time")
            .expect("the Peer answers over Yggdrasil");
    }

    pub(super) fn builder(
        tag: u8,
        allowed: Vec<PeerKey>,
        bootstrap: SocketAddr,
        listen: SocketAddr,
        peers: Vec<String>,
        probe: Probe,
    ) -> crate::startup::facade::ServerBuilder {
        use crate::config::PublishAddress;
        use crate::startup::facade::{AllowList, Network, NetworkSpec};
        Server::builder(super::super::messenger::marked(tag))
            .allow(AllowList::new(allowed).expect("listener allowlist is valid"))
            .handler(super::super::messenger::handler(probe))
            .network(Network::Custom(NetworkSpec {
                bootstrap: vec![bootstrap.to_string()],
                ygg_peers: peers,
                ygg_listen: Some(vec![format!("tcp://{listen}")]),
                ygg_listen_keys: None,
                ygg_advertise: None,
                bootstrap_dns: None,
                pkarr_relays: None,
                relay: None,
            }))
            .fallback(Fallback::Standby)
            .publish_address(PublishAddress::Off)
    }

    pub(super) fn server(
        tag: u8,
        allowed: Vec<PeerKey>,
        bootstrap: SocketAddr,
        listen: SocketAddr,
        peers: Vec<String>,
        probe: Probe,
        log_lines: Option<Arc<Mutex<Vec<String>>>>,
    ) -> Server {
        let builder = builder(tag, allowed, bootstrap, listen, peers, probe);
        let builder = if let Some(lines) = log_lines {
            builder
                .log_sink(move |line: &str| lines.lock().expect("log lines").push(line.to_owned()))
        } else {
            builder
        };
        builder.build().expect("listener Server builds")
    }

    pub(super) async fn socket() -> (tokio::net::TcpListener, SocketAddr) {
        let socket = tokio::time::timeout(
            WAIT,
            tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)),
        )
        .await
        .expect("listener bind resolves")
        .expect("loopback listener binds");
        let address = socket.local_addr().expect("listener address");
        (socket, address)
    }

    #[tokio::test]
    async fn own_listener_accepts_a_client_with_only_the_server_as_ygg_peer() {
        const SERVER: u8 = 241;
        const CLIENT: u8 = 242;
        let (bootstrap, bootstrap_address) = bootstrap_loopback().await;
        let (socket, address) = socket().await;
        drop(socket);
        let (served_probe, mut served_rx) = Probe::new(None);
        let mut server = super::standby::started(server(
            SERVER,
            vec![key(CLIENT)],
            bootstrap_address.into(),
            address,
            vec![],
            served_probe,
            None,
        ))
        .await;
        let _silent = super::standby::silent_punch(&server);
        let client = Client::builder(super::super::messenger::marked(CLIENT), key(SERVER))
            .network(crate::startup::facade::Network::Custom(
                crate::startup::facade::NetworkSpec {
                    bootstrap: vec![bootstrap_address.to_string()],
                    ygg_peers: vec![format!("tcp://{address}")],
                    ygg_listen: None,
                    ygg_listen_keys: None,
                    ygg_advertise: None,
                    bootstrap_dns: None,
                    pkarr_relays: None,
                    relay: None,
                },
            ))
            .fallback(Fallback::Standby)
            .build()
            .expect("standalone Client builds");
        let listener = tokio::time::timeout(WAIT, client.start())
            .await
            .expect("Client starts in time")
            .expect("Client starts");
        let asked = std::time::Instant::now();
        let opened = tokio::time::timeout(WAIT, listener.connect_with_path())
            .await
            .expect("standby connect resolves")
            .expect("client reaches listening Server");
        assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
        // One attempt of 3 s is enough; a lost first flight costs it and the pause of 4 s after it.
        let took = asked.elapsed();
        assert!(took < std::time::Duration::from_secs(4), "{took:?}");
        let payload = b"listener only";
        assert_reply(&exchange(opened, payload).await, key(CLIENT), payload);
        assert_eq!(
            tokio::time::timeout(WAIT, served_rx.recv())
                .await
                .expect("handler observed"),
            Some(key(CLIENT)),
        );
        tokio::time::timeout(WAIT, listener.shutdown())
            .await
            .expect("Client shuts down")
            .expect("Client shutdown succeeds");
        stop(&mut server).await;
        drop(bootstrap);
    }

    #[tokio::test]
    async fn two_standby_devices_reach_each_other_through_a_peerless_listening_server() {
        const SERVER: u8 = 243;
        const A: u8 = 244;
        const B: u8 = 245;
        let (bootstrap, bootstrap_address) = bootstrap_loopback().await;
        let (socket, address) = socket().await;
        drop(socket);
        let (served_probe, mut served_rx) = Probe::new(None);
        let mut transit_server = super::standby::started(server(
            SERVER,
            vec![key(A), key(B)],
            bootstrap_address.into(),
            address,
            vec![],
            served_probe,
            None,
        ))
        .await;
        let (a_probe, _) = Probe::new(None);
        hidden_home::hide(key(A));
        let mut a = super::standby::started(composed_server_in(
            Fallback::Standby,
            A,
            vec![key(B)],
            a_probe,
            bootstrap_address,
            address.port(),
        ))
        .await;
        let (b_probe, mut b_served) = Probe::new(None);
        let mut b = super::standby::started(composed_server_in(
            Fallback::Standby,
            B,
            vec![key(A)],
            b_probe,
            bootstrap_address,
            address.port(),
        ))
        .await;
        let _silent = super::standby::silent_punch(&b);
        probe(&a, B).await;
        let opened = tokio::time::timeout(WAIT, a.connect(PeerTarget::by_key(key(B))))
            .await
            .expect("standby connect resolves")
            .expect("A reaches B through listener");
        assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
        assert_reply(
            &exchange(opened, b"two devices via transit").await,
            key(A),
            b"two devices via transit",
        );
        assert_eq!(
            tokio::time::timeout(WAIT, b_served.recv())
                .await
                .expect("B handler observed"),
            Some(key(A)),
        );
        assert!(
            served_rx.try_recv().is_err(),
            "transit handler did not serve A"
        );
        stop(&mut a).await;
        stop(&mut b).await;
        stop(&mut transit_server).await;
        drop(bootstrap);
    }

    #[tokio::test]
    async fn busy_listener_still_routes_outbound_through_local_transit() {
        const SERVER: u8 = 246;
        const CLIENT: u8 = 247;
        let (bootstrap, bootstrap_address) = bootstrap_loopback().await;
        let (transit, transit_port) =
            super::super::local_transit_listener_seed(transit_seed(93)).await;
        let (busy_socket, busy_address) = socket().await;
        let (served_probe, mut served) = Probe::new(None);
        let logs = Arc::new(Mutex::new(Vec::new()));
        let mut server_peer = super::standby::started(server(
            SERVER,
            vec![key(CLIENT)],
            bootstrap_address.into(),
            busy_address,
            vec![format!("tcp://{}:{transit_port}", Ipv4Addr::LOCALHOST)],
            served_probe,
            Some(Arc::clone(&logs)),
        ))
        .await;
        let (client_probe, _) = Probe::new(None);
        hidden_home::hide(key(CLIENT));
        let mut client = super::standby::started(composed_server_in(
            Fallback::Standby,
            CLIENT,
            vec![key(SERVER)],
            client_probe,
            bootstrap_address,
            transit_port,
        ))
        .await;
        let _silent = super::standby::silent_punch(&server_peer);
        probe(&client, SERVER).await;
        let opened = tokio::time::timeout(WAIT, client.connect(PeerTarget::by_key(key(SERVER))))
            .await
            .expect("standby connect resolves")
            .expect("busy-bind Server reachable");
        assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
        assert_reply(
            &exchange(opened, b"outbound survives bind failure").await,
            key(CLIENT),
            b"outbound survives bind failure",
        );
        assert_eq!(
            tokio::time::timeout(WAIT, served.recv())
                .await
                .expect("handler observed"),
            Some(key(CLIENT)),
        );
        {
            let lines = logs.lock().expect("captured server logs");
            let outcomes: Vec<_> = lines
                .iter()
                .filter(|line| line.contains("ygg listener"))
                .map(String::as_str)
                .collect();
            assert_eq!(
                outcomes.as_slice(),
                ["shaar-server: ygg listener outcome=bind-failed"],
                "observed listener outcomes: {outcomes:?}",
            );
        }
        let node = server_peer.server_control().node();
        assert_eq!(node.borrow().yggdrasil, crate::ListenerState::BindFailed);
        assert!(server_peer.relay().is_none());
        stop(&mut client).await;
        stop(&mut server_peer).await;
        drop(busy_socket);
        tokio::time::timeout(WAIT, transit.close())
            .await
            .expect("transit closes in time")
            .expect("transit closes");
        drop(bootstrap);
    }
}
