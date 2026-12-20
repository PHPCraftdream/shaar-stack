//! The composed messenger Peer over the real loopback fixtures: record
//! resolution through the Server's own Mainline lookup, a Direct dial of the
//! found address, a key without a record, and a stopped Peer. The resolved
//! address dials only the Direct lane; key-directed punching, relay
//! negotiation and Yggdrasil standby for the dialed leg are not part of this
//! step.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::messenger::{
    Probe, WAIT, assert_reply, composed_peer_server, key, start_composed_peer, start_peer,
    start_peer_at, stop, transit_seed,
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
                result = &mut starting, if started.is_none() => started = Some(result),
                record = &mut capture, if held.is_none() => held = Some(record),
            }
        }
    })
    .await
    .expect("the composed Peer start and its first publication are both observed");
    drop(starting);
    drop(capture);
    let peer = started
        .expect("the start result is retained")
        .expect("the composed Peer starts");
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
    let reservation =
        std::net::UdpSocket::bind("127.0.0.1:0").expect("the direct destination port reserves");
    let port = reservation
        .local_addr()
        .expect("the reserved loopback address")
        .port();
    drop(reservation);
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let (a_probe, _a_signal) = Probe::new(None);
    let (b_probe, _b_signal) = Probe::new(None);
    let mut a = start_peer(A, vec![key(B)], a_probe).await;
    let mut b = start_peer_at(B, vec![key(A)], b_probe.clone(), bind).await;
    let destination = PeerTarget::direct(key(B), bind);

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

mod key_only;
