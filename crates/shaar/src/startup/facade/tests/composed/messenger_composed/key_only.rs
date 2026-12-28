//! The key-only messenger lane (MES-1c): a composed Peer dials another
//! composed Server by key alone through the live Server's attached Client
//! role, native only, with Direct targets unchanged.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::super::messenger::{
    Probe, WAIT, assert_reply, composed_peer_server, key, start_composed_peer, start_peer, stop,
    transit_seed,
};
use super::{empty_server, start_recording};
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::startup::facade::{
    MAX_PEERS, OpenedStream, Peer, PeerError, PeerKey, PeerTarget, SdkError, StreamPath,
};

/// The loopback-reachable form of a bound native address.
pub(super) fn loopback_of(address: SocketAddr) -> SocketAddr {
    if address.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
    } else {
        address
    }
}

/// An owned loopback Mainline bootstrap and its IPv4 socket address.
pub(super) async fn bootstrap_loopback() -> (LoopbackPeer, SocketAddrV4) {
    let bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    (bootstrap, address)
}

/// Serves `item` to one by-key connect and returns its outcome inside four times [`WAIT`]
/// (the lookup, the candidate walk and the handshake have product bounds of 30, 20 and 10 s).
pub(super) async fn connect_by_key(
    peer: &Peer,
    destination: PeerKey,
    bootstrap: &mut LoopbackPeer,
    item: &n0_mainline::MutableItem,
) -> Result<OpenedStream, SdkError> {
    timeout(WAIT * 4, async {
        tokio::select! {
            result = peer.connect(PeerTarget::by_key(destination)) => result,
            _ = bootstrap.serve_record(item) => {
                unreachable!("the record responder serves until the connect resolves")
            }
        }
    })
    .await
    .expect("the by-key connect resolves in time")
}

/// Writes one request, finishes it and reads the full reply under [`WAIT`].
pub(super) async fn exchange(opened: OpenedStream, payload: &[u8]) -> Vec<u8> {
    let mut stream = opened.into_stream();
    let io = async {
        stream.write_all(payload).await.expect("the request write");
        stream.shutdown().await.expect("the request finish");
        let mut reply = Vec::new();
        stream
            .read_to_end(&mut reply)
            .await
            .expect("the reply read");
        reply
    };
    timeout(WAIT, io)
        .await
        .expect("the stream exchange finishes in time")
}

#[tokio::test]
async fn composed_peer_boots_without_destinations_or_attach_guards() {
    const A: u8 = 60;
    let (bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(6)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let mut a = start_composed_peer(A, Vec::new(), a_probe, bootstrap_address, transit_port).await;
    assert_eq!(a.key(), key(A));
    assert!(
        a.local_addr().is_some(),
        "the composed Server has a bound address"
    );
    assert_eq!(a.destination_count(), 0);
    assert_eq!(a.attach_count(), Some(0));
    stop(&mut a).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_composed_peer_dials_a_record_found_key_natively() {
    const A: u8 = 61;
    const B: u8 = 62;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(7)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let (b_probe, mut b_signal) = Probe::new(None);
    let b_server = composed_peer_server(
        B,
        vec![key(A)],
        b_probe.clone(),
        bootstrap_address,
        transit_port,
    );
    let (mut peer_b, item_b, _expected) = start_recording(b_server, &mut bootstrap).await;
    let a_server = composed_peer_server(A, vec![key(B)], a_probe, bootstrap_address, transit_port);
    let mut peer_a = timeout(WAIT, Peer::start(a_server))
        .await
        .expect("the composed Peer A starts in time")
        .expect("the composed Peer A starts");
    let opened = connect_by_key(&peer_a, key(B), &mut bootstrap, &item_b)
        .await
        .expect("A dials B by key alone");
    assert_eq!(opened.path(), StreamPath::Native);
    let payload: &[u8] = b"key-only hello";
    let reply = exchange(opened, payload).await;
    assert_reply(&reply, key(A), payload);
    assert_eq!(b_probe.hits(), 1, "B's handler served A once");
    assert_eq!(b_signal.try_recv().expect("one handler entry"), key(A));
    assert!(matches!(
        b_signal.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(peer_a.destination_count(), 1);
    assert_eq!(peer_a.attach_count(), Some(1));
    stop(&mut peer_a).await;
    stop(&mut peer_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_composed_peer_dials_two_keys_and_keeps_the_destination_bound() {
    const A: u8 = 63;
    const B: u8 = 64;
    const C: u8 = 65;
    const FRESH: u8 = 97;
    const RESERVED: [u8; 14] = [76, 77, 78, 79, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96];
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(8)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let (b_probe, _b_signal) = Probe::new(None);
    let (c_probe, _c_signal) = Probe::new(None);
    let b_server = composed_peer_server(B, vec![key(A)], b_probe, bootstrap_address, transit_port);
    let (mut peer_b, item_b, _expected_b) = start_recording(b_server, &mut bootstrap).await;
    let c_server = composed_peer_server(C, vec![key(A)], c_probe, bootstrap_address, transit_port);
    let (mut peer_c, item_c, _expected_c) = start_recording(c_server, &mut bootstrap).await;
    let a_server = composed_peer_server(
        A,
        vec![key(B), key(C)],
        a_probe,
        bootstrap_address,
        transit_port,
    );
    let mut peer_a = timeout(WAIT, Peer::start(a_server))
        .await
        .expect("the composed Peer A starts in time")
        .expect("the composed Peer A starts");
    let opened_b = connect_by_key(&peer_a, key(B), &mut bootstrap, &item_b)
        .await
        .expect("A dials B by key");
    assert_eq!(opened_b.path(), StreamPath::Native);
    drop(opened_b);
    let opened_c = connect_by_key(&peer_a, key(C), &mut bootstrap, &item_c)
        .await
        .expect("A dials C by key");
    assert_eq!(opened_c.path(), StreamPath::Native);
    drop(opened_c);
    assert_eq!(peer_a.destination_count(), 2);
    assert_eq!(peer_a.attach_count(), Some(2));
    for tag in RESERVED {
        peer_a
            .reserve_destination(key(tag))
            .expect("a reserved destination registers below the bound");
    }
    assert_eq!(MAX_PEERS, 16);
    assert_eq!(peer_a.destination_count(), MAX_PEERS);
    let refused = timeout(WAIT, peer_a.connect(PeerTarget::by_key(key(FRESH))))
        .await
        .expect("the limit refusal never hangs")
        .expect_err("the seventeenth destination is refused");
    assert!(
        matches!(
            &refused,
            SdkError::Peer(PeerError::LimitReached { limit }) if *limit == MAX_PEERS
        ),
        "unexpected refusal: {refused}"
    );
    assert_eq!(peer_a.destination_count(), 16);
    stop(&mut peer_a).await;
    stop(&mut peer_b).await;
    stop(&mut peer_c).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_by_key_dial_refused_by_the_allowlist_is_a_typed_forward_error() {
    const A: u8 = 66;
    const B: u8 = 67;
    const OTHER: u8 = 98;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(9)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let (b_probe, mut b_signal) = Probe::new(None);
    let b_server = composed_peer_server(
        B,
        vec![key(OTHER)],
        b_probe.clone(),
        bootstrap_address,
        transit_port,
    );
    let (mut peer_b, item_b, _expected) = start_recording(b_server, &mut bootstrap).await;
    let a_server = composed_peer_server(A, vec![key(B)], a_probe, bootstrap_address, transit_port);
    let mut peer_a = timeout(WAIT, Peer::start(a_server))
        .await
        .expect("the composed Peer A starts in time")
        .expect("the composed Peer A starts");
    let error = connect_by_key(&peer_a, key(B), &mut bootstrap, &item_b)
        .await
        .expect_err("B's allowlist must refuse A");
    assert!(
        matches!(&error, SdkError::AccessDenied | SdkError::Forward(_)),
        "the refusal is a typed denial or forward error: {error:?}"
    );
    assert_eq!(b_probe.hits(), 0, "B's handler never saw A");
    assert!(matches!(
        b_signal.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(peer_a.destination_count(), 1);
    assert_eq!(peer_a.attach_count(), Some(1));
    stop(&mut peer_a).await;
    stop(&mut peer_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn two_sequential_by_key_opens_reuse_one_attached_lane() {
    const A: u8 = 68;
    const B: u8 = 69;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(10)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let (b_probe, _b_signal) = Probe::new(None);
    let b_server = composed_peer_server(
        B,
        vec![key(A)],
        b_probe.clone(),
        bootstrap_address,
        transit_port,
    );
    let (mut peer_b, item_b, _expected) = start_recording(b_server, &mut bootstrap).await;
    let a_server = composed_peer_server(A, vec![key(B)], a_probe, bootstrap_address, transit_port);
    let mut peer_a = timeout(WAIT, Peer::start(a_server))
        .await
        .expect("the composed Peer A starts in time")
        .expect("the composed Peer A starts");
    let opened = connect_by_key(&peer_a, key(B), &mut bootstrap, &item_b)
        .await
        .expect("the first by-key open succeeds");
    assert_eq!(opened.path(), StreamPath::Native);
    assert_eq!(opened.path().to_string(), "native");
    let first: &[u8] = b"native reuse one";
    let reply = exchange(opened, first).await;
    assert_reply(&reply, key(A), first);
    let opened = timeout(WAIT, peer_a.connect(PeerTarget::by_key(key(B))))
        .await
        .expect("the second by-key connect resolves in time")
        .expect("the reused attached lane opens");
    assert_eq!(opened.path(), StreamPath::Native);
    assert_eq!(opened.path().to_string(), "native");
    let second: &[u8] = b"native reuse two";
    let reply = exchange(opened, second).await;
    assert_reply(&reply, key(A), second);
    assert_eq!(b_probe.hits(), 2, "B's handler served both streams");
    assert_eq!(peer_a.destination_count(), 1);
    assert_eq!(peer_a.attach_count(), Some(1));
    stop(&mut peer_a).await;
    stop(&mut peer_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_clean_stop_releases_the_attached_guard_and_keeps_the_destination() {
    const A: u8 = 70;
    const B: u8 = 71;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(11)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let (b_probe, _b_signal) = Probe::new(None);
    let b_server = composed_peer_server(B, vec![key(A)], b_probe, bootstrap_address, transit_port);
    let (mut peer_b, item_b, _expected) = start_recording(b_server, &mut bootstrap).await;
    let a_server = composed_peer_server(A, vec![key(B)], a_probe, bootstrap_address, transit_port);
    let mut peer_a = timeout(WAIT, Peer::start(a_server))
        .await
        .expect("the composed Peer A starts in time")
        .expect("the composed Peer A starts");
    let opened = connect_by_key(&peer_a, key(B), &mut bootstrap, &item_b)
        .await
        .expect("A dials B by key");
    assert_eq!(opened.path(), StreamPath::Native);
    peer_a.request_stop();
    let joined = timeout(WAIT, peer_a.wait())
        .await
        .expect("the joined stop resolves in time");
    assert!(
        matches!(&joined, Ok(())),
        "the joined stop is clean: {joined:?}"
    );
    assert_eq!(peer_a.attach_count(), Some(0));
    assert_eq!(peer_a.destination_count(), 1);
    drop(opened);
    stop(&mut peer_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn typed_refusals_keep_direct_and_composed_missing_key_paths_distinct() {
    const DIRECT: u8 = 72;
    const COMPOSED: u8 = 73;
    const MISSING: u8 = 99;
    let (direct_probe, _direct_signal) = Probe::new(None);
    let mut direct = start_peer(DIRECT, Vec::new(), direct_probe).await;
    let refused = timeout(WAIT, direct.connect(PeerTarget::by_key(key(MISSING))))
        .await
        .expect("the Direct refusal resolves in time")
        .expect_err("a Direct Peer refuses a key-only target");
    assert!(
        matches!(&refused, SdkError::Peer(PeerError::NotComposed)),
        "unexpected refusal: {refused}"
    );
    assert_eq!(direct.destination_count(), 0, "nothing was registered");
    stop(&mut direct).await;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(12)).await;
    let (composed_probe, _composed_signal) = Probe::new(None);
    let mut composed = start_composed_peer(
        COMPOSED,
        Vec::new(),
        composed_probe,
        bootstrap_address,
        transit_port,
    )
    .await;
    let missing = key(MISSING);
    let served = std::cell::Cell::new(0_u32);
    let outcome = timeout(WAIT, async {
        tokio::select! {
            result = composed.connect(PeerTarget::by_key(missing)) => result,
            _ = empty_server(&mut bootstrap, missing.as_bytes(), &served) => {
                unreachable!("the empty responder serves until the connect resolves")
            }
        }
    })
    .await
    .expect("the missing-key connect resolves in time");
    assert!(
        matches!(&outcome, Err(SdkError::Peer(PeerError::NotFound))),
        "unexpected outcome: {outcome:?}"
    );
    assert!(served.get() >= 1, "the walk issued a real GET");
    assert_eq!(
        composed.destination_count(),
        0,
        "a failed first build frees its slot"
    );
    assert_eq!(composed.attach_count(), Some(0));
    let after_first = served.get();
    let again = timeout(WAIT, async {
        tokio::select! {
            result = composed.connect(PeerTarget::by_key(missing)) => result,
            _ = empty_server(&mut bootstrap, missing.as_bytes(), &served) => {
                unreachable!("the empty responder serves until the connect resolves")
            }
        }
    })
    .await
    .expect("the second missing-key connect resolves in time");
    assert!(
        matches!(&again, Err(SdkError::Peer(PeerError::NotFound))),
        "unexpected second outcome: {again:?}"
    );
    assert!(served.get() > after_first, "the second call walks again");
    assert_eq!(
        composed.destination_count(),
        0,
        "a failed first build frees its slot"
    );
    assert_eq!(composed.attach_count(), Some(0));
    stop(&mut composed).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_direct_target_from_a_composed_peer_stays_direct_and_leaves_the_gate_zero() {
    const A: u8 = 74;
    const B: u8 = 75;
    let (bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(13)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let (b_probe, mut b_signal) = Probe::new(None);
    let mut a =
        start_composed_peer(A, vec![key(B)], a_probe, bootstrap_address, transit_port).await;
    let mut b = start_peer(B, vec![key(A)], b_probe.clone()).await;
    let address = loopback_of(b.local_addr().expect("B has a bound address"));
    let opened = timeout(WAIT, a.connect(PeerTarget::direct(key(B), address)))
        .await
        .expect("the Direct open resolves in time")
        .expect("the composed Peer dials the Direct target");
    assert_eq!(opened.path(), StreamPath::Native);
    let payload: &[u8] = b"composed peer direct target";
    let reply = exchange(opened, payload).await;
    assert_reply(&reply, key(A), payload);
    assert_eq!(b_probe.hits(), 1, "B's handler served A once");
    assert_eq!(b_signal.try_recv().expect("one handler entry"), key(A));
    assert_eq!(a.attach_count(), Some(0));
    stop(&mut a).await;
    stop(&mut b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn failed_first_builds_never_exhaust_the_destination_bound() {
    const A: u8 = 76;
    const MISSING_A: u8 = 99;
    const MISSING_B: u8 = 100;
    // Fifteen reserved slots leave exactly two free slots under MAX_PEERS.
    const RESERVED: [u8; 15] = [77, 78, 79, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 101, 102];
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(14)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let mut peer_a =
        start_composed_peer(A, Vec::new(), a_probe, bootstrap_address, transit_port).await;
    for tag in RESERVED {
        peer_a
            .reserve_destination(key(tag))
            .expect("a reserved destination registers below the bound");
    }
    assert_eq!(MAX_PEERS, 16);
    assert_eq!(peer_a.destination_count(), MAX_PEERS - 1);
    let served_a = std::cell::Cell::new(0_u32);
    let missing_a = key(MISSING_A);
    let first = timeout(WAIT, async {
        tokio::select! {
            result = peer_a.connect(PeerTarget::by_key(missing_a)) => result,
            _ = empty_server(&mut bootstrap, missing_a.as_bytes(), &served_a) => {
                unreachable!("the empty responder serves until the connect resolves")
            }
        }
    })
    .await
    .expect("the first missing-key connect resolves in time");
    assert!(
        matches!(&first, Err(SdkError::Peer(PeerError::NotFound))),
        "the first missing key answers NotFound, never LimitReached: {first:?}"
    );
    assert_eq!(
        peer_a.destination_count(),
        MAX_PEERS - 1,
        "the failed first build freed its slot"
    );
    let served_b = std::cell::Cell::new(0_u32);
    let missing_b = key(MISSING_B);
    let second = timeout(WAIT, async {
        tokio::select! {
            result = peer_a.connect(PeerTarget::by_key(missing_b)) => result,
            _ = empty_server(&mut bootstrap, missing_b.as_bytes(), &served_b) => {
                unreachable!("the empty responder serves until the connect resolves")
            }
        }
    })
    .await
    .expect("the second missing-key connect resolves in time");
    assert!(
        matches!(&second, Err(SdkError::Peer(PeerError::NotFound))),
        "the second missing key also answers NotFound: {second:?}"
    );
    assert_eq!(
        peer_a.destination_count(),
        MAX_PEERS - 1,
        "both failed first builds freed their slots"
    );
    stop(&mut peer_a).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

/// Turns red if a lane keeps dialing the addresses of its one lookup (PDN-8). A's bootstrap
/// serves A the captured records; each B publishes to a bootstrap of its own.
#[tokio::test]
async fn a_lane_that_lost_its_peer_follows_the_new_record_without_a_forget() {
    const A: u8 = 180;
    const B: u8 = 181;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (mut first_dht, first_address) = bootstrap_loopback().await;
    let (mut second_dht, second_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(44)).await;
    let (first_probe, _first_signal) = Probe::new(None);
    let first = composed_peer_server(B, vec![key(A)], first_probe, first_address, transit_port);
    let (mut first_b, first_item, _) = start_recording(first, &mut first_dht).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let mut a =
        start_composed_peer(A, vec![key(B)], a_probe, bootstrap_address, transit_port).await;
    let opened = connect_by_key(&a, key(B), &mut bootstrap, &first_item)
        .await
        .expect("A dials the first B by key");
    assert_reply(&exchange(opened, b"first").await, key(A), b"first");
    stop(&mut first_b).await;

    let (second_probe, _second_signal) = Probe::new(None);
    let second = composed_peer_server(B, vec![key(A)], second_probe, second_address, transit_port);
    let (mut second_b, second_item, _) = start_recording(second, &mut second_dht).await;
    let moved = async {
        loop {
            // Opens fail until the lane has looked the record up again.
            match a.connect(PeerTarget::by_key(key(B))).await {
                Ok(opened) => break opened,
                Err(SdkError::Forward(_)) => {}
                Err(other) => panic!("the lane must stay: {other:?}"),
            }
        }
    };
    let opened = timeout(WAIT * 4, async {
        tokio::select! {
            opened = moved => opened,
            _ = bootstrap.serve_record(&second_item) => {
                unreachable!("the record responder serves until the lane is back")
            }
        }
    })
    .await
    .expect("the lane reaches the moved B in time");
    assert_eq!(opened.path(), StreamPath::Native);
    assert_reply(&exchange(opened, b"moved").await, key(A), b"moved");
    assert_eq!(a.lane_builds(key(B)), 1, "the same lane");
    assert_eq!(a.destination_count(), 1);
    assert_eq!(a.attach_count(), Some(1));

    // The next loss asks again, with no open. This link has lasted, so the gap is short.
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    stop(&mut second_b).await;
    let target = n0_mainline::MutableItem::target_from_key(key(B).as_bytes(), None);
    timeout(WAIT * 2, bootstrap.capture_get(target))
        .await
        .expect("the lost link asks for a lookup");
    // Nothing answers that walk, which has 10 s: the lane stops without waiting for it.
    let forgotten = timeout(std::time::Duration::from_secs(5), a.forget(key(B)))
        .await
        .expect("the lane stops below the bound of its walk");
    assert!(matches!(forgotten, Ok(true)), "{forgotten:?}");
    assert_eq!(a.attach_count(), Some(0));
    stop(&mut a).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop((bootstrap, first_dht, second_dht));
}
