//! Contract of the hit transport (leaf BDAY-2a): QUIC over an attached UDP socket, nothing from
//! another source, nothing the caller rejects, nothing without a socket, and the socket released
//! when the endpoint closes. Real loopback sockets and real Iroh endpoints, no model.

use std::{
    future::poll_fn,
    io,
    net::{SocketAddr, SocketAddrV4},
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr, SecretKey, TransportAddr,
    endpoint::{QuicTransportConfig, presets, transports::RecvInfo},
};
use tokio::net::UdpSocket;

use super::hit::{HIT_TRANSPORT_ID, hit_custom_addr, hit_endpoint};
use super::*;

const ALPN: &[u8] = b"shaar/hit-test/1";

pub(super) fn never(_: &[u8]) -> bool {
    false
}

/// The shape of the trial's own datagrams: the caller's rule, not the transport's.
fn trial(bytes: &[u8]) -> bool {
    bytes.starts_with(b"spr1")
}

pub(super) async fn socket() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(address) = socket.local_addr().unwrap() else {
        unreachable!("bound to an IPv4 address");
    };
    (socket, address)
}

/// cancel-safe: NO — a cancelled bind is not successful endpoint startup.
async fn endpoint(transport: Arc<HitTransport>) -> Endpoint {
    let config = QuicTransportConfig::builder()
        .application_data_filter(|_| true)
        .build();
    Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .alpns(vec![ALPN.to_vec()])
        .clear_ip_transports()
        .clear_relay_transports()
        .add_custom_transport(transport)
        .transport_config(config)
        .bind()
        .await
        .unwrap()
}

/// The datagrams the bound endpoint hands to QUIC within `window`; empty when none comes. An error
/// of the transport fails the case: it is never read as "nothing arrived".
pub(super) async fn receive(
    endpoint: &mut Box<dyn CustomEndpoint>,
    window: Duration,
) -> Vec<Vec<u8>> {
    // The contract of the transport: at most `noq_udp::BATCH_SIZE` buffers per call (1 on Windows).
    let slots = noq_udp::BATCH_SIZE.min(4);
    let mut storage = vec![[0_u8; 2048]; slots];
    let mut bufs: Vec<io::IoSliceMut<'_>> = storage
        .iter_mut()
        .map(|buffer| io::IoSliceMut::new(buffer))
        .collect();
    let mut metas = vec![noq_udp::RecvMeta::default(); slots];
    let mut infos = vec![RecvInfo::default(); slots];
    let ready = tokio::time::timeout(
        window,
        poll_fn(|cx| endpoint.poll_recv(cx, &mut bufs, &mut metas, &mut infos)),
    )
    .await;
    let count = match ready {
        Err(_) => return Vec::new(),
        Ok(Err(error)) => panic!("poll_recv failed: {error}"),
        Ok(Ok(count)) => count,
    };
    (0..count)
        .map(|index| bufs[index][..metas[index].len].to_vec())
        .collect()
}

#[test]
fn a_hit_address_names_an_ipv4_endpoint_and_nothing_else() {
    let endpoint = SocketAddrV4::new([203, 0, 113, 9].into(), 40_000);
    let address = hit_custom_addr(endpoint);
    assert_eq!(address.id(), HIT_TRANSPORT_ID);
    assert_eq!(hit_endpoint(&address), Some(endpoint));
    assert_eq!(
        hit_endpoint(&CustomAddr::from_parts(1, address.data())),
        None
    );
    assert_eq!(
        hit_endpoint(&CustomAddr::from_parts(HIT_TRANSPORT_ID, &[1, 2, 3])),
        None
    );
    assert_eq!(
        hit_endpoint(&CustomAddr::from_parts(HIT_TRANSPORT_ID, &[0; 7])),
        None
    );
}

#[tokio::test(flavor = "current_thread")]
async fn two_endpoints_exchange_bytes_over_attached_loopback_sockets() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (ta, ha) = HitTransport::new();
        let (tb, hb) = HitTransport::new();
        let a = endpoint(ta).await;
        let b = endpoint(tb).await;
        assert!(a.bound_sockets().is_empty() && b.bound_sockets().is_empty());
        let (sa, addr_a) = socket().await;
        let (sb, addr_b) = socket().await;
        ha.attach(sa, addr_b, never).unwrap();
        hb.attach(sb, addr_a, never).unwrap();
        let remote =
            EndpointAddr::from_parts(b.id(), [TransportAddr::Custom(hit_custom_addr(addr_b))]);
        let client = async {
            let connection = a.connect(remote, ALPN).await.unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(b"ping over the hit socket").await.unwrap();
            send.finish().unwrap();
            let reply = recv.read_to_end(64).await.unwrap();
            connection.close(0_u32.into(), b"done");
            (connection.remote_id(), reply)
        };
        let server = async {
            let connection = b.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let got = recv.read_to_end(64).await.unwrap();
            send.write_all(b"pong").await.unwrap();
            send.finish().unwrap();
            let _ = connection.closed().await;
            (connection.remote_id(), got)
        };
        let ((server_id, reply), (client_id, got)) = tokio::join!(client, server);
        assert_eq!(server_id, b.id());
        assert_eq!(client_id, a.id());
        assert_eq!(got, b"ping over the hit socket");
        assert_eq!(reply, b"pong");
        // Both directions of QUIC passed on both sockets, and nothing was dropped.
        for counts in [ha.counts(), hb.counts()] {
            assert!(counts.sent > 0 && counts.received > 0, "{counts:?}");
            assert_eq!(counts.dropped, 0, "{counts:?}");
        }
        a.close().await;
        b.close().await;
    })
    .await
    .expect("QUIC over the hit transport deadline");
}

#[tokio::test(flavor = "current_thread")]
async fn only_the_hit_peer_and_only_what_the_caller_does_not_reject_reaches_quic() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (peer, peer_addr) = socket().await;
    let (stranger, _) = socket().await;
    handle.attach(mine, peer_addr, trial).unwrap();
    // A stranger's datagram, the trial's own datagram from the peer, then a QUIC packet from the peer.
    stranger
        .send_to(b"from a stranger", mine_addr)
        .await
        .unwrap();
    peer.send_to(b"spr1 trial datagram", mine_addr)
        .await
        .unwrap();
    peer.send_to(b"quic packet", mine_addr).await.unwrap();
    let got = receive(&mut bound, Duration::from_secs(5)).await;
    assert_eq!(got, [b"quic packet".to_vec()]);
    // The two that were kept from QUIC count as dropped, never as received; only the stranger's
    // is foreign (the trial's own datagram is the caller's, whoever sent it).
    assert_eq!(
        handle.counts(),
        HitCounts {
            sent: 0,
            received: 1,
            dropped: 2,
            foreign: 1,
            foreign_sources: 1,
            followed: false
        }
    );
    assert!(
        receive(&mut bound, Duration::from_millis(200))
            .await
            .is_empty()
    );
    // After a detach nothing comes in either.
    handle.detach();
    peer.send_to(b"late", mine_addr).await.unwrap();
    assert!(
        receive(&mut bound, Duration::from_millis(200))
            .await
            .is_empty()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_quic_sized_datagram_from_another_source_counts_as_foreign_and_never_as_received() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (peer, peer_addr) = socket().await;
    let (stranger, _) = socket().await;
    handle.attach(mine, peer_addr, trial).unwrap();
    // The shape of the failure in item 67: the QUIC datagrams come from a source that is not the
    // hit peer, so QUIC is given none of them.
    stranger.send_to(&[0xC0; 1200], mine_addr).await.unwrap();
    stranger.send_to(&[0xC1; 1300], mine_addr).await.unwrap();
    peer.send_to(b"quic packet", mine_addr).await.unwrap();
    let got = receive(&mut bound, Duration::from_secs(5)).await;
    assert_eq!(got, [b"quic packet".to_vec()]);
    assert_eq!(
        handle.counts(),
        HitCounts {
            sent: 0,
            received: 1,
            dropped: 2,
            foreign: 2,
            foreign_sources: 1,
            followed: false
        }
    );
}

#[tokio::test(flavor = "current_thread")]
async fn the_trials_own_datagram_is_dropped_and_never_foreign_from_any_source() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (peer, peer_addr) = socket().await;
    let (stranger, _) = socket().await;
    handle.attach(mine, peer_addr, trial).unwrap();
    stranger
        .send_to(b"spr1 from a stranger", mine_addr)
        .await
        .unwrap();
    peer.send_to(b"spr1 from the peer", mine_addr)
        .await
        .unwrap();
    peer.send_to(b"quic packet", mine_addr).await.unwrap();
    let got = receive(&mut bound, Duration::from_secs(5)).await;
    assert_eq!(got, [b"quic packet".to_vec()]);
    assert_eq!(
        handle.counts(),
        HitCounts {
            sent: 0,
            received: 1,
            dropped: 2,
            foreign: 0,
            foreign_sources: 0,
            followed: false
        }
    );
}

#[tokio::test(flavor = "current_thread")]
async fn one_foreign_source_counts_once_and_more_than_four_read_as_four() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (peer, peer_addr) = socket().await;
    handle.attach(mine, peer_addr, never).unwrap();
    let (first, _) = socket().await;
    first.send_to(b"one", mine_addr).await.unwrap();
    first.send_to(b"two", mine_addr).await.unwrap();
    peer.send_to(b"quic packet", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut bound, Duration::from_secs(5)).await,
        [b"quic packet".to_vec()]
    );
    // The same source twice is one source.
    let counts = handle.counts();
    assert_eq!((counts.foreign, counts.foreign_sources), (2, 1));
    // Four more distinct sources make five: the count stops at four, the datagrams keep counting.
    let mut others = Vec::new();
    for _ in 0..4 {
        others.push(socket().await.0);
    }
    for other in &others {
        other.send_to(b"another", mine_addr).await.unwrap();
    }
    peer.send_to(b"quic packet", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut bound, Duration::from_secs(5)).await,
        [b"quic packet".to_vec()]
    );
    let counts = handle.counts();
    assert_eq!(
        (counts.foreign, counts.foreign_sources, counts.dropped),
        (6, 4, 6)
    );
    assert_eq!(counts.received, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_transport_with_no_socket_sends_nothing_and_receives_nothing() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let sender = bound.create_sender();
    let peer = SocketAddrV4::new([127, 0, 0, 1].into(), 9);
    assert!(!sender.is_valid_send_addr(&hit_custom_addr(peer)));
    assert!(!handle.is_attached());
    assert!(
        receive(&mut bound, Duration::from_millis(200))
            .await
            .is_empty()
    );
    // With a socket attached the same address is valid, another one is not.
    let (mine, _) = socket().await;
    handle.attach(mine, peer, never).unwrap();
    assert!(sender.is_valid_send_addr(&hit_custom_addr(peer)));
    let other = SocketAddrV4::new([127, 0, 0, 1].into(), 10);
    assert!(!sender.is_valid_send_addr(&hit_custom_addr(other)));
    assert!(!sender.is_valid_send_addr(&CustomAddr::from_parts(1, &[0; 6])));
}

#[tokio::test(flavor = "current_thread")]
async fn a_receiver_that_waits_for_a_socket_wakes_when_one_is_attached() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (peer, peer_addr) = socket().await;
    let waiting = receive(&mut bound, Duration::from_secs(10));
    let attaching = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        handle.attach(mine, peer_addr, never).unwrap();
        peer.send_to(b"after the attach", mine_addr).await.unwrap();
    };
    let (got, ()) = tokio::join!(waiting, attaching);
    assert_eq!(got, [b"after the attach".to_vec()]);
}

#[tokio::test(flavor = "current_thread")]
async fn closing_the_endpoint_releases_the_socket_and_refuses_a_later_attach() {
    let (transport, handle) = HitTransport::new();
    let bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let peer = SocketAddrV4::new([127, 0, 0, 1].into(), 9);
    handle.attach(mine, peer, never).unwrap();
    assert!(handle.is_attached());
    drop(bound);
    assert!(!handle.is_attached());
    // The port is free again: the socket was dropped, not parked.
    let rebound = UdpSocket::bind(mine_addr).await;
    assert!(rebound.is_ok(), "the attached socket was not released");
    let (late, _) = socket().await;
    let error = handle.attach(late, peer, never).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_budget_spent_on_foreign_datagrams_still_reaches_the_next_good_one() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (peer, peer_addr) = socket().await;
    let (stranger, _) = socket().await;
    handle.attach(mine, peer_addr, never).unwrap();
    // More foreign datagrams than one call reads, then one from the peer: the receiver must come
    // back for the rest by itself, with no new datagram and no attach to wake it.
    for _ in 0..100 {
        stranger.send_to(b"noise", mine_addr).await.unwrap();
    }
    peer.send_to(b"the good one", mine_addr).await.unwrap();
    let got = receive(&mut bound, Duration::from_secs(10)).await;
    assert_eq!(got, [b"the good one".to_vec()]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_receive_call_with_more_buffers_than_the_batch_size_is_refused() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, _) = socket().await;
    let (_, peer) = socket().await;
    handle.attach(mine, peer, never).unwrap();
    let slots = noq_udp::BATCH_SIZE + 1;
    let mut storage = vec![[0_u8; 64]; slots];
    let mut bufs: Vec<io::IoSliceMut<'_>> = storage
        .iter_mut()
        .map(|buffer| io::IoSliceMut::new(buffer))
        .collect();
    let mut metas = vec![noq_udp::RecvMeta::default(); slots];
    let mut infos = vec![RecvInfo::default(); slots];
    let refused = poll_fn(|cx| bound.poll_recv(cx, &mut bufs, &mut metas, &mut infos)).await;
    assert_eq!(
        refused.unwrap_err().kind(),
        io::ErrorKind::InvalidInput,
        "an oversized call is a contract breach, not an empty read"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_transport_binds_once() {
    let (transport, _handle) = HitTransport::new();
    let first = transport.bind();
    assert!(first.is_ok());
    let second = transport.bind();
    assert_eq!(
        second.err().map(|error| error.kind()),
        Some(io::ErrorKind::AddrInUse)
    );
}

fn rejects_everything(_: &[u8]) -> bool {
    true
}

/// A datagram with the shape of a QUIC client's Initial: a long header, the fixed bit, the Initial
/// type and the least size.
fn initial() -> Vec<u8> {
    vec![0xC3; 1200]
}

#[tokio::test(flavor = "current_thread")]
async fn an_armed_transport_follows_the_source_of_the_first_initial_once() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (named, named_addr) = socket().await;
    let (actual, actual_addr) = socket().await;
    let (other, _) = socket().await;
    handle.attach(mine, named_addr, trial).unwrap();
    handle.follow_first_source();
    actual.send_to(&initial(), mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut bound, Duration::from_secs(5)).await,
        [initial()]
    );
    assert_eq!(handle.peer(), Some(actual_addr));
    let counts = handle.counts();
    assert!(counts.followed, "{counts:?}");
    // The datagram that was followed is neither dropped nor foreign.
    assert_eq!(
        (counts.received, counts.dropped, counts.foreign),
        (1, 0, 0),
        "{counts:?}"
    );
    // The old peer and a second source with the same shape are foreign now: one switch only.
    named.send_to(b"old peer", mine_addr).await.unwrap();
    other.send_to(&initial(), mine_addr).await.unwrap();
    actual.send_to(b"quic packet", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut bound, Duration::from_secs(5)).await,
        [b"quic packet".to_vec()]
    );
    assert_eq!(handle.peer(), Some(actual_addr));
    let counts = handle.counts();
    assert_eq!(
        (counts.foreign, counts.foreign_sources),
        (2, 2),
        "{counts:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn nothing_is_followed_once_the_hit_peer_has_spoken() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (named, named_addr) = socket().await;
    let (stranger, _) = socket().await;
    handle.attach(mine, named_addr, trial).unwrap();
    handle.follow_first_source();
    named.send_to(b"quic packet", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut bound, Duration::from_secs(5)).await,
        [b"quic packet".to_vec()]
    );
    stranger.send_to(&initial(), mine_addr).await.unwrap();
    named.send_to(b"quic again", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut bound, Duration::from_secs(5)).await,
        [b"quic again".to_vec()]
    );
    assert_eq!(handle.peer(), Some(named_addr));
    let counts = handle.counts();
    assert!(!counts.followed, "{counts:?}");
    assert_eq!(counts.foreign, 1, "{counts:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn only_an_armed_transport_and_only_the_initial_shape_and_not_the_callers_own_is_followed() {
    // Not armed: the shape alone changes nothing.
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (named, named_addr) = socket().await;
    let (stranger, _) = socket().await;
    handle.attach(mine, named_addr, trial).unwrap();
    stranger.send_to(&initial(), mine_addr).await.unwrap();
    named.send_to(b"quic packet", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut bound, Duration::from_secs(5)).await,
        [b"quic packet".to_vec()]
    );
    assert!(!handle.counts().followed);
    // Armed, but the datagram is one byte short, or a short header, or a Handshake packet.
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (named, named_addr) = socket().await;
    handle.attach(mine, named_addr, trial).unwrap();
    handle.follow_first_source();
    for bytes in [vec![0xC3; 1199], vec![0x43; 1200], vec![0xE3; 1200]] {
        stranger.send_to(&bytes, mine_addr).await.unwrap();
    }
    named.send_to(b"quic packet", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut bound, Duration::from_secs(5)).await,
        [b"quic packet".to_vec()]
    );
    let counts = handle.counts();
    assert!(!counts.followed, "{counts:?}");
    assert_eq!(handle.peer(), Some(named_addr));
    assert_eq!(counts.foreign, 3, "{counts:?}");
    // Armed and shaped, but the caller's rule names it: never a switch.
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (_, named_addr) = socket().await;
    handle.attach(mine, named_addr, rejects_everything).unwrap();
    handle.follow_first_source();
    stranger.send_to(&initial(), mine_addr).await.unwrap();
    assert!(
        receive(&mut bound, Duration::from_millis(300))
            .await
            .is_empty()
    );
    let counts = handle.counts();
    assert!(!counts.followed, "{counts:?}");
    assert_eq!((counts.dropped, counts.foreign), (1, 0), "{counts:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_real_handshake_completes_when_the_accepting_side_follows_the_dialers_source() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let (ta, ha) = HitTransport::new();
        let (tb, hb) = HitTransport::new();
        let a = endpoint(ta).await;
        let b = endpoint(tb).await;
        let (sa, addr_a) = socket().await;
        let (sb, addr_b) = socket().await;
        // The accepting side names an endpoint that is not the dialer's socket: the shape of run 174.
        let (_named, addr_named) = socket().await;
        ha.attach(sa, addr_b, never).unwrap();
        hb.attach(sb, addr_named, never).unwrap();
        hb.follow_first_source();
        let remote =
            EndpointAddr::from_parts(b.id(), [TransportAddr::Custom(hit_custom_addr(addr_b))]);
        let client = async {
            let connection = a.connect(remote, ALPN).await.unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            send.write_all(b"ping").await.unwrap();
            send.finish().unwrap();
            let reply = recv.read_to_end(64).await.unwrap();
            connection.close(0_u32.into(), b"done");
            reply
        };
        let server = async {
            let connection = b.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let got = recv.read_to_end(64).await.unwrap();
            send.write_all(b"pong").await.unwrap();
            send.finish().unwrap();
            connection.closed().await;
            got
        };
        let (reply, got) = tokio::join!(client, server);
        assert_eq!(
            (reply.as_slice(), got.as_slice()),
            (&b"pong"[..], &b"ping"[..])
        );
        let served = hb.counts();
        assert!(served.followed, "{served:?}");
        assert_eq!(served.foreign, 0, "{served:?}");
        assert_eq!(hb.peer(), Some(addr_a));
        assert!(!ha.counts().followed);
        a.close().await;
        b.close().await;
    })
    .await
    .expect("QUIC over a followed source deadline");
}

#[tokio::test(flavor = "current_thread")]
async fn the_silence_is_the_longest_gap_between_batches_and_the_time_since_the_last_one() {
    let (transport, handle) = HitTransport::new();
    let mut bound = transport.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (peer, peer_addr) = socket().await;
    let (stranger, _) = socket().await;
    handle.attach(mine, peer_addr, trial).unwrap();
    // Nothing went to QUIC yet: no gap and no silence are named.
    assert_eq!(handle.silence(), HitSilence::default());
    peer.send_to(b"first", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut bound, Duration::from_secs(5)).await,
        [b"first".to_vec()]
    );
    assert_eq!(handle.silence().max_gap_ms, Some(0));
    // A datagram of another source and one of the trial's own are dropped and break no silence.
    stranger.send_to(b"stranger", mine_addr).await.unwrap();
    peer.send_to(b"spr1 trial", mine_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        receive(&mut bound, Duration::from_millis(200))
            .await
            .is_empty()
    );
    let quiet = handle.silence();
    assert_eq!(quiet.max_gap_ms, Some(0), "{quiet:?}");
    // The datagram of the other source is counted, the trial's own is not (leaf SILENCE-2).
    assert_eq!(quiet.foreign, 1, "{quiet:?}");
    assert!(quiet.silent_ms.unwrap() >= 250, "{quiet:?}");
    // The next batch closes the gap: it is at least as long as the pause (bounds from below only).
    peer.send_to(b"second", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut bound, Duration::from_secs(5)).await,
        [b"second".to_vec()]
    );
    let after = handle.silence();
    assert!(after.max_gap_ms.unwrap() >= 250, "{after:?}");
    assert!(after.silent_ms.is_some(), "{after:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_shared_socket_outlives_its_transport_and_serves_the_next_one() {
    let (first, first_handle) = HitTransport::new();
    let mut first_bound = first.bind().unwrap();
    let (mine, mine_addr) = socket().await;
    let (peer, peer_addr) = socket().await;
    first_handle.attach(mine, peer_addr, trial).unwrap();
    peer.send_to(b"before", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut first_bound, Duration::from_secs(5)).await,
        [b"before".to_vec()]
    );
    // What a resume keeps: the socket and, from the handle, the peer's endpoint.
    let kept = first_handle.socket().expect("a socket is attached");
    assert_eq!(kept.local_addr().unwrap(), SocketAddr::V4(mine_addr));
    first_handle.detach();
    assert!(first_handle.socket().is_none());
    drop(first_bound);
    // The mapping is still the same socket: a second transport attaches it and receives on it.
    let (second, second_handle) = HitTransport::new();
    let mut second_bound = second.bind().unwrap();
    second_handle
        .attach_shared(kept.clone(), peer_addr, trial)
        .unwrap();
    peer.send_to(b"after", mine_addr).await.unwrap();
    assert_eq!(
        receive(&mut second_bound, Duration::from_secs(5)).await,
        [b"after".to_vec()]
    );
    assert!(std::sync::Arc::ptr_eq(
        &kept,
        &second_handle.socket().unwrap()
    ));
}
