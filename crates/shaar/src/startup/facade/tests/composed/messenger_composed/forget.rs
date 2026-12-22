//! `Peer::forget` and the slot of a dropped `connect` (FLEX-L6a): the lane is
//! stopped, joined and freed, and no orphan lane is left behind. A call is
//! parked by polling it exactly once; no sleep orders anything.

use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::super::messenger::{
    Probe, WAIT, assert_reply, composed_peer_server, key, start_composed_peer, start_peer, stop,
    target, transit_seed,
};
use super::key_only::{bootstrap_loopback, connect_by_key, exchange};
use super::start_recording;
use crate::startup::facade::{
    MAX_PEERS, OpenedStream, Peer, PeerError, PeerKey, PeerTarget, SdkError,
};

/// Two Direct Peers where the second admits the first.
async fn direct_pair(a: u8, b: u8) -> (Peer, Peer) {
    let first = start_peer(a, Vec::new(), Probe::new(None).0).await;
    let second = start_peer(b, vec![key(a)], Probe::new(None).0).await;
    (first, second)
}

async fn open(peer: &Peer, destination: PeerTarget) -> OpenedStream {
    timeout(WAIT, peer.connect(destination))
        .await
        .expect("the open resolves in time")
        .expect("the open succeeds")
}

async fn forget(peer: &Peer, destination: PeerKey) -> bool {
    timeout(WAIT, peer.forget(destination))
        .await
        .expect("forget answers in time")
        .expect("a running Peer forgets")
}

/// Exactly one poll: the call has taken its first step and stays pending.
async fn park<F: Future>(mut call: Pin<&mut F>) {
    poll_fn(|cx| {
        assert!(call.as_mut().poll(cx).is_pending(), "the call must park");
        Poll::Ready(())
    })
    .await;
}

/// A stream of a forgotten lane fails in both directions.
async fn assert_cut<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    let written = timeout(WAIT, stream.write_all(b"late"))
        .await
        .expect("the write resolves in time");
    assert!(written.is_err(), "the lane's connection is closed");
    let mut reply = Vec::new();
    let read = timeout(WAIT, stream.read_to_end(&mut reply))
        .await
        .expect("the read resolves in time");
    assert!(read.is_err(), "a cut stream never ends cleanly: {reply:?}");
}

#[tokio::test]
async fn a_forgotten_lane_is_freed_and_the_next_connect_builds_a_new_one() {
    const A: u8 = 150;
    const B: u8 = 151;
    let (mut a, mut b) = direct_pair(A, B).await;
    assert!(!forget(&a, key(B)).await, "there is no lane yet");
    let destination = target(&b);
    let reply = exchange(open(&a, destination).await, b"one").await;
    assert_reply(&reply, key(A), b"one");
    assert_eq!(a.lane_builds(key(B)), 1);
    assert!(forget(&a, key(B)).await);
    assert_eq!(a.destination_count(), 0);
    assert!(!forget(&a, key(B)).await, "the second forget finds no lane");
    let reply = exchange(open(&a, destination).await, b"two").await;
    assert_reply(&reply, key(A), b"two");
    assert_eq!(a.lane_builds(key(B)), 1, "one build of the new lane");
    assert_eq!(a.destination_count(), 1);
    stop(&mut a).await;
    stop(&mut b).await;
}

#[tokio::test]
async fn forget_cuts_a_stream_already_opened_through_a_direct_lane() {
    const A: u8 = 152;
    const B: u8 = 153;
    let (mut a, mut b) = direct_pair(A, B).await;
    let mut stream = open(&a, target(&b)).await.into_stream();
    assert!(forget(&a, key(B)).await);
    assert_cut(&mut stream).await;
    stop(&mut a).await;
    stop(&mut b).await;
}

#[tokio::test]
async fn forgetting_one_of_sixteen_destinations_admits_a_seventeenth() {
    const A: u8 = 158;
    let mut a = start_peer(A, Vec::new(), Probe::new(None).0).await;
    assert_eq!(MAX_PEERS, 16);
    for tag in 100..116 {
        a.reserve_destination(key(tag))
            .expect("a destination below the bound registers");
    }
    let refused = a.reserve_destination(key(116));
    assert!(
        matches!(
            &refused,
            Err(SdkError::Peer(PeerError::LimitReached { .. }))
        ),
        "unexpected outcome: {refused:?}"
    );
    assert!(forget(&a, key(100)).await);
    assert_eq!(a.destination_count(), MAX_PEERS - 1);
    a.reserve_destination(key(116))
        .expect("the freed slot admits the seventeenth");
    assert_eq!(a.destination_count(), MAX_PEERS);
    assert!(a.reserve_destination(key(117)).is_err());
    stop(&mut a).await;
}

#[tokio::test]
async fn a_dropped_first_connect_frees_its_slot() {
    const A: u8 = 159;
    const B: u8 = 170;
    let silent = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("the silent socket binds");
    let destination = PeerTarget::direct(key(B), silent.local_addr().expect("its address"));
    let mut a = start_peer(A, Vec::new(), Probe::new(None).0).await;
    let mut dialing = Box::pin(a.connect(destination));
    park(dialing.as_mut()).await;
    assert_eq!(a.destination_count(), 1);
    drop(dialing);
    assert_eq!(a.destination_count(), 0);
    stop(&mut a).await;
    drop(silent);
}

#[tokio::test]
async fn a_dropped_connect_never_disturbs_another_caller_of_the_same_key() {
    const A: u8 = 160;
    const B: u8 = 161;
    let silent = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("the silent socket binds");
    let (mut a, mut b) = direct_pair(A, B).await;
    let silent_target = PeerTarget::direct(key(B), silent.local_addr().expect("its address"));
    let destination = target(&b);
    let mut builder = Box::pin(a.connect(silent_target));
    park(builder.as_mut()).await;
    // A waiting caller that leaves takes nothing with it.
    let mut leaver = Box::pin(a.connect(destination));
    park(leaver.as_mut()).await;
    drop(leaver);
    assert_eq!(a.destination_count(), 1);
    // The builder leaves while another caller waits: that one builds the lane.
    let mut waiter = Box::pin(a.connect(destination));
    park(waiter.as_mut()).await;
    drop(builder);
    assert_eq!(a.destination_count(), 1);
    let opened = timeout(WAIT, waiter)
        .await
        .expect("the waiting open resolves in time")
        .expect("the waiting open builds the lane");
    let reply = exchange(opened, b"waiter").await;
    assert_reply(&reply, key(A), b"waiter");
    assert_eq!(a.lane_builds(key(B)), 1);
    stop(&mut a).await;
    stop(&mut b).await;
    drop(silent);
}

#[tokio::test]
async fn forget_during_a_build_leaves_no_orphan_lane() {
    const A: u8 = 162;
    const B: u8 = 163;
    let (mut a, mut b) = direct_pair(A, B).await;
    let destination = target(&b);
    let mut building = Box::pin(a.connect(destination));
    park(building.as_mut()).await;
    let mut forgetting = Box::pin(a.forget(key(B)));
    park(forgetting.as_mut()).await;
    let mut late = Box::pin(a.connect(destination));
    park(late.as_mut()).await;
    let (built, forgotten, opened) =
        timeout(WAIT * 2, async { tokio::join!(building, forgetting, late) })
            .await
            .expect("all three calls resolve in time");
    assert!(
        matches!(&built, Err(SdkError::Closed)),
        "the open in flight is cut: {built:?}"
    );
    assert!(matches!(&forgotten, Ok(true)), "{forgotten:?}");
    let reply = exchange(opened.expect("the late open uses a new lane"), b"late").await;
    assert_reply(&reply, key(A), b"late");
    assert_eq!(a.destination_count(), 1);
    assert_eq!(a.lane_builds(key(B)), 1);
    stop(&mut a).await;
    stop(&mut b).await;
}

#[tokio::test]
async fn a_dropped_forget_leaves_a_retired_lane_that_the_next_connect_replaces() {
    const A: u8 = 164;
    const B: u8 = 165;
    let (mut a, mut b) = direct_pair(A, B).await;
    let destination = target(&b);
    let mut building = Box::pin(a.connect(destination));
    park(building.as_mut()).await;
    let mut forgetting = Box::pin(a.forget(key(B)));
    park(forgetting.as_mut()).await;
    drop(forgetting);
    let built = timeout(WAIT, building)
        .await
        .expect("the open in flight resolves in time");
    assert!(matches!(&built, Err(SdkError::Closed)), "{built:?}");
    assert_eq!(a.destination_count(), 1, "the retired lane keeps its slot");
    let reply = exchange(open(&a, destination).await, b"again").await;
    assert_reply(&reply, key(A), b"again");
    assert_eq!(a.destination_count(), 1);
    assert_eq!(a.lane_builds(key(B)), 1);
    stop(&mut a).await;
    stop(&mut b).await;
}

#[tokio::test]
async fn forget_after_a_stop_request_answers_closed() {
    const A: u8 = 166;
    let mut a = start_peer(A, Vec::new(), Probe::new(None).0).await;
    a.reserve_destination(key(100))
        .expect("a destination registers");
    a.request_stop();
    for destination in [key(100), key(101)] {
        let refused = timeout(WAIT, a.forget(destination))
            .await
            .expect("the refusal resolves in time");
        assert!(matches!(&refused, Err(SdkError::Closed)), "{refused:?}");
    }
    assert_eq!(a.destination_count(), 1);
    stop(&mut a).await;
}

#[tokio::test]
async fn forget_cuts_a_key_only_stream_and_releases_the_attach_guard() {
    const A: u8 = 154;
    const B: u8 = 155;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(15)).await;
    let (b_probe, _b_signal) = Probe::new(None);
    let b_server = composed_peer_server(B, vec![key(A)], b_probe, bootstrap_address, transit_port);
    let (mut peer_b, item_b, _expected) = start_recording(b_server, &mut bootstrap).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let mut a =
        start_composed_peer(A, vec![key(B)], a_probe, bootstrap_address, transit_port).await;
    let mut stream = connect_by_key(&a, key(B), &mut bootstrap, &item_b)
        .await
        .expect("A dials B by key")
        .into_stream();
    assert_eq!(a.attach_count(), Some(1));
    assert!(forget(&a, key(B)).await);
    assert_eq!(a.attach_count(), Some(0), "the joined role released it");
    assert_eq!(a.destination_count(), 0);
    assert_cut(&mut stream).await;
    stop(&mut a).await;
    stop(&mut peer_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn forgetting_a_key_only_lane_looks_the_changed_record_up_again() {
    const A: u8 = 156;
    const B: u8 = 157;
    // Each Server publishes to its own bootstrap, so A's bootstrap never
    // answers a socket that a stopped Server has closed; it serves A the
    // captured records.
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (mut first_dht, first_address) = bootstrap_loopback().await;
    let (mut second_dht, second_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(16)).await;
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
    // A's bootstrap answers no further lookup: the lane keeps its addresses, where nothing
    // listens now.
    let stale = timeout(WAIT * 4, a.connect(PeerTarget::by_key(key(B))))
        .await
        .expect("the stale open resolves in time")
        .expect_err("the lane's addresses are stale");
    assert!(matches!(&stale, SdkError::Forward(_)), "{stale:?}");
    assert_eq!(a.lane_builds(key(B)), 1);

    let (second_probe, _second_signal) = Probe::new(None);
    let second = composed_peer_server(B, vec![key(A)], second_probe, second_address, transit_port);
    let (mut second_b, second_item, _) = start_recording(second, &mut second_dht).await;
    assert!(forget(&a, key(B)).await);
    let opened = connect_by_key(&a, key(B), &mut bootstrap, &second_item)
        .await
        .expect("the new lane looks the record up again");
    assert_reply(&exchange(opened, b"second").await, key(A), b"second");
    assert_eq!(a.lane_builds(key(B)), 1, "one build of the new lane");
    assert_eq!(a.destination_count(), 1);
    assert_eq!(a.attach_count(), Some(1));
    stop(&mut a).await;
    stop(&mut second_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop((bootstrap, first_dht, second_dht));
}
