//! A stop requested through `ServerControl` ends the Peer's lanes as
//! `Peer::request_stop` does, so the Server's joined close does not wait for
//! the attach bound of a by-key lane and record the `attached` close error.

use std::sync::{Arc, Mutex};
use std::task::Poll;

use tokio::io::AsyncReadExt;
use tokio::time::timeout;

use super::super::messenger::{
    Probe, WAIT, assert_reply, composed_peer_server, key, start_peer, stop, target, transit_seed,
};
use super::key_only::{bootstrap_loopback, connect_by_key, exchange};
use super::start_recording;
use crate::startup::facade::{OpenedStream, Peer, PeerTarget, SdkError, ServingState};

/// Stops the Server through its control alone and waits until its close has
/// ended; `Peer::request_stop` is not called, so the lanes have only the control.
async fn stop_through_control(peer: &Peer) {
    let control = peer.server_control();
    control.request_stop();
    let mut status = control.status();
    timeout(
        WAIT,
        status.wait_for(|state| *state == ServingState::Stopped),
    )
    .await
    .expect("the stopped Server closes in time")
    .expect("the status lives");
}

/// The Server's outcome, which carries the `attached` close error of a lane
/// that held its guard past the bound.
async fn assert_closed_clean(peer: &mut Peer) {
    let joined = timeout(WAIT, peer.wait())
        .await
        .expect("the joined stop resolves in time");
    assert!(matches!(joined, Ok(())), "a clean close: {joined:?}");
}

/// A stream of a stopped lane never ends cleanly.
async fn assert_cut(opened: OpenedStream) {
    let mut stream = opened.into_stream();
    let mut reply = Vec::new();
    let read = timeout(WAIT, stream.read_to_end(&mut reply))
        .await
        .expect("the read resolves in time");
    assert!(read.is_err(), "the lane cut its stream: {reply:?}");
}

async fn assert_refused(peer: &Peer, destination: PeerTarget) {
    let refused = timeout(WAIT, peer.connect(destination))
        .await
        .expect("the refusal resolves in time");
    assert!(matches!(&refused, Err(SdkError::Closed)), "{refused:?}");
}

#[tokio::test]
async fn a_control_stop_ends_an_idle_key_only_lane_and_the_close_is_clean() {
    const A: u8 = 190;
    const B: u8 = 191;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(40)).await;
    let (b_probe, _b_signal) = Probe::new(None);
    let b_server = composed_peer_server(B, vec![key(A)], b_probe, bootstrap_address, transit_port);
    let (mut peer_b, item_b, _expected) = start_recording(b_server, &mut bootstrap).await;
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&lines);
    let (a_probe, _a_signal) = Probe::new(None);
    let a_server = composed_peer_server(A, vec![key(B)], a_probe, bootstrap_address, transit_port)
        .with_log_sink(move |line: &str| {
            sink.lock().expect("the line log").push(line.to_owned());
        });
    let mut a = timeout(WAIT, Peer::start(a_server))
        .await
        .expect("the composed Peer A starts in time")
        .expect("the composed Peer A starts");
    let opened = connect_by_key(&a, key(B), &mut bootstrap, &item_b)
        .await
        .expect("A dials B by key");
    assert_reply(&exchange(opened, b"idle").await, key(A), b"idle");
    assert!(
        lines
            .lock()
            .expect("the line log")
            .iter()
            .any(|line| line.starts_with("shaar-client: route path=native")),
        "the attached role prints through the Server's sink"
    );
    assert_eq!(a.attach_count(), Some(1));

    stop_through_control(&a).await;
    assert_eq!(a.attach_count(), Some(0), "the lane released its guard");
    let forgotten = timeout(WAIT, a.forget(key(B)))
        .await
        .expect("forget answers in time");
    assert!(matches!(&forgotten, Err(SdkError::Closed)), "{forgotten:?}");
    assert_refused(&a, PeerTarget::by_key(key(B))).await;
    assert_refused(
        &a,
        PeerTarget::direct(key(B), "127.0.0.1:9".parse().unwrap()),
    )
    .await;
    assert_closed_clean(&mut a).await;
    stop(&mut peer_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_control_stop_cuts_the_open_stream_and_answers_a_pending_open_closed() {
    const A: u8 = 192;
    const B: u8 = 193;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(41)).await;
    let (b_probe, _b_signal) = Probe::new(None);
    let b_server = composed_peer_server(B, vec![key(A)], b_probe, bootstrap_address, transit_port);
    let (mut peer_b, item_b, _expected) = start_recording(b_server, &mut bootstrap).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let a_server = composed_peer_server(A, vec![key(B)], a_probe, bootstrap_address, transit_port);
    let mut a = timeout(WAIT, Peer::start(a_server))
        .await
        .expect("the composed Peer A starts in time")
        .expect("the composed Peer A starts");
    let held = connect_by_key(&a, key(B), &mut bootstrap, &item_b)
        .await
        .expect("A dials B by key");
    {
        // One poll queues the open on the lane; the stop is requested before it is answered.
        let mut pending = std::pin::pin!(a.connect(PeerTarget::by_key(key(B))));
        assert!(matches!(futures::poll!(pending.as_mut()), Poll::Pending));
        a.server_control().request_stop();
        let answered = timeout(WAIT, pending)
            .await
            .expect("the pending open resolves in time");
        assert!(matches!(&answered, Err(SdkError::Closed)), "{answered:?}");
    }

    stop_through_control(&a).await;
    assert_eq!(a.attach_count(), Some(0));
    assert_cut(held).await;
    assert_closed_clean(&mut a).await;
    stop(&mut peer_b).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_control_stop_ends_a_direct_lane_too() {
    const A: u8 = 194;
    const B: u8 = 195;
    let mut a = start_peer(A, Vec::new(), Probe::new(None).0).await;
    let mut b = start_peer(B, vec![key(A)], Probe::new(None).0).await;
    let destination = target(&b);
    let held = timeout(WAIT, a.connect(destination))
        .await
        .expect("the open resolves in time")
        .expect("A dials B");

    stop_through_control(&a).await;
    assert_cut(held).await;
    assert_refused(&a, destination).await;
    assert_closed_clean(&mut a).await;
    stop(&mut b).await;
}

#[tokio::test]
async fn a_control_stop_during_a_direct_lane_build_answers_closed() {
    const A: u8 = 196;
    const B: u8 = 197;
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("the silent socket binds");
    let destination = PeerTarget::direct(key(B), silent.local_addr().expect("its address"));
    let mut a = start_peer(A, Vec::new(), Probe::new(None).0).await;
    {
        let mut building = std::pin::pin!(a.connect(destination));
        assert!(matches!(futures::poll!(building.as_mut()), Poll::Pending));
        a.server_control().request_stop();
        // Far below the dial budget of a Direct Client: the stop cuts the build.
        let answered = timeout(WAIT, building)
            .await
            .expect("the build ends at the stop");
        assert!(matches!(&answered, Err(SdkError::Closed)), "{answered:?}");
    }
    assert_eq!(a.destination_count(), 0, "the failed build freed its slot");
    let asked = timeout(WAIT, a.ask_rotation(destination))
        .await
        .expect("the rotation request is refused at once");
    assert!(matches!(&asked, Err(SdkError::Closed)), "{asked:?}");
    assert_closed_clean(&mut a).await;
    drop(silent);
}
