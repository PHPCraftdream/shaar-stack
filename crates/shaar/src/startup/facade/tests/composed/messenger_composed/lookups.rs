//! The record lookups of one Peer: they take turns instead of failing on the one
//! resolver of the Server's composition, and a stop ends them.

use std::future::poll_fn;
use std::task::Poll;

use tokio::time::timeout;

use super::super::messenger::{
    Probe, WAIT, composed_peer_server, key, start_composed_peer, stop, transit_seed,
};
use super::key_only::bootstrap_loopback;
use super::{empty_server, start_recording};
use crate::startup::facade::{Peer, PeerTarget, SdkError, StreamPath};

#[tokio::test]
async fn two_key_only_lanes_that_look_up_at_once_both_connect() {
    const A: u8 = 198;
    const B: u8 = 199;
    const C: u8 = 200;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(42)).await;
    let (b_probe, _b_signal) = Probe::new(None);
    let (c_probe, _c_signal) = Probe::new(None);
    let b_server = composed_peer_server(B, vec![key(A)], b_probe, bootstrap_address, transit_port);
    let (mut peer_b, item_b, _) = start_recording(b_server, &mut bootstrap).await;
    let c_server = composed_peer_server(C, vec![key(A)], c_probe, bootstrap_address, transit_port);
    let (mut peer_c, item_c, _) = start_recording(c_server, &mut bootstrap).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let a_server = composed_peer_server(A, Vec::new(), a_probe, bootstrap_address, transit_port)
        .with_log_sink(|_: &str| {});
    let mut a = timeout(WAIT, Peer::start(a_server))
        .await
        .expect("the composed Peer A starts in time")
        .expect("the composed Peer A starts");
    {
        let mut to_b = std::pin::pin!(a.connect(PeerTarget::by_key(key(B))));
        let mut to_c = std::pin::pin!(a.connect(PeerTarget::by_key(key(C))));
        // Both lookups are asked for before any record is served.
        assert!(futures::poll!(to_b.as_mut()).is_pending());
        assert!(futures::poll!(to_c.as_mut()).is_pending());
        let opened_b = timeout(WAIT * 4, async {
            tokio::select! {
                opened = to_b.as_mut() => opened,
                _ = bootstrap.serve_record(&item_b) => unreachable!("serves until resolved"),
            }
        })
        .await
        .expect("the first connect resolves in time")
        .expect("the first lane connects");
        assert_eq!(opened_b.path(), StreamPath::Native);
        let opened_c = timeout(WAIT * 4, async {
            tokio::select! {
                opened = to_c.as_mut() => opened,
                _ = bootstrap.serve_record(&item_c) => unreachable!("serves until resolved"),
            }
        })
        .await
        .expect("the second connect resolves in time")
        .expect("the second lane waited its turn");
        assert_eq!(opened_c.path(), StreamPath::Native);
    }
    let held = a.hold_close().expect("a composed Peer has the gate");
    assert!(a.stack.as_ref().expect("the composed stack").sink.is_some());
    // A wait on a Peer that serves changes nothing, not even the sink of its next lanes.
    assert!(futures::poll!(std::pin::pin!(a.wait())).is_pending());
    assert!(a.stack.as_ref().expect("the composed stack").sink.is_some());
    // A cancelled wait of a stopping one retains the lane join and its waker. Only after every
    // lane joins does wait clear the sink and poll the Server's join.
    a.request_stop();
    timeout(
        WAIT,
        poll_fn(|cx| {
            assert!(std::pin::pin!(a.wait()).as_mut().poll(cx).is_pending());
            if a.stack.as_ref().expect("the composed stack").sink.is_none() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .expect("both lanes join while the Server close is held");
    assert_eq!(a.attach_count(), Some(1));
    let mut shutdown = std::pin::pin!(a.shutdown());
    assert!(futures::poll!(shutdown.as_mut()).is_pending());
    drop(held);
    timeout(WAIT, shutdown)
        .await
        .expect("Peer A joins in time after close is released")
        .expect("Peer A shuts down successfully");
    stop(&mut peer_b).await;
    stop(&mut peer_c).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn a_control_stop_ends_a_lookup_and_the_one_waiting_behind_it() {
    const A: u8 = 201;
    const FIRST: u8 = 202;
    const SECOND: u8 = 203;
    let (mut bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (transit, transit_port) = super::super::local_transit_listener_seed(transit_seed(43)).await;
    let (a_probe, _a_signal) = Probe::new(None);
    let mut a = start_composed_peer(A, Vec::new(), a_probe, bootstrap_address, transit_port).await;
    // The close waits at the attach gate, so the lookup's own machinery stays alive and
    // would answer NotFound after the stop.
    let held = a.hold_close().expect("a composed Peer has the gate");
    {
        let missing = key(FIRST);
        let target = n0_mainline::MutableItem::target_from_key(missing.as_bytes(), None);
        let mut first = std::pin::pin!(a.connect(PeerTarget::by_key(missing)));
        let mut second = std::pin::pin!(a.resolve(key(SECOND)));
        assert!(futures::poll!(first.as_mut()).is_pending());
        assert!(futures::poll!(second.as_mut()).is_pending());
        let (source, transaction) = timeout(WAIT, bootstrap.capture_get(target))
            .await
            .expect("the first lookup is on the wire");
        a.server_control().request_stop();
        bootstrap.reply_empty_get(source, &transaction).await;
        let served = std::cell::Cell::new(0);
        let (first, second) = timeout(WAIT, async {
            tokio::select! {
                answers = async { tokio::join!(first.as_mut(), second.as_mut()) } => answers,
                _ = empty_server(&mut bootstrap, missing.as_bytes(), &served) => {
                    unreachable!("serves until both answer")
                }
            }
        })
        .await
        .expect("both lookups end at the stop");
        assert!(matches!(&first, Err(SdkError::Closed)), "{first:?}");
        assert!(matches!(&second, Err(SdkError::Closed)), "{second:?}");
    }
    drop(held);
    // Whether the close met its bound while the gate was held is not the subject here.
    let _ = timeout(WAIT, a.wait())
        .await
        .expect("the joined stop resolves in time");
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}
