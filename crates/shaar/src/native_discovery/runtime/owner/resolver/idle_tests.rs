// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use crate::identity::Identity;
use crate::native_discovery::runtime::clock::TestClock;
use crate::native_discovery::runtime::owner::tests::fixture::LoopbackPeer;
use crate::native_discovery::runtime::owner::{RuntimeOwner, endpoint_key};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::time::{Duration, Instant, timeout};

async fn advance(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn reset_reconfirms_while_native_stays_idle() {
    check_idle_reset(0xd7e4_u16, false).await;
}

#[tokio::test]
async fn idle_reset_survives_late_timer_after_seven_starts() {
    check_idle_reset(0xd7e6_u16, true).await;
}

async fn check_idle_reset(wide: u16, exhaust: bool) {
    let mut seed = [0; 32];
    seed[..2].copy_from_slice(&wide.to_le_bytes());
    let identity = Identity::from_seed(seed);
    let key = endpoint_key(&identity).expect("key");
    let target = n0_mainline::MutableItem::target_from_key(key.as_bytes(), None);
    let mut peer = LoopbackPeer::bind().await;
    let SocketAddr::V4(address) = peer.address else {
        panic!("IPv4 bootstrap");
    };
    let a = Ipv4Addr::new(203, 0, 113, 5);
    let b = Ipv4Addr::new(203, 0, 113, 6);
    let (votes, vote) = tokio::sync::watch::channel(a);
    let (gets, mut received) = tokio::sync::mpsc::channel(8);
    let voter = tokio::spawn(async move {
        loop {
            let (source, tx) = peer.capture_get(target).await;
            let ip = *vote.borrow();
            gets.send(Instant::now()).await.expect("GET receiver");
            peer.reply_get_vote(source, &tx, Some(ip)).await;
        }
    });
    let mut owner = RuntimeOwner::start_controlled(
        identity,
        "127.0.0.1:0".parse().expect("loopback"),
        &[address],
        TestClock::new(1_700_000_000_000_000),
    )
    .await
    .expect("owner");
    let control = owner.reflexive_control();
    let mut public = owner.public_address_watch();
    let mut hint = owner.punch_hint_watch();
    tokio::task::yield_now().await;
    let bound = Duration::from_secs(5);
    for watch in [&mut hint, &mut public] {
        advance(60).await;
        timeout(bound, watch.changed()).await.unwrap().unwrap();
        assert_eq!(*watch.borrow(), Some(IpAddr::V4(a)));
        received.try_recv().expect("one initial GET");
    }

    control.set_idle(true);
    tokio::task::yield_now().await;
    advance(65).await;
    if exhaust {
        let began = Instant::now();
        for _ in 0..7 {
            control.network_changed();
            assert_eq!(*hint.borrow_and_update(), None);
            timeout(bound, hint.changed()).await.unwrap().unwrap();
            assert_eq!(*hint.borrow(), Some(IpAddr::V4(a)));
            assert!(received.try_recv().expect("one GET per epoch") >= began);
            assert_eq!(*public.borrow(), None);
        }
        assert!(began.elapsed() < Duration::from_secs(10));
    }
    votes.send_replace(b);
    let reset = Instant::now();
    control.network_changed();
    assert_eq!(*public.borrow_and_update(), None);
    assert_eq!(*hint.borrow_and_update(), None);
    if exhaust {
        // Let the reset reach the rolling guard before skipping its wakeup.
        tokio::task::yield_now().await;
        advance(10).await;
        assert!(
            timeout(Duration::from_millis(250), received.recv())
                .await
                .is_err()
        );
        advance(31).await;
    }
    let eligible = if exhaust {
        reset + Duration::from_secs(41)
    } else {
        reset
    };
    for watch in [&mut hint, &mut public] {
        timeout(bound, watch.changed()).await.unwrap().unwrap();
        assert_eq!(*watch.borrow(), Some(IpAddr::V4(b)));
        assert!(received.try_recv().expect("reset GET") >= eligible);
    }
    assert!(eligible.elapsed() < Duration::from_secs(30));

    // The next GET must be the idle refresh, not a fast or ordinary retry.
    let confirmed = Instant::now();
    advance(590).await;
    assert!(
        timeout(Duration::from_millis(250), received.recv())
            .await
            .is_err()
    );
    advance(11).await;
    let refresh = timeout(bound, received.recv()).await.unwrap().unwrap();
    assert!(refresh >= confirmed + Duration::from_secs(599));
    owner.close().await.expect("bounded close");
    voter.abort();
}
