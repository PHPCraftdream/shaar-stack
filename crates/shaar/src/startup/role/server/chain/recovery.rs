//! The orchestrator drops a chain that is lost or whose home network changed, and builds a new
//! one only for a new granted episode.

use std::{
    future::ready,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};

use tokio::sync::watch;

use super::{
    Harness, INNER_GRANTED, Log, assert_mapped, budget_at, first_gateway, handoff_never,
    inner_grant, ok_trace, recorder, run, settle, spawn_run, wait_handoff,
};
use crate::network::ports::chain::ChainState;
use crate::network::ports::mapping::{self, Gateway, tests::pcp_answer};

/// Waits until the handed chain watch is withdrawn.
async fn wait_withdrawn(harness: &Harness) {
    let mut handed = harness.handed.clone();
    tokio::time::timeout(super::WAIT, handed.wait_for(|watched| watched.is_none()))
        .await
        .expect("the chain was withdrawn in time")
        .expect("the harness watch is alive");
}

/// Ends the episode and, once that was seen, grants the next one.
async fn new_episode(harness: &Harness) {
    harness.state.send_replace(mapping::State::Pending);
    settle().await;
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
}

fn gateway_at(address: SocketAddr) -> Gateway {
    Gateway {
        address,
        ..first_gateway()
    }
}

fn releases(log: &Log, tag: &str) -> usize {
    let log = log.lock().expect("the release log locks");
    log.iter()
        .filter(|(seen, release)| *seen == tag && *release)
        .count()
}

#[tokio::test]
async fn a_lost_chain_is_built_again_once_at_the_next_episode() {
    // The first outer lease lasts one second and ends before its renewal is due.
    let r2 = mapping::tests::fake(|index, request| {
        let mut answer = pcp_answer(request, 0, 50_002);
        if index == 0 {
            answer[4..8].copy_from_slice(&1_u32.to_be_bytes());
        }
        vec![answer]
    })
    .await;
    let harness = spawn_run(
        ok_trace(),
        Some(first_gateway()),
        Some(budget_at(r2.address)),
    );
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    let chain_watch = wait_handoff(&harness).await;
    wait_withdrawn(&harness).await;
    assert_eq!(*chain_watch.borrow(), ChainState::Lost);
    // The same episode gets no second walk.
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    settle().await;
    assert_eq!(harness.trace_calls.load(Ordering::Relaxed), 1);
    new_episode(&harness).await;
    let mut rebuilt = wait_handoff(&harness).await;
    assert_mapped(&mut rebuilt).await;
    assert_eq!(harness.trace_calls.load(Ordering::Relaxed), 2);
    assert_eq!(harness.hand_count.load(Ordering::Relaxed), 3);
    harness.end().await;
}

#[tokio::test]
async fn a_changed_router_withdraws_the_chain_and_gets_nothing_of_the_old_one() {
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let old = recorder("old", Arc::clone(&log)).await;
    let new = recorder("new", Arc::clone(&log)).await;
    let r2 = mapping::tests::fake(|_, request| vec![pcp_answer(request, 0, 50_002)]).await;
    let harness = spawn_run(
        ok_trace(),
        Some(gateway_at(old.address)),
        Some(budget_at(r2.address)),
    );
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    wait_handoff(&harness).await;
    harness.gateways.send_replace(Some(gateway_at(new.address)));
    wait_withdrawn(&harness).await;
    new_episode(&harness).await;
    let mut rebuilt = wait_handoff(&harness).await;
    assert_mapped(&mut rebuilt).await;
    assert_eq!(harness.trace_calls.load(Ordering::Relaxed), 2);
    assert_eq!(releases(&log, "old"), 1, "the old inner hop is released");
    assert!(
        log.lock()
            .expect("the release log locks")
            .iter()
            .all(|(tag, _)| *tag != "new"),
        "nothing about the old hops reaches the new router"
    );
    harness.end().await;
}

#[tokio::test]
async fn a_changed_local_address_releases_no_old_hop() {
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let router = recorder("router", Arc::clone(&log)).await;
    let r2 = mapping::tests::fake(|_, request| vec![pcp_answer(request, 0, 50_002)]).await;
    let harness = spawn_run(
        ok_trace(),
        Some(gateway_at(router.address)),
        Some(budget_at(r2.address)),
    );
    harness
        .state
        .send_replace(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    wait_handoff(&harness).await;
    harness.gateways.send_replace(Some(Gateway {
        local: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ..gateway_at(router.address)
    }));
    wait_withdrawn(&harness).await;
    new_episode(&harness).await;
    wait_handoff(&harness).await;
    assert_eq!(releases(&log, "router"), 0);
    harness.end().await;
}

#[tokio::test]
async fn a_router_that_changes_during_the_walk_gets_no_published_chain() {
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let old = recorder("old", Arc::clone(&log)).await;
    let new = recorder("new", Arc::clone(&log)).await;
    let r2 = mapping::tests::fake(|_, request| vec![pcp_answer(request, 0, 50_002)]).await;
    let (state, state_rx) = watch::channel(mapping::State::Mapped(inner_grant(INNER_GRANTED)));
    let (gateways, gateway_rx) = watch::channel(Some(gateway_at(old.address)));
    let (stop, stop_rx) = watch::channel(false);
    let (handed_tx, handed) = watch::channel(None);
    let moved = gateway_at(new.address);
    let trace_fn = move |_destination: SocketAddrV4, _generation: u64| {
        gateways.send_replace(Some(moved));
        ready(ok_trace())
    };
    let handoff = move |watched: Option<watch::Receiver<ChainState>>| {
        handed_tx.send_replace(watched);
        true
    };
    let task = tokio::spawn(run(
        state_rx,
        gateway_rx,
        handoff,
        stop_rx,
        trace_fn,
        Some(budget_at(r2.address)),
    ));
    let harness = Harness {
        state,
        gateways: watch::channel(None).0,
        stop,
        task,
        handed,
        hand_count: Arc::default(),
        trace_calls: Arc::default(),
        trace_log: Arc::default(),
    };
    assert!(handoff_never(&harness).await);
    tokio::time::timeout(super::WAIT, async {
        while releases(&log, "old") == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the discarded chain releases its old inner hop");
    assert!(!r2.requests().is_empty(), "the outer step ran");
    assert!(
        log.lock()
            .expect("the release log locks")
            .iter()
            .all(|(tag, _)| *tag != "new"),
        "nothing reaches the new router"
    );
    harness.end().await;
}
