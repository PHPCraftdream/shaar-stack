// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Lookups whose walk is cut before its deadline while a silent node is still asked. The clock
//! is paused and moves only by the steps of the test, so no outcome depends on machine speed.

use super::super::resolver::{ResolveError, ResolvedAddresses};
use super::{LoopbackPeer, RuntimeError, RuntimeOwner};
use super::{WALL, record, record_at, resolve, setup};
use crate::native_discovery::policy::RecordError;
use iroh_base::EndpointId;
use n0_mainline::MutableItem;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::Instant;

/// Pauses the clock and keeps the runtime busy, so it never advances by itself while a
/// datagram is under way. After 20 s of real time a broken case is failed by a jump.
fn hold_clock() -> tokio::task::AbortHandle {
    tokio::time::pause();
    tokio::spawn(async {
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_secs(20) {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_micros(200));
        }
        tokio::time::advance(Duration::from_secs(3600)).await;
    })
    .abort_handle()
}

/// An 800 ms lookup answered with `item` and a referral to a node that never replies.
/// The request to that node proves that the walk holds the record; only then is the clock
/// moved to 240 ms before the deadline. Returns the result and whether it came in time.
async fn resolve_cut(
    owner: &mut RuntimeOwner,
    peer: &mut LoopbackPeer,
    item: &MutableItem,
) -> (Result<ResolvedAddresses, RuntimeError>, bool) {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("silent node");
    let next = silent.local_addr().expect("silent node address");
    let key = EndpointId::from_bytes(item.key()).expect("expected key");
    let target = MutableItem::target_from_key(item.key(), None);
    let handle = owner.dht_handle().expect("actual actor handle");
    let clock = hold_clock();
    let deadline = Instant::now() + Duration::from_millis(800);
    let mut lookup = std::pin::pin!(owner.resolve_fresh_until(key, deadline));
    let (source, transaction) = tokio::select! {
        held = peer.capture_get(target) => held,
        result = &mut lookup => panic!("ended before its GET: {result:?}"),
    };
    peer.reply_get_and_refer(source, &transaction, item, &next)
        .await;
    let mut packet = [0; 2048];
    let mut asked = std::pin::pin!(silent.recv_from(&mut packet));
    // The next round waits a jitter of at most 100 ms; each step is one actor round trip.
    for step in 0.. {
        assert!(step < 500, "the referred node was not asked");
        tokio::select! {
            biased;
            heard = &mut asked => {
                heard.expect("request to the silent node");
                break;
            }
            result = &mut lookup => panic!("ended before the next round: {result:?}"),
            () = async {
                handle.info().await.expect("actor alive");
                tokio::time::advance(Duration::from_millis(1)).await;
            } => {}
        }
    }
    let cut = deadline - Duration::from_millis(240);
    tokio::time::advance(cut.saturating_duration_since(Instant::now())).await;
    let result = lookup.await;
    let in_time = Instant::now() < deadline;
    clock.abort();
    tokio::time::resume();
    (result, in_time)
}

#[tokio::test]
async fn a_walk_cut_by_its_deadline_is_judged_like_a_completed_one() {
    let (mut peer, mut owner, clock) = setup().await;
    let address = "127.0.0.1:9001".parse::<SocketAddr>().expect("socket");
    let other = "127.0.0.1:9002".parse::<SocketAddr>().expect("socket");
    let first = record_at(0xc1, WALL, address);
    let key = EndpointId::from_bytes(first.key()).expect("record key");
    drop(
        resolve(&mut owner, &mut peer, &first)
            .await
            .expect("complete walk"),
    );
    assert_eq!(owner.resolver.cache_deadline(key), Some(30_000_000));
    clock.set_wall(WALL + 1_000_000);
    clock.set_monotonic(1_000_000);

    // The same winner keeps the lease of the complete walk, not a longer one.
    let (result, in_time) = resolve_cut(&mut owner, &mut peer, &first).await;
    assert_eq!(result.expect("held record").addresses(), &[address]);
    assert!(in_time);
    assert_eq!(owner.resolver.cache_deadline(key), Some(30_000_000));

    // A new winner is delivered and gets no lease.
    let newer = record_at(0xc1, WALL + 1, address);
    let (result, in_time) = resolve_cut(&mut owner, &mut peer, &newer).await;
    assert_eq!(result.expect("newer held record").addresses(), &[address]);
    assert!(in_time);
    assert_eq!(owner.resolver.winner_sequence(key), Some(WALL + 1));
    assert_eq!(owner.resolver.cache_deadline(key), None);

    // `DeadlineExceeded` ahead of the deadline can only be a judged and refused partial result.
    for refused in [first, record(0xc2, WALL - 300_000_001)] {
        let (result, in_time) = resolve_cut(&mut owner, &mut peer, &refused).await;
        assert!(
            matches!(result, Err(RuntimeError::DeadlineExceeded)),
            "{result:?}"
        );
        assert!(in_time);
    }
    assert_eq!(owner.resolver.winner_sequence(key), Some(WALL + 1));

    let conflicting = record_at(0xc1, WALL + 1, other);
    let (result, in_time) = resolve_cut(&mut owner, &mut peer, &conflicting).await;
    assert!(
        matches!(
            result,
            Err(RuntimeError::Resolve(ResolveError::Policy(
                RecordError::EqualSequenceConflict
            )))
        ),
        "{result:?}"
    );
    assert!(in_time);
    owner.close().await.expect("actual cut-walk owner joins");
}

/// The first walk for a new record ends soon after it, with no lease; the same record is
/// then no longer new, so the next lookup waits for the whole walk.
#[tokio::test]
async fn a_new_record_is_delivered_early_and_only_once() {
    let (mut peer, mut owner, _clock) = setup().await;
    let address = "127.0.0.1:9001".parse::<SocketAddr>().expect("socket");
    // One ordinary lookup first, so that the node is past its own start when the clock stops.
    drop(
        resolve(&mut owner, &mut peer, &record(0xc6, WALL))
            .await
            .expect("complete walk"),
    );
    let item = record_at(0xc3, WALL, address);
    let key = EndpointId::from_bytes(item.key()).expect("record key");
    let target = MutableItem::target_from_key(item.key(), None);
    for early in [true, false] {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("silent node");
        let next = silent.local_addr().expect("silent node address");
        let handle = owner.dht_handle().expect("actual actor handle");
        let clock = hold_clock();
        let deadline = Instant::now() + Duration::from_secs(8);
        let (in_settle_time, result) = {
            let mut lookup = std::pin::pin!(owner.resolve_fresh_until(key, deadline));
            // The clock moves here too: a walk may wait for a timer before its first request.
            let (source, transaction) = {
                let mut captured = std::pin::pin!(peer.capture_get(target));
                let mut waited = 0;
                loop {
                    assert!(waited < 800, "early={early}: no GET within 4 s");
                    waited += 1;
                    tokio::select! {
                        biased;
                        held = &mut captured => break held,
                        result = &mut lookup => {
                            panic!("early={early}: ended before its GET: {result:?}")
                        }
                        () = async {
                            handle.info().await.expect("actor alive");
                            tokio::time::advance(Duration::from_millis(5)).await;
                        } => {}
                    }
                }
            };
            peer.reply_get_and_refer(source, &transaction, &item, &next)
                .await;
            // Past the settle time of an early hand-over, short of any request timeout.
            let mut done = None;
            for _ in 0..300 {
                tokio::select! {
                    biased;
                    result = &mut lookup => {
                        done = Some(result);
                        break;
                    }
                    () = async {
                        handle.info().await.expect("actor alive");
                        tokio::time::advance(Duration::from_millis(1)).await;
                    } => {}
                }
            }
            clock.abort();
            tokio::time::resume();
            match done {
                Some(result) => (true, result),
                None => (false, lookup.await),
            }
        };
        assert_eq!(in_settle_time, early);
        assert_eq!(result.expect("held record").addresses(), &[address]);
        // Only the whole walk grants a lease.
        assert_eq!(owner.resolver.cache_deadline(key).is_none(), early);
    }
    owner.close().await.expect("actual early owner joins");
}

#[tokio::test]
async fn only_a_new_fresh_record_of_the_key_may_end_a_walk_early() {
    let (mut peer, mut owner, _clock) = setup().await;
    let address = "127.0.0.1:9001".parse::<SocketAddr>().expect("socket");
    let item = record_at(0xc4, WALL, address);
    let key = EndpointId::from_bytes(item.key()).expect("record key");
    let early = |owner: &RuntimeOwner, item: &MutableItem| {
        owner.resolver.lookup_hint(key, WALL).delivers_early(item)
    };
    assert!(early(&owner, &item));
    assert!(!early(&owner, &record(0xc4, WALL - 300_000_001)), "stale");
    assert!(!early(&owner, &record(0xc5, WALL)), "another key");
    drop(
        resolve(&mut owner, &mut peer, &item)
            .await
            .expect("complete walk"),
    );
    assert!(!early(&owner, &item), "known already");
    assert!(early(&owner, &record_at(0xc4, WALL + 1, address)));
    owner.close().await.expect("actual hint owner joins");
}
