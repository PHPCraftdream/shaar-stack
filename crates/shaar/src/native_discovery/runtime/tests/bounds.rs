// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::super::{PublisherState, RuntimeError, RuntimeOwner, endpoint_key, to_mutable};
use super::fixture::{CapturedPut, LoopbackPeer};
use super::lifetime::{unique_warm_dir, unix_now_secs, within};
use crate::identity::Identity;
use crate::native_discovery::runtime::clock::ClockSample;
use crate::native_discovery::runtime::publisher::warm_cache::policy::AddressPolicy;
use crate::native_discovery::runtime::publisher::warm_cache::{self, LoadStatus, Stored};
use iroh_base::TransportAddr;
use std::future::Future;
use std::time::Duration;

fn address(port: u16) -> TransportAddr {
    TransportAddr::Ip(
        format!("127.0.0.1:{port}")
            .parse()
            .expect("loopback address"),
    )
}

fn bootstrap(peer: &LoopbackPeer) -> std::net::SocketAddrV4 {
    match peer.address {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => panic!("peer must bind IPv4 loopback"),
    }
}

#[tokio::test]
async fn expired_absolute_deadline_does_not_enqueue_or_change_cleanup_state() {
    let peer = LoopbackPeer::bind().await;
    let mut owner = RuntimeOwner::start(
        Identity::from_seed([0xa1; 32]),
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[bootstrap(&peer)],
    )
    .await
    .expect("owned loopback DHT");
    let before = owner
        .barrier()
        .await
        .expect("initial actual cleanup receipt");
    let result = owner
        .replace_until(vec![address(9120)], tokio::time::Instant::now())
        .await;
    assert!(matches!(result, Err(RuntimeError::DeadlineExceeded)));
    let after = owner
        .barrier()
        .await
        .expect("owner responds after expired request");
    assert_eq!(
        after, before,
        "expired caller did not change actual cleanup state"
    );
    assert!(!after.active);
    owner.close().await.expect("owner and actor joined");
}

#[tokio::test]
async fn cancelled_real_put_cleanup_allows_later_real_publication() {
    let cleanup_count = std::cell::Cell::new(None);
    let cleanup_active = std::cell::Cell::new(None);
    let publication_result = std::cell::RefCell::new(None);
    let mut flake = crate::startup::facade::tests::Flake959Guard::new("setup", || {
        format!(
            "cleanup_count={:?}; cleanup_active={:?}; publication_result={:?}",
            cleanup_count.get(),
            cleanup_active.get(),
            publication_result.borrow()
        )
    });
    let mut peer = LoopbackPeer::bind().await;
    let mut owner = RuntimeOwner::start(
        Identity::from_seed([0xa2; 32]),
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[bootstrap(&peer)],
    )
    .await
    .expect("owned loopback DHT");
    flake.mark("held_put_wait");
    let mut old = Box::pin(owner.replace(vec![address(9121)]));
    let (source, transaction, _) = tokio::select! {
        held = peer.capture_put() => held,
        result = &mut old => panic!("PUT terminated before held fixture reply: {result:?}"),
    };
    drop(old);
    flake.mark("cleanup_barrier");
    let cleanup = owner
        .barrier()
        .await
        .expect("actual old PUT cleanup barrier");
    cleanup_count.set(Some(cleanup.cleanup_count));
    cleanup_active.set(Some(cleanup.active));
    assert!(
        !cleanup.active,
        "cancelled requester did not leave an active generation"
    );
    flake.mark("later_publication");
    let (result, receipt) =
        tokio::join!(owner.replace(vec![address(9122)]), peer.serve_until_put());
    let publication_observed = result
        .as_ref()
        .map(|_| ())
        .map_err(|error| error.trace_token());
    *publication_result.borrow_mut() = Some(publication_observed);
    assert!(
        result.is_ok(),
        "later production replacement receives actual PUT acknowledgement"
    );
    assert_eq!(
        receipt.key,
        Identity::from_seed([0xa2; 32]).public_key_bytes()
    );
    flake.mark("acknowledge");
    peer.acknowledge(source, &transaction).await;
    flake.mark("owner_close");
    owner.close().await.expect("owner and actor joined");
}

#[tokio::test]
async fn periodic_refresh_observes_one_fresh_put_after_elapsed_intervals() {
    let mut peer = LoopbackPeer::bind().await;
    let clock = super::super::TestClock::new(1_700_000_000_000_000);
    let mut owner = RuntimeOwner::start_controlled(
        Identity::from_seed([0xa3; 32]),
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[bootstrap(&peer)],
        clock.clone(),
    )
    .await
    .expect("owned loopback DHT");
    let (first_result, initial) =
        tokio::join!(owner.replace(vec![address(9123)]), peer.serve_until_put());
    assert!(first_result.is_ok());
    let initial_receipt = owner.barrier().await.expect("initial publication receipt");
    assert_eq!(initial_receipt.refresh_count, 0);

    tokio::time::pause();
    clock.set(initial.sequence + 180_000_000);
    clock.set_monotonic(180_000_000);
    tokio::time::advance(Duration::from_secs(180)).await;
    tokio::time::resume();
    let refreshed = peer.serve_until_put().await;
    assert!(refreshed.sequence > initial.sequence);
    assert_ne!(refreshed.signature, initial.signature);
    assert_eq!(refreshed.value, initial.value);
    let stable = owner.barrier().await.expect("refresh cleanup observation");
    assert!(
        stable.active,
        "successful production refresh remains published"
    );
    assert_eq!(
        stable.refresh_count, 1,
        "one refresh completed on the production path"
    );
    owner.close().await.expect("owner and actor joined");
}

#[tokio::test]
async fn wake_restarts_held_initial_and_refresh_puts_and_advances_idle_refresh() {
    let mut peer = LoopbackPeer::bind().await;
    let wall = 1_700_000_000_000_000;
    let clock = super::super::TestClock::new(wall);
    let mut seed = [0_u8; 32];
    seed[..2].copy_from_slice(&0xd7a4_u16.to_le_bytes());
    let mut owner = RuntimeOwner::start_controlled(
        Identity::from_seed(seed),
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[bootstrap(&peer)],
        clock.clone(),
    )
    .await
    .expect("owned loopback DHT");
    let mut replace = Box::pin(owner.replace(vec![address(9124)]));
    let (old_source, old_tx, old) = tokio::select! {
        held = within("initial PUT", peer.capture_put()) => held,
        result = &mut replace => panic!("initial PUT not held: {result:?}"),
    };
    tokio::time::pause();
    clock.set(wall + 600_000_000);
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::time::resume();
    let (source, tx, initial) = tokio::select! {
        biased;
        result = &mut replace => panic!("reply before fresh PUT: {result:?}"),
        // The held request can time out under the advanced clock and be sent
        // again before the wake is sampled: that copy of the old record is not
        // the PUT of the wake.
        held = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let put = peer.capture_put().await;
                if put.2.sequence != old.sequence {
                    break put;
                }
            }
        }) => {
            held.expect("prompt initial wake PUT")
        }
    };
    assert_eq!(initial.sequence, wall + 600_000_000);
    assert_ne!(initial.signature, old.signature);
    assert_eq!(initial.value, old.value);
    assert_ne!(tx, old_tx);
    std::future::poll_fn(|cx| {
        assert!(replace.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    peer.acknowledge(source, &tx).await;
    within("fresh initial ACK", replace)
        .await
        .expect("published");
    peer.acknowledge(old_source, &old_tx).await;
    let receipt = owner.barrier().await.expect("initial cleanup");
    assert_eq!(receipt.cleanup_count, 2);

    // Complete the one-off early refresh before testing the regular 60 s window.
    let mut updates = owner.publication_updates();
    updates.borrow_and_update();
    tokio::time::pause();
    clock.set(wall + 610_000_000);
    clock.set_monotonic(10_000_000);
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::time::resume();
    let (source, tx, held) = within("early refresh", peer.capture_put()).await;
    tokio::time::pause();
    clock.set(wall + 1_210_000_000);
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::time::resume();
    let (fresh_source, fresh_tx, early) = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            // As above: a repeat of the held record is skipped.
            let put = peer.capture_put().await;
            if put.2.sequence != held.sequence {
                break put;
            }
        }
    })
    .await
    .expect("prompt refresh wake PUT");
    assert_eq!(early.sequence, wall + 1_210_000_000);
    assert_ne!(early.signature, held.signature);
    assert_eq!(early.value, initial.value);
    let receipt = owner.barrier().await.expect("refresh cleanup");
    assert_eq!(receipt.cleanup_count, 3);
    peer.acknowledge(fresh_source, &fresh_tx).await;
    peer.acknowledge(source, &tx).await;
    within("early publication", updates.changed())
        .await
        .expect("publisher alive");
    assert_eq!(
        owner.barrier().await.expect("early receipt").refresh_count,
        1
    );

    tokio::time::pause();
    clock.set(wall + 1_810_000_000);
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::time::resume();
    let refreshed = tokio::time::timeout(Duration::from_secs(5), peer.serve_until_put())
        .await
        .expect("wake PUT before the regular refresh");
    assert!(refreshed.sequence > early.sequence);
    assert_eq!(refreshed.value, initial.value);
    assert_eq!(
        owner.barrier().await.expect("wake receipt").refresh_count,
        2
    );
    owner.close().await.expect("owner and actor joined");
}

#[tokio::test]
async fn stale_desire_snapshot_is_superseded_before_any_put_and_matching_snapshot_publishes() {
    let mut peer = LoopbackPeer::bind().await;
    let clock = super::super::TestClock::new(1_700_000_000_000_000);
    let mut seed = [0xea_u8; 32];
    seed[16..].fill(0x02);
    let identity = Identity::from_seed(seed);
    let public_bytes = identity.public_key_bytes();
    let mut owner = RuntimeOwner::start_controlled(
        identity,
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[bootstrap(&peer)],
        clock,
    )
    .await
    .expect("owned loopback DHT");
    let publisher = owner.publication_handle();
    publisher.desire(&[address(9125)]);
    let (stale_admitted, _stale_receipt) = tokio::sync::oneshot::channel();
    let stale_result = within("stale refusal", async {
        tokio::select! {
            _ = peer.capture_put() => panic!("stale PUT"),
            result = publisher.replace_with_admission(vec![address(9124)], stale_admitted) => result,
        }
    }).await;
    assert!(
        matches!(stale_result, Err(RuntimeError::Superseded)),
        "stale snapshot must be refused at the signing gate: {stale_result:?}"
    );
    let (admitted, _admission_receipt) = tokio::sync::oneshot::channel();
    let (result, receipt) = within("matching publication", async {
        tokio::join!(
            publisher.replace_with_admission(vec![address(9125)], admitted),
            peer.serve_until_put()
        )
    })
    .await;
    assert!(
        result.is_ok(),
        "a matching snapshot publishes through the same admission path: {result:?}"
    );
    assert_eq!(receipt.key, public_bytes);
    assert_eq!(
        decoded_addresses(&receipt),
        vec![std::net::SocketAddr::from(([127, 0, 0, 1], 9125))],
        "the matching PUT publishes the desired snapshot"
    );
    owner.close().await.expect("owner and actor joined");
}

#[tokio::test]
async fn queued_replace_keeps_original_deadline_through_held_cleanup() {
    let queued_result = std::cell::RefCell::new(None);
    let cleanup_count = std::cell::Cell::new(None);
    let cleanup_active = std::cell::Cell::new(None);
    let publication_result = std::cell::RefCell::new(None);
    let mut flake = crate::startup::facade::tests::Flake959Guard::new("setup", || {
        format!(
            "queued_result={:?}; cleanup_count={:?}; cleanup_active={:?}; publication_result={:?}",
            queued_result.borrow(),
            cleanup_count.get(),
            cleanup_active.get(),
            publication_result.borrow()
        )
    });
    let mut peer = LoopbackPeer::bind().await;
    let identity = Identity::from_seed([0xc1; 32]);
    let mut owner = RuntimeOwner::start(
        identity.clone(),
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[bootstrap(&peer)],
    )
    .await
    .expect("owned loopback DHT");
    flake.mark("old_put_wait");
    let mut old = Box::pin(owner.replace(vec![address(9401)]));
    let held = peer.capture_put();
    let (source, transaction, _) = tokio::select! {
        held = held => held,
        result = &mut old => panic!("initial PUT ended before held reply: {result:?}"),
    };
    let handle = owner.dht_handle().expect("actual owned DHT handle");
    let observer = handle.publication_observer();
    let old_cleanup = observer.hold_cleanup().expect("hold actual PUT cleanup");
    flake.mark("held_cleanup_wait");
    drop(old);
    let mut cleanup_wait = Box::pin(observer.wait_cleanup_held());
    cleanup_wait.as_mut().await;

    tokio::time::pause();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut queued = Box::pin(owner.replace_until(vec![address(9402)], deadline));
    flake.mark("queued_initial_poll");
    std::future::poll_fn(|cx| {
        let poll = queued.as_mut().poll(cx);
        if let std::task::Poll::Ready(result) = &poll {
            let observed = result
                .as_ref()
                .map(|_| ())
                .map_err(|error| error.trace_token());
            *queued_result.borrow_mut() = Some(observed);
        }
        assert!(
            poll.is_pending(),
            "queued caller remains pending while cleanup is held"
        );
        std::task::Poll::Ready(())
    })
    .await;
    flake.mark("queued_deadline_advance");
    tokio::time::advance(Duration::from_secs(10)).await;
    flake.mark("queued_deadline_wait");
    let result = (&mut queued).await;
    let queued_observed = result
        .as_ref()
        .map(|_| ())
        .map_err(|error| error.trace_token());
    *queued_result.borrow_mut() = Some(queued_observed);
    assert!(matches!(result, Err(RuntimeError::DeadlineExceeded)));
    flake.mark("release_old_cleanup");
    drop(queued);
    old_cleanup.release();
    drop(cleanup_wait);
    tokio::time::resume();

    flake.mark("cleanup_barrier");
    let cleanup = owner
        .barrier()
        .await
        .expect("old generation cleanup receipt");
    cleanup_count.set(Some(cleanup.cleanup_count));
    cleanup_active.set(Some(cleanup.active));
    assert!(cleanup.cleanup_count > 0);
    assert!(!cleanup.active);
    flake.mark("later_publication");
    let (result, replacement) =
        tokio::join!(owner.replace(vec![address(9403)]), peer.serve_until_put());
    let publication_observed = result
        .as_ref()
        .map(|_| ())
        .map_err(|error| error.trace_token());
    *publication_result.borrow_mut() = Some(publication_observed);
    assert!(
        result.is_ok(),
        "owner remains usable after queued deadline expires"
    );
    let expected = Identity::from_seed([0xc1; 32]);
    assert_eq!(replacement.key, expected.public_key_bytes());
    assert_eq!(
        decoded_addresses(&replacement),
        vec!["127.0.0.1:9403".parse().expect("published endpoint")]
    );
    flake.mark("acknowledge");
    peer.acknowledge(source, &transaction).await;
    flake.mark("owner_close");
    owner.close().await.expect("publisher and actor joined");
}

fn decoded_addresses(captured: &CapturedPut) -> Vec<std::net::SocketAddr> {
    use iroh_dns::endpoint_info::EndpointInfo;
    use iroh_dns::pkarr::SignedPacket;
    let mut envelope = Vec::with_capacity(104 + captured.value.len());
    envelope.extend_from_slice(&captured.key);
    envelope.extend_from_slice(&captured.signature);
    envelope.extend_from_slice(&captured.sequence.to_be_bytes());
    envelope.extend_from_slice(&captured.value);
    let packet = SignedPacket::from_bytes(&envelope).expect("captured PUT signature verifies");
    EndpointInfo::from_pkarr_signed_packet(&packet)
        .expect("captured PUT decodes as endpoint info")
        .ip_addrs()
        .copied()
        .collect()
}

/// Takes every place of the owner's request budget, so its next PUT is refused at once.
pub(super) fn fill_request_budget(owner: &RuntimeOwner) -> Vec<n0_mainline::OwnedPutAdmission> {
    let handle = owner.dht_handle().expect("actual owned DHT handle");
    (0..24u8)
        .map(|index| {
            let identity = Identity::from_seed([index + 1; 32]);
            let mut publisher =
                PublisherState::new(endpoint_key(&identity).expect("valid identity key"));
            let sample = ClockSample {
                wall_us: 1_700_000_000_000_000,
                monotonic_before_us: 0,
                monotonic_after_us: 0,
            };
            let (_, snapshot) = publisher
                .replace(&identity, &[address(9300 + u16::from(index))], sample)
                .expect("signed mutable item");
            let item =
                to_mutable(&snapshot.expect("nonempty snapshot")).expect("convert signed item");
            handle
                .put_mutable_until(item, tokio::time::Instant::now() + Duration::from_secs(60))
                .expect("admission acquires request budget before polling")
        })
        .collect()
}

#[tokio::test]
async fn request_budget_capacity_recovers_after_admission_cleanup() {
    let mut peer = LoopbackPeer::bind().await;
    let mut owner = RuntimeOwner::start(
        Identity::from_seed([0xb0; 32]),
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[bootstrap(&peer)],
    )
    .await
    .expect("owned loopback DHT");
    let admissions = fill_request_budget(&owner);

    let result = owner.replace(vec![address(9200)]).await;
    assert!(matches!(result, Err(RuntimeError::PutAdmission(error))
        if error.error == n0_mainline::ResourceError::OperationLimit
            && error.cleanup == n0_mainline::OwnedPutCleanup::Clean));
    let receipt = owner
        .barrier()
        .await
        .expect("owner remains responsive after local rejection");
    assert!(!receipt.active);

    for mut admission in admissions {
        assert_eq!(
            admission.cancel_and_wait().await,
            n0_mainline::OwnedPutCleanup::Clean
        );
    }
    let (result, receipt) =
        tokio::join!(owner.replace(vec![address(9201)]), peer.serve_until_put());
    assert!(
        result.is_ok(),
        "request capacity recovers for a real acknowledged publication"
    );
    assert_eq!(
        receipt.key,
        Identity::from_seed([0xb0; 32]).public_key_bytes()
    );
    owner.close().await.expect("publisher and actor joined");
}

#[tokio::test]
async fn a_read_slower_than_the_bound_starts_the_actor_cold() {
    let dir = unique_warm_dir("cold");
    let warm_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("warm node socket");
    let warm_address = match warm_socket.local_addr().expect("warm node address") {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => panic!("warm node must bind IPv4 loopback"),
    };
    // A previous run persisted exactly one warm node.
    let path = warm_cache::default_path(&dir);
    let written = warm_cache::write_cache(
        &path,
        &[Stored {
            address: warm_address,
            verified_at_secs: unix_now_secs().saturating_sub(60),
        }],
        AddressPolicy::AllowLoopback,
    )
    .expect("seed document");
    assert_eq!(written, 1);
    assert!(
        warm_cache::program::arm_slow_read_for_test(&dir),
        "the slow-read hook arms once"
    );
    let mut peer = LoopbackPeer::bind().await;
    let bootstrap = match peer.address {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => panic!("peer must bind IPv4 loopback"),
    };
    let mut owner = RuntimeOwner::start_mirrored(
        Identity::from_seed([0x79; 32]),
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[bootstrap],
        None,
        Default::default(),
        Some(dir.clone()),
    )
    .await
    .expect("cold-started owner");
    warm_cache::program::disarm_slow_read_for_test(&dir);
    // The cold actor contacts ONLY the bootstrap.
    let mut replace = Box::pin(owner.replace(vec![TransportAddr::Ip(
        "127.0.0.1:9312".parse().expect("published address"),
    )]));
    let held = tokio::select! {
        held = within("cold start PUT", peer.capture_put()) => held,
        result = &mut replace => panic!("replace finished before its PUT: {result:?}"),
    };
    // The held PUT is acknowledged at once: it expires 500 ms after departure, and a
    // datagram that reached the warm node earlier is still buffered for the check below.
    peer.acknowledge(held.0, &held.1).await;
    within("cold publication", &mut replace)
        .await
        .expect("cold publication acknowledged");
    drop(replace);
    let mut datagram = [0; 2048];
    let quiet = tokio::time::timeout(
        std::time::Duration::from_millis(400),
        warm_socket.recv_from(&mut datagram),
    )
    .await;
    assert!(quiet.is_err(), "the dropped read applied no warm candidate");
    owner.close().await.expect("joined close with warm flush");
    // The late result was never applied anywhere: the persisted document
    // carries only the node this run actually verified.
    let loaded = warm_cache::read_cache(&path, unix_now_secs(), AddressPolicy::AllowLoopback);
    assert_eq!(loaded.status, LoadStatus::Loaded);
    assert_eq!(loaded.entries.len(), 1, "only the re-verified bootstrap");
    assert_eq!(loaded.entries[0].address, bootstrap);
    assert_ne!(loaded.entries[0].address, warm_address);
}
