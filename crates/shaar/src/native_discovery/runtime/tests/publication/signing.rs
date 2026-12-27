// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::super::fixture::LoopbackPeer;
use crate::identity::Identity;
use crate::native_discovery::runtime::clock::TestClock;
use crate::native_discovery::runtime::owner::RuntimeOwner;
use crate::native_discovery::runtime::publisher::PublicationStatus;
use crate::native_discovery::runtime::publisher::fault::{PublicationEvents, RefreshFailure};
use crate::{PublicationOutcome, ServerEvent};
use iroh::Watcher as _;
use iroh_base::TransportAddr;
use std::time::Duration;
use tokio::sync::broadcast;
use tokio::time::{advance, pause, resume, timeout};

const WALL: i64 = 1_700_000_000_000_000;

/// A periodic refresh whose signing fails keeps the owner active: the packet
/// never reaches the peer, the status goes unavailable, and no clock fault fires.
#[tokio::test]
async fn signing_failure_reports_once_and_stays_active() {
    let mut peer = LoopbackPeer::bind().await;
    let std::net::SocketAddr::V4(bootstrap) = peer.address else {
        panic!("expected IPv4 loopback");
    };
    let mut seed = [0x7C; 32];
    seed[16..].fill(0x80);
    let clock = TestClock::new(WALL);
    let mut owner = RuntimeOwner::start_controlled(
        Identity::from_seed(seed),
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[bootstrap],
        clock.clone(),
    )
    .await
    .expect("controlled publisher");
    let (sender, mut events) = broadcast::channel(8);
    owner
        .publication_handle()
        .observe(PublicationEvents(Some(sender.downgrade())));
    let address = TransportAddr::Ip("127.0.0.1:9200".parse().expect("published address"));
    let mut put = Box::pin(owner.replace(vec![address]));
    let (source, transaction, _) = tokio::select! {
        held = peer.capture_put() => held,
        result = &mut put => panic!("initial PUT ended early: {result:?}"),
    };
    peer.acknowledge(source, &transaction).await;
    put.await.expect("initial publication succeeds");
    let initial = owner.barrier().await.expect("initial completion");
    assert_eq!(initial.refresh_count, 0);
    let mut updates = owner.publication_updates();
    assert!(matches!(
        *updates.borrow_and_update(),
        PublicationStatus::Published { .. }
    ));
    owner
        .publication_handle()
        .clock_fault
        .refresh_failure
        .set(RefreshFailure::Signing)
        .expect("one failure per owner");
    clock.set_wall(WALL + 10_000_000);
    clock.set_monotonic(10_000_000);
    pause();
    advance(Duration::from_secs(11)).await;
    resume();

    let bound = Duration::from_secs(5);
    timeout(bound, updates.changed())
        .await
        .expect("signing failure changes status")
        .expect("publisher remains open");
    let receipt = timeout(bound, owner.barrier())
        .await
        .expect("owner stays responsive")
        .expect("publisher responds");
    assert_eq!(receipt.refresh_count, 1);
    assert!(matches!(
        *updates.borrow(),
        PublicationStatus::Unavailable { .. }
    ));
    assert!(receipt.active, "a signing failure keeps the owner active");
    assert_eq!(receipt.cleanup_count, initial.cleanup_count);
    assert_eq!(
        events.try_recv(),
        Ok(ServerEvent::Publication(PublicationOutcome::Failing {
            retry_step: 0
        }))
    );
    assert_eq!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    );
    owner.close().await.expect("publisher and actor joined");
}
