// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The on-demand fallback (leaf PDN-3): dialed only while the native path is missing and
//! released when it carries payload again. `config()`: grace 20, attempt timeout 30,
//! backoff 5 doubling to 20, hold 50.

use std::sync::Arc;

use super::fakes::{
    Dial, Events, FakeDial, Rig, cancelled_after, log, ms, rig_with, roomy, ygg_lease,
};
use crate::path::{Mode, PathKind, PolicyConfig};

fn on_demand(native: &[Dial], fallback: &[Dial], config: PolicyConfig) -> Rig {
    let events = Events::default();
    let start = tokio::time::Instant::now();
    let native = FakeDial::new("native closed", native, &events, start);
    let fallback = FakeDial::new("fallback closed", fallback, &events, start);
    let mut rig = rig_with(native, fallback, events, Mode::Standby, config);
    rig.owner = rig.owner.on_demand();
    rig
}

/// Turns red if the fallback is dialed beside a native attempt that succeeds.
#[tokio::test(start_paused = true)]
async fn a_native_path_that_comes_up_dials_no_fallback() {
    let mut rig = on_demand(&[Dial::Up(None)], &[Dial::Up(None)], roomy());
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Native));
    assert!(cancelled_after(200, rig.owner.follow()).await);
    assert_eq!(rig.fallback_dials(), []);
}

/// Turns red if the fallback starts before the first native attempt has failed, or waits
/// longer than that.
#[tokio::test(start_paused = true)]
async fn the_fallback_is_dialed_when_the_first_native_attempt_has_failed() {
    let mut rig = on_demand(&[Dial::Hang], &[Dial::Up(None)], roomy());
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Yggdrasil));
    assert_eq!(ms(rig.start), 30);
    assert_eq!(rig.fallback_dials(), [(30, 60)]);
}

/// Turns red if a native path that returned leaves the fallback held or dialed, if a lease
/// of the consumer is revoked, or if the next loss gets no fallback again.
#[tokio::test(start_paused = true)]
async fn a_returned_native_path_releases_the_fallback_and_a_new_loss_dials_it_again() {
    let mut rig = on_demand(
        &[Dial::Fail, Dial::Up(Some(100)), Dial::Fail, Dial::Fail],
        &[Dial::Up(None), Dial::Up(None)],
        roomy(),
    );
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Yggdrasil));
    let lease = ygg_lease(rig.owner.route());
    // Native is up at 5; payload returns to it one hold later.
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Native));
    assert_eq!(ms(rig.start), 55);
    assert!(cancelled_after(40, rig.owner.follow()).await);
    assert_eq!(log(&rig.fallback).links_dropped, 0, "the lease holds it");
    assert_eq!(Arc::strong_count(&lease), 1, "the owner let go");
    drop(lease);
    assert_eq!(log(&rig.fallback).links_dropped, 1);
    assert_eq!(rig.fallback_dials().len(), 1, "no standby beside native");

    // Lost at 100: the fallback is dialed at once and carries payload after the grace.
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Yggdrasil));
    assert_eq!(ms(rig.start), 120);
    assert_eq!(rig.fallback_dials()[1], (100, 130));
}
