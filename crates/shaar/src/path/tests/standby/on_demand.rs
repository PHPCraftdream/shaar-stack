// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The on-demand fallback (leaf PDN-3): dialed only while the native path is missing and
//! released once it has carried payload and stayed up for the hold. `config()`: grace 20, attempt timeout 30,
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
    // Native is up at 5; as the first link it carries payload at once.
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Native));
    assert_eq!(ms(rig.start), 5);
    // Held for one hold, until 55.
    assert!(cancelled_after(40, rig.owner.follow()).await);
    // The link and the watch of its loss hold it.
    assert!(Arc::strong_count(&lease) > 1, "the owner still holds it");
    assert!(cancelled_after(20, rig.owner.follow()).await);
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

/// Turns red if the standby is released as soon as the first native link carries payload:
/// the redial would hang, and the early loss would find no standby.
#[tokio::test(start_paused = true)]
async fn a_first_link_that_dies_early_moves_to_the_still_held_standby() {
    let mut rig = on_demand(
        &[Dial::Fail, Dial::Up(Some(30)), Dial::Fail, Dial::Fail],
        &[Dial::Up(None), Dial::Hang],
        roomy(),
    );
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Yggdrasil));
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Native));
    assert_eq!(ms(rig.start), 5);
    // Lost at 30, inside the hold: the grace ends at 50.
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Yggdrasil));
    assert_eq!(ms(rig.start), 50);
    assert_eq!(rig.fallback_dials(), [(0, 30)], "no redial");
    assert_eq!(log(&rig.fallback).links_dropped, 0);
}

/// Turns red if the route observer misses a loss or a return, or names a path that carries
/// nothing.
#[tokio::test(start_paused = true)]
async fn the_route_observer_reports_each_change_of_path_kind() {
    let mut rig = on_demand(
        &[Dial::Fail, Dial::Up(Some(100)), Dial::Fail, Dial::Fail],
        &[Dial::Up(None), Dial::Up(None)],
        roomy(),
    );
    let mut seen = Vec::new();
    // The standby, the returned native path, and the standby again after its loss.
    for expected in [PathKind::Yggdrasil, PathKind::Native, PathKind::Yggdrasil] {
        let followed = rig.owner.follow_observing_route(|route| seen.push(route));
        assert_eq!(followed.await, Ok(expected));
    }
    seen.dedup();
    let (native, ygg) = (Some(PathKind::Native), Some(PathKind::Yggdrasil));
    assert_eq!(seen, [None, ygg, native, None, ygg]);
}

/// A lane that knows no address. Turns red if the fallback waits for the native attempt to
/// fail before it is dialed, or carries payload before that attempt has ended.
#[tokio::test(start_paused = true)]
async fn before_native_the_fallback_is_dialed_at_once_and_waits_for_the_first_attempt() {
    let mut rig = on_demand(&[Dial::Hang], &[Dial::Up(None)], roomy());
    rig.owner = rig.owner.before_native();
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Yggdrasil));
    assert_eq!(ms(rig.start), 30, "the attempt has ended");
    assert_eq!(rig.fallback_dials(), [(0, 30)], "dialed beside it");
}

/// Turns red if a fallback that came up first takes the route from a native first attempt.
#[tokio::test(start_paused = true)]
async fn before_native_a_first_attempt_that_succeeds_comes_first() {
    let slow = Dial::Slow {
        ready_at_ms: 20,
        loss: None,
    };
    let mut rig = on_demand(&[slow], &[Dial::Up(None)], roomy());
    rig.owner = rig.owner.before_native();
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Native));
    assert_eq!(ms(rig.start), 20);
    assert!(cancelled_after(100, rig.owner.follow()).await);
    assert_eq!(
        log(&rig.fallback).links_dropped,
        1,
        "no standby beside native"
    );
}

/// [`on_demand`] before the native path has answered, over dialers that `shape` prepares.
fn before_native(
    native: &[Dial],
    fallback: &[Dial],
    shape: impl FnOnce(FakeDial, FakeDial) -> (FakeDial, FakeDial),
) -> Rig {
    let events = Events::default();
    let start = tokio::time::Instant::now();
    let (native, native_log) = FakeDial::new("native closed", native, &events, start);
    let (fallback, fallback_log) = FakeDial::new("fallback closed", fallback, &events, start);
    let (native, fallback) = shape(native, fallback);
    let mut rig = rig_with(
        (native, native_log),
        (fallback, fallback_log),
        events,
        Mode::Standby,
        roomy(),
    );
    rig.owner = rig.owner.on_demand().before_native();
    rig
}

/// Turns red if a dial that had nothing to start from ends the hold, and the fallback takes
/// the route from the native path that the next dial reaches.
#[tokio::test(start_paused = true)]
async fn a_dial_that_had_nothing_to_start_from_keeps_the_hold() {
    let mut rig = before_native(
        &[Dial::Fail, Dial::Up(None)],
        &[Dial::Up(None)],
        |native, fallback| (native.uninformed(1), fallback),
    );
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Native));
    assert_eq!(ms(rig.start), 5, "the second dial");
}

/// Turns red if a hold that no dial ends outlasts its bound of 7 s.
#[tokio::test(start_paused = true)]
async fn the_hold_ends_at_its_bound() {
    let mut rig = before_native(&[], &[Dial::Up(None)], |native, fallback| {
        (native.uninformed(usize::MAX), fallback)
    });
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Yggdrasil));
    assert_eq!(ms(rig.start), 7_000);
}

/// Turns red if a held fallback is dialed without room beside the native path, or is not
/// dialed once the hold is over.
#[tokio::test(start_paused = true)]
async fn a_held_fallback_without_room_is_dialed_only_after_the_hold() {
    let mut rig = before_native(&[Dial::Hang], &[Dial::Up(None)], |native, fallback| {
        (native, fallback.crowded())
    });
    assert_eq!(rig.owner.follow().await, Ok(PathKind::Yggdrasil));
    assert_eq!(rig.fallback_dials(), [(30, 60)]);
}
