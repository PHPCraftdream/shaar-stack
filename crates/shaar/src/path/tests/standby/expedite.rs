// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A link that the native dialer holds is dialed at once and not at the end of the backoff
//! (leaf BDAY-6b). The backoff is 500 ms, the attempt timeout 30 ms.

use tokio::time::Instant;

use super::fakes::{Dial, Events, FakeDial, Rig, ms, rig_with, roomy};
use crate::path::{Mode, PathKind, PolicyConfig, StandbyError};

fn slow_backoff() -> PolicyConfig {
    PolicyConfig {
        backoff_base: 500,
        backoff_cap: 500,
        ..roomy()
    }
}

/// A rig whose native dialer announces a link at `ready_at` (never when `None`).
fn rig_ready_at(
    ready_at: Option<u64>,
    native: &[Dial],
    fallback: &[Dial],
    mode: Mode,
    config: PolicyConfig,
) -> Rig {
    let events = Events::default();
    let start = Instant::now();
    let (dialer, shared) = FakeDial::new("native closed", native, &events, start);
    let dialer = match ready_at {
        Some(at) => dialer.ready_at(at),
        None => dialer,
    };
    let fallback = FakeDial::new("fallback closed", fallback, &events, start);
    rig_with((dialer, shared), fallback, events, mode, config)
}

/// The announcement of a link in hand starts the next attempt at that moment. Turns red if the
/// owner waits out the backoff (the second attempt would start at 500 ms) or if the announcement
/// is not heard while the native side is idle.
#[tokio::test(start_paused = true)]
async fn a_link_in_hand_is_dialed_at_once_and_not_after_the_backoff() {
    let mut ready = rig_ready_at(
        Some(100),
        &[Dial::Fail, Dial::Up(None)],
        &[],
        Mode::Signal,
        slow_backoff(),
    );
    assert_eq!(ready.owner.follow().await, Ok(PathKind::Native));
    assert_eq!(
        ms(ready.start),
        100,
        "the attempt starts at the announcement"
    );
    assert_eq!(ready.native_dials(), [(0, 30), (100, 130)]);

    // The same script without the announcement waits out the whole backoff.
    let mut plain = rig_ready_at(
        None,
        &[Dial::Fail, Dial::Up(None)],
        &[],
        Mode::Signal,
        slow_backoff(),
    );
    assert_eq!(plain.owner.follow().await, Ok(PathKind::Native));
    assert_eq!(ms(plain.start), 500);
    assert_eq!(plain.native_dials(), [(0, 30), (500, 530)]);
}

/// A refused announcement (no attempt is allowed: the budget is spent and no fallback is up) starts
/// no attempt and is not repeated until a native task ends, so the owner does not spin. Turns red
/// if the announcement is polled again at every pass (the fake dialer stops a spin) or if it
/// starts an attempt that the policy did not allow.
#[tokio::test(start_paused = true)]
async fn a_refused_announcement_starts_no_attempt_and_is_not_repeated() {
    let config = PolicyConfig {
        max_attempts: 1,
        ..roomy()
    };
    let mut rig = rig_ready_at(Some(0), &[Dial::Fail], &[Dial::Hang], Mode::Standby, config);
    assert_eq!(rig.owner.follow().await, Err(StandbyError::Unavailable));
    assert_eq!(ms(rig.start), 30, "the fallback dial times out at 30 ms");
    assert_eq!(rig.native_dials(), [(0, 30)], "no extra native attempt");
}
