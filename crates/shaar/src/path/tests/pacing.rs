// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! When the policy starts an attempt ahead of its schedule, and how the pause between the
//! maintenance attempts of a spent budget grows and starts over.

use super::{Decision, Event, Mode, PathKind, PathPolicy, PolicyConfig};

/// A native-only policy whose first attempt failed at 3 s: the next is due 500 ms later.
fn in_backoff() -> PathPolicy {
    let mut policy =
        PathPolicy::new(Mode::Signal, PolicyConfig::default(), 0).expect("valid policy");
    assert!(matches!(
        policy.step(0, Event::Tick),
        Decision::AttemptNative { attempt: 1, .. }
    ));
    assert_eq!(
        policy.step(3_000, Event::AttemptFailed { attempt: 1 }),
        Decision::Wait
    );
    policy
}

/// Turns red if the event is ignored (the attempt would wait for 3500) or schedules a
/// second attempt while one runs.
#[test]
fn an_expedite_in_the_backoff_issues_the_next_attempt_now() {
    let mut policy = in_backoff();
    assert_eq!(policy.step(3_100, Event::Tick), Decision::Wait);
    assert_eq!(
        policy.step(3_100, Event::Expedite),
        Decision::AttemptNative {
            attempt: 2,
            deadline: 6_100
        }
    );
    assert!(policy.attempt_is_in_flight());
}

/// Turns red if an announcement can start a second attempt beside one that is running.
#[test]
fn an_expedite_changes_nothing_while_an_attempt_runs() {
    let mut policy =
        PathPolicy::new(Mode::Signal, PolicyConfig::default(), 0).expect("valid policy");
    assert!(matches!(
        policy.step(0, Event::Tick),
        Decision::AttemptNative { attempt: 1, .. }
    ));
    assert_eq!(policy.step(1_000, Event::Expedite), Decision::Wait);
    assert_eq!(policy.cooldown_deadline(), None);
    assert!(policy.attempt_is_in_flight());
}

/// Turns red if an announcement schedules an attempt under a native link that is up.
#[test]
fn an_expedite_changes_nothing_while_native_is_up() {
    let mut policy =
        PathPolicy::new(Mode::Signal, PolicyConfig::default(), 0).expect("valid policy");
    assert!(matches!(
        policy.step(0, Event::Tick),
        Decision::AttemptNative { attempt: 1, .. }
    ));
    assert_eq!(
        policy.step(100, Event::NativeUp { generation: 1 }),
        Decision::Use(PathKind::Native)
    );
    assert!(!matches!(
        policy.step(200, Event::Expedite),
        Decision::AttemptNative { .. }
    ));
    assert_eq!(policy.cooldown_deadline(), None);
}

/// Turns red if an announcement revives attempts after the budget is spent with no fallback.
#[test]
fn an_expedite_cannot_revive_a_spent_budget_without_a_fallback() {
    let config = PolicyConfig {
        max_attempts: 1,
        ..PolicyConfig::default()
    };
    let mut policy = PathPolicy::new(Mode::Signal, config, 0).expect("valid policy");
    assert!(matches!(
        policy.step(0, Event::Tick),
        Decision::AttemptNative { attempt: 1, .. }
    ));
    assert_eq!(
        policy.step(1, Event::AttemptFailed { attempt: 1 }),
        Decision::NativeExhausted
    );
    assert!(!matches!(
        policy.step(2, Event::Expedite),
        Decision::AttemptNative { .. }
    ));
    assert_eq!(policy.cooldown_deadline(), None);
}

/// With the budget spent and Yggdrasil up, the maintenance attempt also comes at once.
#[test]
fn an_expedite_brings_the_maintenance_attempt_forward() {
    let config = PolicyConfig {
        max_attempts: 1,
        ..PolicyConfig::default()
    };
    let mut policy = PathPolicy::new(Mode::Standby, config, 0).expect("valid policy");
    assert_eq!(
        policy.step(0, Event::YggdrasilReady { generation: 1 }),
        Decision::Use(PathKind::Yggdrasil)
    );
    assert!(matches!(
        policy.step(0, Event::Tick),
        Decision::AttemptNative { attempt: 1, .. }
    ));
    assert_eq!(
        policy.step(1, Event::AttemptFailed { attempt: 1 }),
        Decision::NativeExhausted
    );
    assert_eq!(policy.step(100, Event::Tick), Decision::Wait);
    assert!(matches!(
        policy.step(100, Event::Expedite),
        Decision::AttemptNative { attempt: 2, .. }
    ));
}

/// One ordinary attempt, then maintenance with the default 4 s and 60 s pauses.
fn spent() -> PathPolicy {
    let config = PolicyConfig {
        max_attempts: 1,
        ..PolicyConfig::default()
    };
    let mut policy = PathPolicy::new(Mode::Standby, config, 0).expect("valid policy");
    assert_eq!(
        policy.step(0, Event::YggdrasilReady { generation: 1 }),
        Decision::Use(PathKind::Yggdrasil)
    );
    assert!(matches!(
        policy.step(0, Event::Tick),
        Decision::AttemptNative { attempt: 1, .. }
    ));
    assert_eq!(
        policy.step(0, Event::AttemptFailed { attempt: 1 }),
        Decision::NativeExhausted
    );
    policy
}

/// Starts the scheduled attempt no sooner than its time and fails it at once: that time.
fn fail_next(policy: &mut PathPolicy) -> u64 {
    let due = policy.cooldown_deadline().expect("an attempt is scheduled");
    assert_eq!(policy.step(due - 1, Event::Tick), Decision::Wait);
    let Decision::AttemptNative { attempt, .. } = policy.step(due, Event::Tick) else {
        panic!("no attempt at {due}");
    };
    assert_eq!(
        policy.step(due, Event::AttemptFailed { attempt }),
        Decision::Wait
    );
    due
}

/// Starts the attempt that is due at `now` and fails it at once: `now`.
fn fail_next_from(policy: &mut PathPolicy, now: u64) -> u64 {
    let Decision::AttemptNative { attempt, .. } = policy.step(now, Event::Tick) else {
        panic!("no attempt at {now}");
    };
    policy.step(now, Event::AttemptFailed { attempt });
    now
}

/// Fails attempts until the pause is at its bound; returns the last failure.
fn grown(policy: &mut PathPolicy) -> u64 {
    let mut failed = 0;
    for _ in 0..8 {
        failed = fail_next(policy);
    }
    assert_eq!(policy.cooldown_deadline(), Some(failed + 60_000));
    failed
}

/// The pause after the latest failure at `failed`.
fn pause(policy: &PathPolicy, failed: u64) -> u64 {
    policy.cooldown_deadline().expect("scheduled") - failed
}

/// Turns red if the pause stays constant, passes its bound or wraps around.
#[test]
fn the_maintenance_pause_doubles_from_the_backoff_cap_to_the_maintenance_cap() {
    let mut policy = spent();
    let mut failed = 0;
    let mut pauses = vec![pause(&policy, failed)];
    for _ in 0..80 {
        failed = fail_next(&mut policy);
        pauses.push(pause(&policy, failed));
    }
    assert_eq!(pauses[..5], [4_000, 8_000, 16_000, 32_000, 60_000]);
    assert!(pauses[4..].iter().all(|pause| *pause == 60_000));
}

/// A bound below the backoff cap keeps the pause at the backoff cap.
#[test]
fn a_maintenance_cap_below_the_backoff_cap_keeps_the_pause_constant() {
    let config = PolicyConfig {
        max_attempts: 1,
        maintenance_cap: 1,
        ..PolicyConfig::default()
    };
    let mut policy = PathPolicy::new(Mode::Standby, config, 0).expect("valid policy");
    policy.step(0, Event::YggdrasilReady { generation: 1 });
    policy.step(0, Event::Tick);
    policy.step(0, Event::AttemptFailed { attempt: 1 });
    for _ in 0..3 {
        let failed = fail_next(&mut policy);
        assert_eq!(pause(&policy, failed), 4_000);
    }
}

/// Turns red if a ready dialer waits, or leaves the grown pause behind it.
#[test]
fn a_ready_dialer_starts_at_once_and_starts_the_pause_over() {
    let mut policy = spent();
    let now = grown(&mut policy) + 10;
    let Decision::AttemptNative { attempt, .. } = policy.step(now, Event::Expedite) else {
        panic!("no attempt at once");
    };
    policy.step(now, Event::AttemptFailed { attempt });
    assert_eq!(pause(&policy, now), 4_000);
    let failed = fail_next(&mut policy);
    assert_eq!(pause(&policy, failed), 8_000);
}

/// Turns red if a change of the standby link leaves the grown pause.
#[test]
fn a_backup_that_returns_starts_the_pause_over() {
    let mut policy = spent();
    let failed = grown(&mut policy);
    policy.step(failed + 10, Event::YggdrasilDown { generation: 1 });
    assert_eq!(policy.cooldown_deadline(), None);
    let back = failed + 20_000;
    policy.step(back, Event::YggdrasilReady { generation: 2 });
    assert_eq!(policy.cooldown_deadline(), Some(back), "due at once");
    let failed = fail_next_from(&mut policy, back);
    assert_eq!(pause(&policy, failed), 4_000);
}

/// Turns red if the first stream after a quiet time waits for the grown pause, if it starts
/// an attempt sooner than 4 s after a failure, or if steady streams hold the pause short.
#[test]
fn only_a_stream_after_a_quiet_time_starts_the_pause_over() {
    let mut policy = spent();
    let failed = grown(&mut policy);
    policy.stream_opened(failed + 1_000);
    assert_eq!(policy.cooldown_deadline(), Some(failed + 4_000));
    let failed = grown(&mut policy);
    policy.stream_opened(failed + 100_000);
    // Long after a failure the attempt is due at once, and one only.
    assert_eq!(policy.cooldown_deadline(), Some(failed + 100_000));
    assert!(matches!(
        policy.step(failed + 100_000, Event::Tick),
        Decision::AttemptNative { .. }
    ));
    assert_eq!(policy.step(failed + 100_000, Event::Tick), Decision::Wait);
    policy.stream_opened(failed + 100_001);
    assert_eq!(policy.cooldown_deadline(), None, "nothing beside it");
}

/// Turns red if streams closer together than the quiet time keep resetting the pause.
#[test]
fn steady_streams_let_the_pause_grow() {
    let mut policy = spent();
    policy.stream_opened(1);
    let mut failed = 0;
    for _ in 0..8 {
        let due = policy.cooldown_deadline().expect("scheduled");
        for at in (failed..due).step_by(30_000) {
            policy.stream_opened(at);
        }
        failed = fail_next(&mut policy);
    }
    assert_eq!(pause(&policy, failed), 60_000);
}

/// Turns red if a long sleep of the owner is answered with more than one attempt.
#[test]
fn a_late_poll_after_a_long_sleep_starts_one_attempt() {
    let mut policy = spent();
    let late = grown(&mut policy) + 86_400_000;
    assert!(matches!(
        policy.step(late, Event::Tick),
        Decision::AttemptNative { .. }
    ));
    assert_eq!(policy.step(late, Event::Tick), Decision::Wait);
    assert_eq!(policy.next_wakeup(), Some(late + 3_000));
}

/// Turns red if a recovered native path leaves the grown pause for the next outage.
#[test]
fn a_loss_after_a_success_starts_from_the_ordinary_budget_and_the_first_pause() {
    for held in [1, 5_000] {
        let mut policy = spent();
        let up = grown(&mut policy) + 10;
        policy.step(up, Event::NativeUp { generation: 1 });
        policy.step(up + held, Event::Tick);
        let lost = up + held;
        let decision = policy.step(lost, Event::NativeDown { generation: 1 });
        if held < 5_000 {
            // Unstable: the budget stays spent, the pause starts over.
            assert_eq!(pause(&policy, lost), 4_000);
        } else {
            assert!(matches!(decision, Decision::AttemptNative { .. }));
            assert_eq!(policy.attempts_used(), 1);
        }
    }
}
