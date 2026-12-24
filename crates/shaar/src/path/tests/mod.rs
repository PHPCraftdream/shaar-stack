// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Event-trace tests of the path policy. Each trace feeds observations at fixed
//! times and expects exactly the listed decisions; `Time` steps fire every wakeup
//! the policy asks for, the way an owner with a timer would.

mod negotiation;
mod owner;
mod pacing;
mod recovery;
mod standby;
mod traces;

use super::{ConfigError, Decision, Event, Millis, Mode, PathKind, PathPolicy, PolicyConfig};

/// One line of a trace.
pub(super) enum Step {
    /// Deliver an observation at the given time, then settle due work.
    Event(Millis, Event, &'static [Decision]),
    /// Let time pass up to and including the given time, firing wakeups.
    Time(Millis, &'static [Decision]),
    /// The policy asks to be woken at this time (or never).
    Wakeup(Option<Millis>),
    /// The payload path the policy has designated.
    Active(Option<PathKind>),
}

/// Step until nothing is due at `at`; a policy that never settles is a defect.
fn settle(policy: &mut PathPolicy, at: Millis, first: Event) -> Vec<Decision> {
    let mut decisions = Vec::new();
    let mut event = first;
    for _ in 0..32 {
        let decision = policy.step(at, event);
        if decision != Decision::Wait {
            decisions.push(decision);
        }
        event = Event::Tick;
        if !policy.next_wakeup().is_some_and(|wake| wake <= at) {
            return decisions;
        }
    }
    panic!("the policy did not settle at {at}: {decisions:?}");
}

fn advance(policy: &mut PathPolicy, until: Millis) -> Vec<Decision> {
    let mut decisions = Vec::new();
    for _ in 0..256 {
        match policy.next_wakeup() {
            Some(wake) if wake <= until => decisions.extend(settle(policy, wake, Event::Tick)),
            _ => return decisions,
        }
    }
    panic!("wakeups did not stop before {until}");
}

/// Replay a trace from time zero with the default parameters.
pub(super) fn run(mode: Mode, steps: &[Step]) {
    run_with(mode, PolicyConfig::default(), steps);
}

/// Replay a trace from time zero with the given parameters.
pub(super) fn run_with(mode: Mode, config: PolicyConfig, steps: &[Step]) {
    let mut policy = PathPolicy::new(mode, config, 0).expect("valid parameters");
    let mut expected_active = None;
    for (index, step) in steps.iter().enumerate() {
        let observed = match *step {
            Step::Event(at, event, expect) => {
                let decisions = settle(&mut policy, at, event);
                assert_eq!(decisions, expect, "step {index}: {event:?} at {at}");
                decisions
            }
            Step::Time(until, expect) => {
                let decisions = advance(&mut policy, until);
                assert_eq!(decisions, expect, "step {index}: time up to {until}");
                decisions
            }
            Step::Wakeup(expect) => {
                assert_eq!(policy.next_wakeup(), expect, "step {index}: wakeup");
                Vec::new()
            }
            Step::Active(expect) => {
                assert_eq!(policy.active(), expect, "step {index}: active path");
                Vec::new()
            }
        };
        for decision in observed {
            match decision {
                Decision::Use(path) => expected_active = Some(path),
                Decision::NoPath => expected_active = None,
                _ => {}
            }
        }
        assert_eq!(
            policy.active(),
            expected_active,
            "step {index}: the active path follows the Use and NoPath decisions"
        );
    }
}

#[test]
fn default_parameters_are_valid() {
    assert_eq!(PolicyConfig::default().validate(), Ok(()));
}

#[test]
fn every_zero_parameter_is_rejected_by_name() {
    let base = PolicyConfig::default();
    let cases = [
        (
            PolicyConfig {
                loss_grace: 0,
                ..base
            },
            "loss_grace",
        ),
        (
            PolicyConfig {
                attempt_timeout: 0,
                ..base
            },
            "attempt_timeout",
        ),
        (
            PolicyConfig {
                backoff_base: 0,
                ..base
            },
            "backoff_base",
        ),
        (
            PolicyConfig {
                backoff_cap: 0,
                ..base
            },
            "backoff_cap",
        ),
        (
            PolicyConfig {
                maintenance_cap: 0,
                ..base
            },
            "maintenance_cap",
        ),
        (
            PolicyConfig {
                max_attempts: 0,
                ..base
            },
            "max_attempts",
        ),
        (
            PolicyConfig {
                stable_hold: 0,
                ..base
            },
            "stable_hold",
        ),
    ];
    for (config, name) in cases {
        assert_eq!(config.validate(), Err(ConfigError::Zero(name)), "{name}");
        assert_eq!(
            PathPolicy::new(Mode::Standby, config, 0).err(),
            Some(ConfigError::Zero(name)),
            "{name}: construction refuses it too"
        );
    }
}

#[test]
fn a_backoff_base_above_the_cap_is_rejected() {
    let config = PolicyConfig {
        backoff_base: 5_000,
        backoff_cap: 4_000,
        ..PolicyConfig::default()
    };
    assert_eq!(config.validate(), Err(ConfigError::BackoffAboveCap));
}

/// Regression tests of the generalized `(id, generation)` backup evidence and
/// the registry-owned rank: native first, Yggdrasil standby first backup, relay
/// after it. Registration order and readiness order cannot win.
#[cfg(test)]
mod backup_rank_tests {
    use super::super::{BackupId, RegistryBuilder};
    use super::{Decision, Event, Mode, PathKind, PathPolicy, PolicyConfig};

    /// A policy with the relay and the Yggdrasil standby enabled, registered in
    /// reverse order on purpose: rank must still be Yggdrasil first. The initial
    /// native attempt is started at once, the way an owner would, so later
    /// steps model a policy whose first attempt is already under way.
    fn multi_backup(mode: Mode) -> PathPolicy {
        let mut builder = RegistryBuilder::new();
        builder
            .register(BackupId::RELAY.raw())
            .expect("valid relay id");
        builder
            .register(BackupId::YGGDRASIL.raw())
            .expect("valid yggdrasil id");
        let registry = builder.build();
        assert_eq!(registry.enabled(), [BackupId::YGGDRASIL, BackupId::RELAY]);
        let mut policy = PathPolicy::with_registry(mode, PolicyConfig::default(), &registry, 0)
            .expect("valid policy");
        assert!(matches!(
            policy.step(0, Event::Tick),
            Decision::AttemptNative { attempt: 1, .. }
        ));
        policy
    }

    fn ready(id: BackupId, generation: u64) -> Event {
        Event::BackupReady {
            backup: id,
            generation,
        }
    }

    fn down(id: BackupId, generation: u64) -> Event {
        Event::BackupDown {
            backup: id,
            generation,
        }
    }

    /// A first native link comes and goes before any backup exists. At 2000 the grace is
    /// over, no path is left and attempt 2 (600 to 3600) is in flight.
    fn lose_first_link(policy: &mut PathPolicy) {
        assert_eq!(
            policy.step(0, Event::NativeUp { generation: 1 }),
            Decision::Use(PathKind::Native)
        );
        assert_eq!(
            policy.step(0, Event::NativeDown { generation: 1 }),
            Decision::Wait
        );
        assert!(matches!(
            policy.step(600, Event::Tick),
            Decision::AttemptNative { attempt: 2, .. }
        ));
        assert_eq!(policy.step(2_000, Event::Tick), Decision::NoPath);
    }

    /// Turns red if a stale or repeated backup generation can undo newer facts.
    #[test]
    fn stale_backup_generations_cannot_undo_newer_facts() {
        let ygg = BackupId::YGGDRASIL;
        let relay = BackupId::RELAY;
        let mut policy = multi_backup(Mode::Standby);
        assert_eq!(
            policy.step(0, ready(ygg, 3)),
            Decision::Use(PathKind::Yggdrasil)
        );
        assert_eq!(policy.step(10, down(ygg, 0)), Decision::Wait);
        assert_eq!(policy.active(), Some(PathKind::Yggdrasil));
        assert_eq!(policy.step(20, ready(ygg, 3)), Decision::Wait);
        assert_eq!(policy.step(30, down(ygg, 3)), Decision::NoPath);
        assert_eq!(policy.active(), None);
        assert_eq!(
            policy.step(40, ready(relay, 1)),
            Decision::Use(PathKind::Backup(relay))
        );
        assert_eq!(policy.step(50, down(relay, 0)), Decision::Wait);
        assert_eq!(policy.active(), Some(PathKind::Backup(relay)));
    }

    /// Turns red if readiness order or a backup could outrank a native path that
    /// became available at the same moment.
    #[test]
    fn simultaneous_readiness_ranks_native_first() {
        let ygg = BackupId::YGGDRASIL;

        // Backup evidence first, then native, both at t=0: with identical
        // injected-clock timestamps the rank, not the arrival order, decides.
        let mut policy = multi_backup(Mode::Standby);
        assert_eq!(
            policy.step(0, ready(ygg, 1)),
            Decision::Use(PathKind::Backup(ygg))
        );
        assert_eq!(
            policy.step(0, Event::NativeUp { generation: 1 }),
            Decision::Use(PathKind::Native),
            "the first native link wins at once"
        );
        assert_eq!(policy.active(), Some(PathKind::Native));

        // Native evidence first, then backup, both at t=0: same outcome.
        let mut policy = multi_backup(Mode::Standby);
        assert_eq!(
            policy.step(0, Event::NativeUp { generation: 1 }),
            Decision::Use(PathKind::Native)
        );
        assert_eq!(policy.step(0, ready(ygg, 1)), Decision::Wait);
        assert_eq!(policy.active(), Some(PathKind::Native));
    }

    /// Turns red if the first native link waits for a ready backup's sake.
    #[test]
    fn the_first_native_link_takes_over_from_a_ready_backup_at_once() {
        let ygg = BackupId::YGGDRASIL;
        let mut policy = multi_backup(Mode::Standby);
        assert_eq!(
            policy.step(0, ready(ygg, 1)),
            Decision::Use(PathKind::Backup(ygg))
        );
        assert_eq!(
            policy.step(100, Event::NativeUp { generation: 1 }),
            Decision::Use(PathKind::Native)
        );
        assert_eq!(policy.active(), Some(PathKind::Native));
    }

    /// Turns red if a native path that was lost returns before the full stable hold.
    #[test]
    fn native_returning_after_a_loss_waits_out_the_stable_hold() {
        let ygg = BackupId::YGGDRASIL;
        let mut policy = multi_backup(Mode::Standby);
        assert_eq!(
            policy.step(0, ready(ygg, 1)),
            Decision::Use(PathKind::Backup(ygg))
        );
        assert_eq!(
            policy.step(100, Event::NativeUp { generation: 1 }),
            Decision::Use(PathKind::Native)
        );
        // The link dies early: new streams leave it after the loss grace.
        assert_eq!(
            policy.step(200, Event::NativeDown { generation: 1 }),
            Decision::Wait
        );
        assert!(matches!(
            policy.step(700, Event::Tick),
            Decision::AttemptNative { attempt: 2, .. }
        ));
        assert_eq!(policy.step(2_199, Event::Tick), Decision::Wait);
        assert_eq!(
            policy.step(2_200, Event::Tick),
            Decision::Use(PathKind::Backup(ygg))
        );
        assert_eq!(
            policy.step(2_300, Event::NativeUp { generation: 2 }),
            Decision::Wait
        );
        assert_eq!(policy.step(7_299, Event::Tick), Decision::Wait);
        assert_eq!(
            policy.step(7_300, Event::Tick),
            Decision::Use(PathKind::Native)
        );
    }

    /// Turns red if a refilled budget makes the policy forget the earlier losses.
    #[test]
    fn a_loss_after_a_refill_still_holds_the_return() {
        let ygg = BackupId::YGGDRASIL;
        let mut policy = multi_backup(Mode::Standby);
        assert_eq!(
            policy.step(0, ready(ygg, 1)),
            Decision::Use(PathKind::Backup(ygg))
        );
        assert_eq!(
            policy.step(100, Event::NativeUp { generation: 1 }),
            Decision::Use(PathKind::Native)
        );
        assert_eq!(
            policy.step(200, Event::NativeDown { generation: 1 }),
            Decision::Wait
        );
        // Back inside the grace: native never stopped being the active path.
        assert_eq!(
            policy.step(300, Event::NativeUp { generation: 2 }),
            Decision::Wait
        );
        assert_eq!(policy.step(5_300, Event::Tick), Decision::Wait);
        assert_eq!(policy.attempts_used(), 0, "the budget refilled");
        assert!(matches!(
            policy.step(6_000, Event::NativeDown { generation: 2 }),
            Decision::AttemptNative { attempt: 2, .. }
        ));
        assert_eq!(
            policy.step(8_000, Event::Tick),
            Decision::Use(PathKind::Backup(ygg))
        );
        assert_eq!(
            policy.step(8_100, Event::NativeUp { generation: 3 }),
            Decision::Wait
        );
        assert_eq!(policy.step(13_099, Event::Tick), Decision::Wait);
        assert_eq!(
            policy.step(13_100, Event::Tick),
            Decision::Use(PathKind::Native)
        );
    }

    /// Turns red if a lower-ranked backup can displace a usable Yggdrasil path.
    #[test]
    fn a_lower_ranked_backup_cannot_displace_a_usable_yggdrasil_path() {
        let ygg = BackupId::YGGDRASIL;
        let relay = BackupId::RELAY;
        let mut policy = multi_backup(Mode::Standby);
        assert_eq!(
            policy.step(0, Event::NativeUp { generation: 1 }),
            Decision::Use(PathKind::Native)
        );
        assert_eq!(
            policy.step(100, Event::NativeDown { generation: 1 }),
            Decision::Wait
        );
        assert_eq!(policy.step(100, ready(ygg, 1)), Decision::Wait);
        // The first attempt was already running when native dropped, so the
        // retry is due one default backoff later: start it explicitly before
        // the grace expiry, otherwise the expiry step would launch it instead.
        assert!(matches!(
            policy.step(600, Event::Tick),
            Decision::AttemptNative { attempt: 2, .. }
        ));
        assert_eq!(
            policy.step(2_100, Event::Tick),
            Decision::Use(PathKind::Backup(ygg))
        );
        assert_eq!(policy.step(2_200, ready(relay, 1)), Decision::Wait);
        assert_eq!(policy.active(), Some(PathKind::Backup(ygg)));
        // With the Yggdrasil path gone, the relay takes over at once: the
        // evidence is already in hand, so NoPath would strand the owner.
        assert_eq!(
            policy.step(2_300, down(ygg, 1)),
            Decision::Use(PathKind::Backup(relay))
        );
        assert_eq!(policy.active(), Some(PathKind::Backup(relay)));
    }

    /// Turns red if any backup can carry payload in signal mode.
    #[test]
    fn signal_mode_never_selects_any_backup_for_payload() {
        let ygg = BackupId::YGGDRASIL;
        let relay = BackupId::RELAY;
        let mut policy = multi_backup(Mode::Signal);
        assert_eq!(policy.step(0, ready(ygg, 1)), Decision::Wait);
        assert_eq!(policy.step(0, ready(relay, 1)), Decision::Wait);
        assert_eq!(policy.active(), None);
        assert_eq!(
            policy.step(0, Event::NativeUp { generation: 1 }),
            Decision::Use(PathKind::Native)
        );
        assert_eq!(
            policy.step(100, Event::NativeDown { generation: 1 }),
            Decision::Wait
        );
        assert!(matches!(
            policy.step(600, Event::Tick),
            Decision::AttemptNative { attempt: 2, .. }
        ));
        assert_eq!(policy.step(2_100, Event::Tick), Decision::NoPath);
        assert_eq!(policy.active(), None);
    }

    /// Turns red if native loss grace, bounded exhaustion, the stable retry
    /// cooldown or the backup takeover drift from the contract.
    #[test]
    fn loss_grace_exhaustion_and_cooldown_survive_generalized_backups() {
        let ygg = BackupId::YGGDRASIL;
        let config = PolicyConfig {
            max_attempts: 1,
            ..PolicyConfig::default()
        };
        let mut builder = RegistryBuilder::new();
        builder
            .register(BackupId::YGGDRASIL.raw())
            .expect("valid yggdrasil id");
        let registry = builder.build();
        let mut policy =
            PathPolicy::with_registry(Mode::Standby, config, &registry, 0).expect("valid policy");
        // The budget is spent before the first native up: the initial Tick at
        // t=0 consumed attempt #1, the up cancels the in-flight attempt but not
        // the spend, so the down at t=10 schedules no retry and reports
        // exhaustion at once; the grace only governs payload failover.
        assert!(matches!(
            policy.step(0, Event::Tick),
            Decision::AttemptNative { attempt: 1, .. }
        ));
        assert_eq!(
            policy.step(0, Event::NativeUp { generation: 1 }),
            Decision::Use(PathKind::Native)
        );
        assert_eq!(
            policy.step(10, Event::NativeDown { generation: 1 }),
            Decision::NativeExhausted
        );
        assert_eq!(policy.active(), Some(PathKind::Native));
        assert_eq!(policy.step(2_009, Event::Tick), Decision::Wait);
        assert_eq!(policy.step(2_010, Event::Tick), Decision::NoPath);
        assert_eq!(policy.active(), None);
        assert_eq!(policy.step(2_010, Event::Tick), Decision::Wait);
        assert_eq!(policy.cooldown_deadline(), None);
        // The takeover schedules maintenance at last_failure_at (10) + cap.
        assert_eq!(
            policy.step(2_040, ready(ygg, 1)),
            Decision::Use(PathKind::Backup(ygg))
        );
        assert_eq!(policy.cooldown_deadline(), Some(4_010));
        assert!(matches!(
            policy.step(4_010, Event::Tick),
            Decision::AttemptNative { attempt: 2, .. }
        ));
    }

    /// Turns red if a higher-ranked backup that becomes ready later does not
    /// take priority from an active lower-ranked one; the reversed readiness is
    /// the counterfactual: the registry rank, not the completion order, decides.
    #[test]
    fn a_higher_ranked_backup_ready_later_takes_priority_from_a_lower_one() {
        let ygg = BackupId::YGGDRASIL;
        let relay = BackupId::RELAY;
        let mut policy = multi_backup(Mode::Standby);
        assert_eq!(
            policy.step(0, ready(relay, 1)),
            Decision::Use(PathKind::Backup(relay))
        );
        assert_eq!(policy.active(), Some(PathKind::Backup(relay)));
        assert_eq!(
            policy.step(100, ready(ygg, 1)),
            Decision::Use(PathKind::Backup(ygg))
        );
        assert_eq!(policy.active(), Some(PathKind::Yggdrasil));

        let mut policy = multi_backup(Mode::Standby);
        assert_eq!(
            policy.step(0, ready(ygg, 1)),
            Decision::Use(PathKind::Backup(ygg))
        );
        assert_eq!(policy.step(100, ready(relay, 1)), Decision::Wait);
        assert_eq!(policy.active(), Some(PathKind::Yggdrasil));
    }

    /// Turns red if evidence for a backup that is not enabled can influence the
    /// policy.
    #[test]
    fn events_for_unregistered_backups_are_ignored() {
        let unknown = BackupId::new(7).expect("valid test id");
        let mut policy = multi_backup(Mode::Standby);
        assert_eq!(policy.step(0, ready(unknown, 1)), Decision::Wait);
        assert_eq!(policy.active(), None);
        assert_eq!(policy.step(0, down(unknown, 1)), Decision::Wait);
    }

    #[test]
    fn a_higher_ranked_backup_takes_relay_while_native_hold_is_pending() {
        let ygg = BackupId::YGGDRASIL;
        let relay = BackupId::RELAY;
        let mut policy = multi_backup(Mode::Standby);
        lose_first_link(&mut policy);
        assert_eq!(
            policy.step(2_000, ready(relay, 1)),
            Decision::Use(PathKind::Backup(relay))
        );
        assert_eq!(
            policy.step(2_100, Event::NativeUp { generation: 2 }),
            Decision::Wait
        );
        assert_eq!(policy.active(), Some(PathKind::Backup(relay)));
        assert_eq!(
            policy.step(2_150, ready(ygg, 1)),
            Decision::Use(PathKind::Yggdrasil)
        );
        assert_eq!(policy.active(), Some(PathKind::Yggdrasil));
        assert_eq!(policy.step(7_099, Event::Tick), Decision::Wait);
        assert_eq!(
            policy.step(7_100, Event::Tick),
            Decision::Use(PathKind::Native)
        );
        assert_eq!(policy.active(), Some(PathKind::Native));
    }

    #[test]
    fn simultaneous_native_ygg_ready_beats_active_relay_in_both_orders() {
        let ygg = BackupId::YGGDRASIL;
        let relay = BackupId::RELAY;
        for ygg_first in [true, false] {
            let mut policy = multi_backup(Mode::Standby);
            lose_first_link(&mut policy);
            assert_eq!(
                policy.step(2_000, ready(relay, 1)),
                Decision::Use(PathKind::Backup(relay))
            );
            if ygg_first {
                assert_eq!(
                    policy.step(2_100, ready(ygg, 1)),
                    Decision::Use(PathKind::Yggdrasil)
                );
                assert_eq!(
                    policy.step(2_100, Event::NativeUp { generation: 2 }),
                    Decision::Use(PathKind::Native)
                );
            } else {
                assert_eq!(
                    policy.step(2_100, Event::NativeUp { generation: 2 }),
                    Decision::Wait
                );
                assert_eq!(
                    policy.step(2_100, ready(ygg, 1)),
                    Decision::Use(PathKind::Native)
                );
            }
            assert_eq!(policy.active(), Some(PathKind::Native));
        }
    }

    #[test]
    fn native_after_ygg_readiness_waits_full_hold() {
        let ygg = BackupId::YGGDRASIL;
        let relay = BackupId::RELAY;
        let mut policy = multi_backup(Mode::Standby);
        lose_first_link(&mut policy);
        assert_eq!(
            policy.step(2_000, ready(relay, 1)),
            Decision::Use(PathKind::Backup(relay))
        );
        assert_eq!(
            policy.step(2_100, ready(ygg, 1)),
            Decision::Use(PathKind::Backup(ygg))
        );
        assert_eq!(
            policy.step(2_200, Event::NativeUp { generation: 2 }),
            Decision::Wait
        );
        assert_eq!(policy.step(7_199, Event::Tick), Decision::Wait);
        assert_eq!(
            policy.step(7_200, Event::Tick),
            Decision::Use(PathKind::Native)
        );
        assert_eq!(policy.active(), Some(PathKind::Native));
    }

    /// Keeps `Millis` and the trace helpers visible for the module contract.
    #[test]
    fn the_rank_helper_is_deterministic_for_every_kind() {
        assert_eq!(PathKind::Native.rank(), 0);
        assert_eq!(PathKind::Yggdrasil.rank(), 1);
        assert_eq!(PathKind::Backup(BackupId::RELAY).rank(), 2);
        assert_eq!(PathKind::Backup(BackupId::new(254).unwrap()).rank(), 254);
        assert_eq!(PathKind::Backup(BackupId::new(255).unwrap()).rank(), 255);
    }
}
