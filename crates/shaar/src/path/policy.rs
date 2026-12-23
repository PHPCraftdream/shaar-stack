// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The path policy: a deterministic state machine over injected monotonic time.
//!
//! State is a fixed-size struct. Ordinary retries are bounded by `max_attempts`;
//! standby maintenance probes wait for the capped cooldown after each failure unless the
//! dialer announces that it is ready (`Event::Expedite`), and the ordinary budget refills
//! only after the native path stayed up for `stable_hold`.
//! Once a native link was lost, taking payload back from a usable backup waits that hold too.
//! Native still takes it at once within the loss grace, with no active path or a dead backup.
//! Identical evidence changes nothing, so it can never restart a switching cycle.

use super::model::{
    BackupId, BackupRegistry, ConfigError, Decision, Event, MAX_BACKUPS, Millis, Mode, PathKind,
    PolicyConfig,
};

/// Last known state of one path and when it last changed.
#[derive(Clone, Copy, Debug)]
struct Link {
    up: bool,
    generation: u64,
    since: Millis,
}

/// One enabled backup slot: its stable id and its `(id, generation)` evidence.
#[derive(Clone, Copy, Debug)]
struct BackupSlot {
    id: BackupId,
    link: Link,
}

/// The single native attempt that is currently running.
#[derive(Clone, Copy, Debug)]
struct InFlight {
    attempt: u64,
    deadline: Millis,
}

#[derive(Debug)]
pub(crate) struct PathPolicy {
    mode: Mode,
    config: PolicyConfig,
    clock: Millis,
    closed: bool,
    native: Link,
    /// A native link was lost before: taking over from a usable backup waits `stable_hold`.
    native_lost: bool,
    /// Enabled backups, in rank order; `None` beyond the registry size.
    backups: [Option<BackupSlot>; MAX_BACKUPS],
    active: Option<PathKind>,
    attempts_used: u32,
    last_attempt: u64,
    in_flight: Option<InFlight>,
    next_attempt_at: Option<Millis>,
    exhausted_reported: bool,
    last_failure_at: Option<Millis>,
}

impl PathPolicy {
    /// Start with both paths down; the first native attempt is due at `now`.
    /// Today's registry is used: the Yggdrasil standby alone.
    pub(crate) fn new(mode: Mode, config: PolicyConfig, now: Millis) -> Result<Self, ConfigError> {
        Self::with_registry(mode, config, &BackupRegistry::yggdrasil_only(), now)
    }

    /// Start with the given enabled backups; the registry was already validated
    /// and frozen before any I/O.
    pub(crate) fn with_registry(
        mode: Mode,
        config: PolicyConfig,
        registry: &BackupRegistry,
        now: Millis,
    ) -> Result<Self, ConfigError> {
        config.validate()?;
        let down = Link {
            up: false,
            generation: 0,
            since: now,
        };
        let mut backups = [None; MAX_BACKUPS];
        for (slot, id) in backups.iter_mut().zip(registry.enabled()) {
            *slot = Some(BackupSlot {
                id: *id,
                link: down,
            });
        }
        Ok(Self {
            mode,
            config,
            clock: now,
            closed: false,
            native: down,
            native_lost: false,
            backups,
            active: None,
            attempts_used: 0,
            last_attempt: 0,
            in_flight: None,
            next_attempt_at: Some(now),
            exhausted_reported: false,
            last_failure_at: None,
        })
    }

    /// The path currently designated to carry payload.
    pub(crate) fn active(&self) -> Option<PathKind> {
        self.active
    }

    /// Apply one observation at `now` and return the next decision. A `now` that
    /// lies before the latest seen time is treated as that latest time.
    pub(crate) fn step(&mut self, now: Millis, event: Event) -> Decision {
        if self.closed {
            return Decision::Closed;
        }
        self.clock = self.clock.max(now);
        // No future deadline or hold boundary is representable after saturation.
        if self.clock == u64::MAX {
            self.closed = true;
            self.in_flight = None;
            self.next_attempt_at = None;
            return Decision::Closed;
        }
        let now = self.clock;
        match event {
            Event::Shutdown => {
                self.closed = true;
                self.in_flight = None;
                self.next_attempt_at = None;
                return Decision::Closed;
            }
            Event::NativeUp { generation } => self.observe_native(now, generation, true),
            Event::NativeDown { generation } => self.observe_native(now, generation, false),
            Event::AttemptFailed { attempt } => self.attempt_failed(now, attempt),
            // The Yggdrasil variants are compatibility aliases of the generalized
            // `(id, generation)` backup evidence for `BackupId::YGGDRASIL`.
            #[cfg(test)]
            Event::YggdrasilReady { generation } => {
                self.observe_backup(now, BackupId::YGGDRASIL, generation, true);
            }
            #[cfg(test)]
            Event::YggdrasilDown { generation } => {
                self.observe_backup(now, BackupId::YGGDRASIL, generation, false);
            }
            Event::BackupReady { backup, generation } => {
                self.observe_backup(now, backup, generation, true)
            }
            Event::BackupDown { backup, generation } => {
                self.observe_backup(now, backup, generation, false)
            }
            Event::Expedite => self.expedite(now),
            Event::Tick => {}
        }
        self.decide(now)
    }

    /// Whether the native link has stayed up for `stable_hold`, as of the last step.
    pub(crate) fn native_stable(&self) -> bool {
        let held_from = self.native.since.saturating_add(self.config.stable_hold);
        self.native.up && self.clock >= held_from
    }

    /// The earliest time at which stepping with `Tick` would change something.
    /// A value at or before the current time means "step again now".
    pub(crate) fn next_wakeup(&self) -> Option<Millis> {
        if self.closed {
            return None;
        }
        let mut wake: Option<Millis> = None;
        let mut note = |at: Millis| wake = Some(wake.map_or(at, |known| known.min(at)));
        if let Some(flight) = self.in_flight {
            note(flight.deadline);
        }
        let idle = !self.native.up && self.in_flight.is_none();
        if let Some(at) = self.next_attempt_at.filter(|_| idle) {
            note(at);
        }
        match self.active {
            Some(PathKind::Native) if !self.native.up => {
                note(self.native.since.saturating_add(self.config.loss_grace));
            }
            Some(PathKind::Backup(active)) if self.native.up && self.backup_up(active) => {
                note(self.native.since.saturating_add(self.config.stable_hold));
            }
            _ => {}
        }
        if self.native.up && self.attempts_used > 0 {
            note(self.native.since.saturating_add(self.config.stable_hold));
        }
        if self.exhaustion_pending() {
            note(self.clock);
        }
        wake
    }

    /// The budget is spent, nothing is running or scheduled, and the owner was not told yet.
    fn exhaustion_pending(&self) -> bool {
        !self.native.up
            && self.in_flight.is_none()
            && self.attempts_used >= self.config.max_attempts
            && !self.exhausted_reported
    }

    /// The slot index of `id`, if it is an enabled backup.
    fn backup_index(&self, id: BackupId) -> Option<usize> {
        self.backups
            .iter()
            .position(|slot| slot.is_some_and(|slot| slot.id == id))
    }

    /// Whether `id` is enabled and, in standby mode, currently up.
    fn backup_up(&self, id: BackupId) -> bool {
        if self.mode != Mode::Standby {
            return false;
        }
        self.backup_index(id)
            .and_then(|index| self.backups[index])
            .is_some_and(|slot| slot.link.up)
    }

    /// The first enabled and up backup in rank order; readiness order of the
    /// evidence cannot win over the registry rank.
    fn usable_backup(&self) -> Option<BackupSlot> {
        if self.mode != Mode::Standby {
            return None;
        }
        self.backups
            .iter()
            .flatten()
            .copied()
            .find(|slot| slot.link.up)
    }

    fn observe_native(&mut self, now: Millis, generation: u64, up: bool) {
        if generation < self.native.generation {
            return;
        }
        let transition = self.native.up != up;
        let renewed = up && generation > self.native.generation;
        self.native.generation = generation;
        if transition || renewed {
            self.native.since = now;
        }
        if !transition {
            return;
        }
        self.native.up = up;
        if up {
            self.in_flight = None;
            self.next_attempt_at = None;
        } else {
            self.native_lost = true;
            self.schedule_retry(now);
        }
    }

    /// A link is ready for the next attempt (leaf BDAY-6b): it is scheduled now, not after the
    /// backoff. Nothing changes while native is up, an attempt is in flight, or no attempt is
    /// scheduled at all (budget spent with no usable fallback).
    fn expedite(&mut self, now: Millis) {
        if !self.native.up && self.in_flight.is_none() && self.next_attempt_at.is_some() {
            self.next_attempt_at = Some(now);
        }
    }

    /// Generalized backup evidence: `(id, generation)`. Generations below the
    /// newest seen one for that id are stale and ignored; ids that are not
    /// enabled in the registry are ignored too.
    fn observe_backup(&mut self, now: Millis, id: BackupId, generation: u64, ready: bool) {
        let Some(index) = self.backup_index(id) else {
            return;
        };
        let Some(slot) = self.backups[index].as_mut() else {
            return;
        };
        if generation < slot.link.generation {
            return;
        }
        let transition = slot.link.up != ready;
        slot.link.generation = generation;
        if transition {
            slot.link.up = ready;
            slot.link.since = now;
        }
        let usable = self.usable_backup().is_some();
        if self.attempts_used >= self.config.max_attempts && self.in_flight.is_none() {
            if !usable {
                self.next_attempt_at = None;
            } else if transition {
                self.next_attempt_at = self
                    .last_failure_at
                    .map(|failed_at| failed_at.saturating_add(self.config.backoff_cap).max(now));
            }
        }
    }

    fn attempt_failed(&mut self, now: Millis, attempt: u64) {
        if self
            .in_flight
            .is_some_and(|flight| flight.attempt == attempt)
        {
            self.in_flight = None;
            self.schedule_retry(now);
        }
    }

    /// Delay before attempt `n`: none for the first, then base * 2^(n-2) up to the cap.
    fn delay_before(&self, n: u32) -> Millis {
        if n <= 1 {
            return 0;
        }
        let shift = (n - 2).min(32);
        self.config
            .backoff_base
            .saturating_mul(1u64 << shift)
            .min(self.config.backoff_cap)
    }

    fn schedule_retry(&mut self, now: Millis) {
        if self.in_flight.is_some() {
            return;
        }
        if self.attempts_used >= self.config.max_attempts {
            self.last_failure_at = Some(now);
            let route = self.usable_backup().is_some();
            self.next_attempt_at = if route {
                Some(now.saturating_add(self.config.backoff_cap))
            } else {
                None
            };
        } else {
            self.next_attempt_at =
                Some(now.saturating_add(self.delay_before(self.attempts_used + 1)));
        }
    }

    fn decide(&mut self, now: Millis) -> Decision {
        self.expire_attempt(now);
        self.refill(now);
        let mut decision = self.select_payload(now);
        if decision.is_none() {
            decision = self.next_attempt(now);
        }
        decision.unwrap_or(Decision::Wait)
    }

    fn expire_attempt(&mut self, now: Millis) {
        if self.in_flight.is_some_and(|flight| now >= flight.deadline) {
            self.in_flight = None;
            self.schedule_retry(now);
        }
    }

    /// Choose the payload path with hysteresis: fail over only after the grace,
    /// leave a usable backup for a once lost native only after the hold, and never switch
    /// without evidence.
    /// Native always ranks first; among backups the registry rank decides, so a
    /// lower-ranked backup cannot displace a usable higher-ranked one.
    fn select_payload(&mut self, now: Millis) -> Option<Decision> {
        let best = self.usable_backup();
        let active_backup_up = match self.active {
            Some(PathKind::Backup(active)) => self.backup_up(active),
            _ => false,
        };
        let chosen = match self.active {
            None if self.native.up => Some(Decision::Use(PathKind::Native)),
            None => best.map(|slot| Decision::Use(PathKind::Backup(slot.id))),
            Some(PathKind::Native) if self.native.up => None,
            Some(PathKind::Native) => {
                let expired = now >= self.native.since.saturating_add(self.config.loss_grace);
                match (expired, best) {
                    (false, _) => None,
                    (true, Some(slot)) => Some(Decision::Use(PathKind::Backup(slot.id))),
                    (true, None) => Some(Decision::NoPath),
                }
            }
            Some(PathKind::Backup(active)) if !active_backup_up => {
                if self.native.up {
                    let higher_backup = best.is_some_and(|best| best.id < active);
                    if higher_backup {
                        best.map(|best| Decision::Use(PathKind::Backup(best.id)))
                    } else {
                        Some(Decision::Use(PathKind::Native))
                    }
                } else {
                    // The active backup is gone; use the best remaining candidate.
                    best.map(|best| Decision::Use(PathKind::Backup(best.id)))
                        .or(Some(Decision::NoPath))
                }
            }
            Some(PathKind::Backup(active)) => {
                let held = !self.native_lost
                    || now >= self.native.since.saturating_add(self.config.stable_hold);
                let simultaneous =
                    self.native.up && best.is_some_and(|slot| slot.link.since == self.native.since);
                if self.native.up && (held || simultaneous) {
                    Some(Decision::Use(PathKind::Native))
                } else {
                    best.filter(|best| best.id < active)
                        .map(|best| Decision::Use(PathKind::Backup(best.id)))
                }
            }
        };
        match chosen {
            Some(Decision::Use(path)) => self.active = Some(path),
            Some(Decision::NoPath) => self.active = None,
            _ => {}
        }
        chosen
    }

    fn next_attempt(&mut self, now: Millis) -> Option<Decision> {
        if self.native.up || self.in_flight.is_some() {
            return None;
        }
        if self.attempts_used >= self.config.max_attempts && !self.exhausted_reported {
            self.last_failure_at.get_or_insert(now);
            if self.usable_backup().is_some() && self.next_attempt_at.is_none() {
                let failed_at = self.last_failure_at.unwrap_or(now);
                self.next_attempt_at =
                    Some(failed_at.saturating_add(self.config.backoff_cap).max(now));
            }
            self.exhausted_reported = true;
            return Some(Decision::NativeExhausted);
        }
        match self.next_attempt_at {
            Some(at) if now >= at => {
                let maintenance = self.attempts_used >= self.config.max_attempts;
                if maintenance && self.usable_backup().is_none() {
                    self.next_attempt_at = None;
                    return None;
                }
                let Some(attempt) = self.last_attempt.checked_add(1) else {
                    self.closed = true;
                    self.next_attempt_at = None;
                    return Some(Decision::Closed);
                };
                self.last_attempt = attempt;
                if !maintenance {
                    self.attempts_used = self.attempts_used.saturating_add(1);
                }
                let deadline = now.saturating_add(self.config.attempt_timeout);
                self.in_flight = Some(InFlight { attempt, deadline });
                self.next_attempt_at = None;
                Some(Decision::AttemptNative { attempt, deadline })
            }
            Some(_) => None,
            None if self.exhaustion_pending() => {
                self.exhausted_reported = true;
                Some(Decision::NativeExhausted)
            }
            None => None,
        }
    }

    fn refill(&mut self, now: Millis) {
        let held = now >= self.native.since.saturating_add(self.config.stable_hold);
        if self.native.up && held && self.attempts_used > 0 {
            self.attempts_used = 0;
            self.exhausted_reported = false;
            self.last_failure_at = None;
            if self.in_flight.is_none() {
                self.next_attempt_at = None;
            }
        }
    }

    pub(crate) fn accepts_attempt(&self, attempt: u64, now: Millis) -> bool {
        !self.closed
            && self.in_flight.is_some_and(|flight| {
                flight.attempt == attempt && self.clock.max(now) < flight.deadline
            })
    }

    pub(crate) fn budget_spent(&self) -> bool {
        self.attempts_used >= self.config.max_attempts
    }

    #[cfg(test)]
    pub(crate) fn attempt_is_in_flight(&self) -> bool {
        self.in_flight.is_some()
    }

    #[cfg(test)]
    pub(crate) fn attempts_used(&self) -> u32 {
        self.attempts_used
    }

    #[cfg(test)]
    pub(crate) fn cooldown_deadline(&self) -> Option<Millis> {
        self.next_attempt_at
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::{Decision, Event, Mode, PathKind, PathPolicy, PolicyConfig};

    fn spent_standby() -> PathPolicy {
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
        policy
    }

    #[test]
    fn overflowing_maintenance_attempt_identity_closes_without_reuse() {
        let mut policy = spent_standby();
        policy.last_attempt = u64::MAX;
        assert_eq!(policy.step(4_001, Event::Tick), Decision::Closed);
        assert_eq!(policy.last_attempt, u64::MAX);
        assert_eq!(policy.next_wakeup(), None);
        assert!(!policy.attempt_is_in_flight());
        assert!(!policy.accepts_attempt(u64::MAX, 4_001));
        assert_eq!(policy.step(4_002, Event::Tick), Decision::Closed);
    }

    #[test]
    fn saturated_clock_stops_retries_and_cannot_shorten_native_hold() {
        let mut policy = spent_standby();
        assert_eq!(policy.step(u64::MAX, Event::Tick), Decision::Closed);
        assert_eq!(
            policy.last_attempt, 1,
            "no zero-duration native command was issued"
        );
        assert_eq!(policy.next_wakeup(), None);
        assert!(!policy.attempt_is_in_flight());
        assert_eq!(policy.step(u64::MAX, Event::Tick), Decision::Closed);

        // Only a return after a loss waits the hold.
        let mut held = spent_standby();
        assert_eq!(
            held.step(2, Event::NativeUp { generation: 1 }),
            Decision::Use(PathKind::Native)
        );
        assert_eq!(
            held.step(3, Event::NativeDown { generation: 1 }),
            Decision::Wait
        );
        assert_eq!(
            held.step(2_003, Event::Tick),
            Decision::Use(PathKind::Yggdrasil)
        );
        assert_eq!(
            held.step(u64::MAX - 1, Event::NativeUp { generation: 2 }),
            Decision::Wait
        );
        assert_eq!(held.step(u64::MAX, Event::Tick), Decision::Closed);
        assert_eq!(held.next_wakeup(), None);
    }
}

#[cfg(test)]
mod expedite_tests {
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
}
