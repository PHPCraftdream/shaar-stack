//! Endpoint health: cooldowns with jittered exponential backoff, operator
//! cooldowns, process-lifetime identity bans, and half-open probe reservations.
//!
//! Health lives inside one shared mutex that is never held across an await.
//! A `Health` value is a cheap cloneable HANDLE over one `HealthState`; the
//! state is shared by every selector that received the same process budget,
//! exactly like the budget's semaphores, while isolated budgets keep
//! isolated health.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::super::transport::WireError;
use super::descriptor::{EndpointKey, OperatorId};

/// First backoff step.
const BASE_BACKOFF_MS: u64 = 30_000;
/// Backoff ceiling.
const MAX_BACKOFF_MS: u64 = 15 * 60_000;
/// Cooldown after an HTTP 429, keyed by operator across roles.
const RATE_LIMIT_MS: u64 = 60_000;
/// Maximum transient endpoint records.
const MAX_RECORDS: usize = 32;
/// Maximum process-lifetime endpoint bans; the parent engine must enforce this
/// catalog ceiling too.
pub(super) const MAX_ENDPOINTS: usize = 256;
/// Maximum tracked operator cooldowns.
const MAX_OPERATOR_COOLDOWNS: usize = 32;

fn cooldown_active(until_ms: u64, now_ms: u64) -> bool {
    until_ms > now_ms || until_ms == u64::MAX
}

/// Deterministic jitter source (xorshift); tests inject a fixed seed.
pub(super) struct Jitter(u64);

impl Jitter {
    pub(super) fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_raw(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x.max(1);
        self.0
    }

    /// Half of the exponential step plus a deterministic remainder.
    fn backoff_ms(&mut self, failures: u32) -> u64 {
        let step = BASE_BACKOFF_MS
            .saturating_mul(1 << failures.min(9))
            .min(MAX_BACKOFF_MS);
        let half = (step / 2).max(1);
        half + self.next_raw() % half
    }
}

/// The lifecycle state of one generation-scoped endpoint record.
enum State {
    Healthy,
    Cooldown { until_ms: u64, failures: u32 },
}

/// Unique ownership of a half-open reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProbeToken {
    generation: u64,
    token: u64,
}

/// One endpoint/transport transient health record.
struct Record {
    state: State,
    last_success_ms: Option<u64>,
    reservation: Option<ProbeToken>,
}

/// Availability of one endpoint right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Availability {
    Usable,
    /// Cooldown active until this millisecond.
    CooldownUntil(u64),
    /// Expired cooldown whose half-open probe slot is free.
    ProbeReady,
    /// Permanently banned, saturated, or an expired cooldown already probed.
    Blocked,
    /// The operator is rate-limited until this millisecond.
    OperatorCooldownUntil(u64),
}

/// Shared transient health and process-lifetime endpoint bans.
#[derive(Clone)]
pub(super) struct Health {
    inner: Arc<Mutex<HealthState>>,
}

impl Health {
    pub(super) fn new(seed: u64) -> Self {
        Self { inner: Arc::new(Mutex::new(HealthState::new(seed))) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HealthState> {
        self.inner.lock().expect("health mutex poisoned")
    }

    pub(super) fn availability(
        &self,
        key: EndpointKey,
        operator: OperatorId,
        now_ms: u64,
    ) -> Availability {
        self.lock().availability(key, operator, now_ms)
    }

    pub(super) fn last_success_ms(&self, key: EndpointKey) -> Option<u64> {
        self.lock().last_success_ms(key)
    }

    pub(super) fn begin_probe(&self, key: EndpointKey) -> Option<ProbeToken> {
        self.lock().begin_probe(key)
    }

    pub(super) fn end_probe(&self, key: EndpointKey, token: ProbeToken) {
        self.lock().end_probe(key, token)
    }

    pub(super) fn record_success(&self, key: EndpointKey, now_ms: u64) {
        self.lock().record_success(key, now_ms)
    }

    /// Records a bounded attempt failure against the shared state.
    pub(super) fn record_failure(&self, key: EndpointKey, operator: OperatorId,
        now_ms: u64, error: WireError) {
        self.lock().record_failure(key, operator, now_ms, error)
    }

    pub(super) fn clear(&self) {
        self.lock().clear()
    }

    /// The process-wide health epoch. Flight registration captures it and
    /// every attempt admission, health record, and flight publication
    /// revalidates against it, so a reset on ANY selector sharing this
    /// `Health` invalidates the old attempts of ALL of them.
    pub(super) fn generation(&self) -> u64 {
        self.lock().generation
    }

    /// Whether the epoch is permanently closed (exhausted at `u64::MAX`).
    /// A closed epoch never matches any captured generation.
    pub(super) fn epoch_matches(&self, pinned: u64) -> bool {
        let state = self.lock();
        !state.generation_exhausted && state.generation == pinned
    }

    /// Run `f` with the health state locked, but ONLY if `pinned` still
    /// matches the live epoch (an exhausted epoch never matches). The epoch
    /// recheck and whatever mutation `f` performs therefore form ONE atomic
    /// critical section on the health mutex: a peer selector's
    /// `reset_generation` — which locks ITS selector mutex and then this same
    /// health mutex — can never run its `clear` between the check and the
    /// mutation, so stale work cannot mutate fresh-epoch health.
    ///
    /// Lock order is caller-`Shared` -> health (callers hold their selector
    /// mutex first); the health mutex is never acquired before a selector
    /// mutex anywhere, so no lock cycle exists. The closure is synchronous:
    /// no lock is held across an `.await`, and no `AttemptClient` impl
    /// re-enters the health mutex while it is held.
    ///
    /// `None` means the epoch moved on (or closed): the caller must treat
    /// all pre-reset work as invalidated.
    pub(super) fn if_epoch<R>(
        &self,
        pinned: u64,
        f: impl FnOnce(&mut HealthState) -> R,
    ) -> Option<R> {
        let mut state = self.lock();
        if state.generation_exhausted || state.generation != pinned {
            return None;
        }
        Some(f(&mut state))
    }

    #[cfg(test)]
    fn generation_exhausted(&self) -> bool {
        self.lock().generation_exhausted
    }
}

/// Shared transient health and process-lifetime endpoint bans.
///
/// `pub(super)` so the `engine` module can run epoch-guarded closures over
/// the state through `Health::if_epoch`; the fields stay private to this
/// file and every mutation still happens under the one health mutex.
pub(super) struct HealthState {
    records: Vec<(EndpointKey, Record)>,
    records_saturated: bool,
    bans: Vec<EndpointKey>,
    bans_saturated: bool,
    operator_cooldown: HashMap<OperatorId, u64>,
    overflow_operator_until: Option<u64>,
    jitter: Jitter,
    /// Process-wide network generation (health epoch). Bumped by `clear`,
    /// read by every flight registration/admission/publication gate.
    generation: u64,
    /// Set permanently once `generation` reaches `u64::MAX`: the epoch is
    /// closed instead of wrapping (or sticking), so every pre-exhaustion pin
    /// mismatches forever and can never revalidate.
    generation_exhausted: bool,
    next_reservation: u64,
}

impl HealthState {
    pub(super) fn new(seed: u64) -> Self {
        Self {
            records: Vec::new(),
            records_saturated: false,
            bans: Vec::new(),
            bans_saturated: false,
            operator_cooldown: HashMap::new(),
            overflow_operator_until: None,
            jitter: Jitter::new(seed),
            generation: 0,
            generation_exhausted: false,
            next_reservation: 0,
        }
    }

    fn is_banned(&self, key: EndpointKey) -> bool {
        self.bans.contains(&key) || self.bans_saturated
    }

    fn record_index(&self, key: EndpointKey) -> Option<usize> {
        self.records.iter().position(|(stored, _)| *stored == key)
    }

    /// Availability of `key` for attempts on behalf of `operator`.
    pub(super) fn availability(
        &mut self,
        key: EndpointKey,
        operator: OperatorId,
        now_ms: u64,
    ) -> Availability {
        if self.is_banned(key) {
            return Availability::Blocked;
        }
        if let Some(until) = self.operator_cooldown.get(&operator).copied() {
            if cooldown_active(until, now_ms) {
                return Availability::OperatorCooldownUntil(until);
            }
            self.operator_cooldown.remove(&operator);
        }
        if let Some(until) = self.overflow_operator_until {
            if cooldown_active(until, now_ms) {
                return Availability::OperatorCooldownUntil(until);
            }
            self.overflow_operator_until = None;
        }
        let Some(index) = self.record_index(key) else {
            if !self.make_room(now_ms) {
                return Availability::Blocked;
            }
            self.records.push((
                key,
                Record {
                    state: State::Healthy,
                    last_success_ms: None,
                    reservation: None,
                },
            ));
            return Availability::Usable;
        };
        match &self.records[index].1.state {
            State::Healthy if self.records[index].1.reservation.is_some() => Availability::Blocked,
            State::Healthy => Availability::Usable,
            // Sentinel-aware: a u64::MAX cooldown (saturated expiry) is
            // active even at now == u64::MAX.
            State::Cooldown { until_ms, .. }
                if cooldown_active(*until_ms, now_ms) =>
            {
                Availability::CooldownUntil(*until_ms)
            }
            State::Cooldown { .. } if self.records[index].1.reservation.is_some() => {
                Availability::Blocked
            }
            State::Cooldown { .. } => Availability::ProbeReady,
        }
    }

    /// Recency of the last local success, for shortlist ordering.
    pub(super) fn last_success_ms(&self, key: EndpointKey) -> Option<u64> {
        self.record_index(key)
            .and_then(|index| self.records[index].1.last_success_ms)
    }

    /// Claim an expired cooldown's single probe slot.
    pub(super) fn begin_probe(&mut self, key: EndpointKey) -> Option<ProbeToken> {
        let index = self.record_index(key)?;
        if self.is_banned(key)
            || !matches!(&self.records[index].1.state, State::Cooldown { .. })
            || self.records[index].1.reservation.is_some()
        {
            return None;
        }
        let token = self.next_reservation.saturating_add(1);
        if token == self.next_reservation {
            return None;
        }
        self.next_reservation = token;
        let reservation = ProbeToken {
            generation: self.generation,
            token,
        };
        self.records[index].1.reservation = Some(reservation);
        Some(reservation)
    }

    /// Release only the reservation owned by this generation/token pair.
    /// An exhausted epoch (u64::MAX saturation) accepts no release at all:
    /// a pin can never re-match a closed epoch.
    pub(super) fn end_probe(&mut self, key: EndpointKey, token: ProbeToken) {
        if !self.generation_exhausted
            && token.generation == self.generation
            && let Some(index) = self.record_index(key)
            && self.records[index].1.reservation == Some(token)
        {
            self.records[index].1.reservation = None;
        }
    }

    /// Record a success without healing a process-lifetime ban.
    pub(super) fn record_success(&mut self, key: EndpointKey, now_ms: u64) {
        if self.is_banned(key) {
            return;
        }
        if let Some(index) = self.record_index(key) {
            let record = &mut self.records[index].1;
            record.state = State::Healthy;
            record.last_success_ms = Some(now_ms);
            return;
        }
        if !self.make_room(now_ms) {
            return;
        }
        self.records.push((
            key,
            Record {
                state: State::Healthy,
                last_success_ms: Some(now_ms),
                reservation: None,
            },
        ));
    }

    /// Record a bounded attempt failure.
    pub(super) fn record_failure(
        &mut self,
        key: EndpointKey,
        operator: OperatorId,
        now_ms: u64,
        error: WireError,
    ) {
        match error {
            WireError::Identity | WireError::Oversize => self.ban(key),
            WireError::RateLimited => {
                let until = now_ms.saturating_add(RATE_LIMIT_MS);
                self.set_operator_cooldown(operator, until, now_ms);
                if !self.is_banned(key) {
                    self.set_state(key, State::Healthy, now_ms);
                }
            }
            _ if !self.is_banned(key) => {
                let failures = self
                    .record_index(key)
                    .and_then(|index| match &self.records[index].1.state {
                        State::Cooldown { failures, .. } => Some(*failures),
                        State::Healthy => None,
                    })
                    .unwrap_or(0);
                let until = now_ms.saturating_add(self.jitter.backoff_ms(failures));
                self.set_state(
                    key,
                    State::Cooldown {
                        until_ms: until,
                        failures: failures.saturating_add(1),
                    },
                    now_ms,
                );
            }
            _ => {}
        }
    }

    fn ban(&mut self, key: EndpointKey) {
        if self.bans.contains(&key) {
            return;
        }
        if self.bans.len() >= MAX_ENDPOINTS {
            self.bans_saturated = true;
            return;
        }
        self.bans.push(key);
        if self.bans.len() == MAX_ENDPOINTS {
            self.bans_saturated = true;
        }
    }

    fn set_operator_cooldown(&mut self, operator: OperatorId, until: u64, now_ms: u64) {
        self.operator_cooldown
            .retain(|_, at| cooldown_active(*at, now_ms));
        if let Some(existing) = self.operator_cooldown.get_mut(&operator) {
            *existing = (*existing).max(until);
        } else if self.operator_cooldown.len() < MAX_OPERATOR_COOLDOWNS {
            self.operator_cooldown.insert(operator, until);
        } else {
            self.overflow_operator_until = Some(
                self.overflow_operator_until
                    .unwrap_or(0)
                    .max(until),
            );
        }
    }

    fn make_room(&mut self, now_ms: u64) -> bool {
        if self.records_saturated {
            return false;
        }
        if self.records.len() < MAX_RECORDS {
            return true;
        }
        let evict = self.records.iter().position(|(_, record)| {
            record.reservation.is_none()
                && match &record.state {
                    State::Healthy => true,
                    State::Cooldown { until_ms, .. } => {
                        !cooldown_active(*until_ms, now_ms)
                    }
                }
        });
        if let Some(index) = evict {
            self.records.remove(index);
            true
        } else {
            self.records_saturated = true;
            false
        }
    }

    fn set_state(&mut self, key: EndpointKey, state: State, now_ms: u64) {
        if let Some(index) = self.record_index(key) {
            self.records[index].1.state = state;
            return;
        }
        if !self.make_room(now_ms) {
            return;
        }
        self.records.push((
            key,
            Record {
                state,
                last_success_ms: None,
                reservation: None,
            },
        ));
    }

    /// Drop generation-scoped state but preserve process-lifetime bans, and
    /// advance the process-wide health epoch. The epoch is the ONLY network
    /// generation: every selector sharing this `Health` pins it at flight
    /// registration and revalidates at admission, result recording, and
    /// publication, so one selector's reset invalidates every other
    /// selector's pre-reset attempts too.
    ///
    /// The advance never wraps: at `u64::MAX` the epoch is instead closed
    /// permanently (`generation_exhausted`), because a wrapping or stuck
    /// saturating counter would re-match pre-reset pins that must stay
    /// invalid forever.
    pub(super) fn clear(&mut self) {
        self.records.clear();
        self.records_saturated = false;
        self.operator_cooldown.clear();
        self.overflow_operator_until = None;
        if self.generation == u64::MAX {
            self.generation_exhausted = true;
        } else {
            self.generation += 1;
        }
    }
}

#[cfg(test)]
#[path = "engine/health_tests.rs"]
mod tests;
