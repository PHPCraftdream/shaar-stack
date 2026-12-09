//! Endpoint health: cooldowns with jittered exponential backoff, the 429
//! operator cooldown, permanent ineligibility on certificate or scope
//! violations, and the single half-open probe slot per endpoint.
//!
//! Health lives inside one shared mutex that is never held across an await;
//! probe ownership is released by a drop guard, so a cancelled attempt frees
//! its slot without being recorded as a failure.

use std::collections::HashMap;

use super::super::transport::WireError;
use super::descriptor::{EndpointKey, OperatorId};

/// First backoff step.
const BASE_BACKOFF_MS: u64 = 30_000;
/// Backoff ceiling.
const MAX_BACKOFF_MS: u64 = 15 * 60_000;
/// Cooldown after an HTTP 429, keyed by operator across roles.
const RATE_LIMIT_MS: u64 = 60_000;
/// Maximum endpoint/transport health records.
const MAX_RECORDS: usize = 32;
/// Maximum tracked operator cooldowns; a high-cardinality catalog or
/// cross-role rate limiting cannot grow this map unbounded. Expired entries
/// are additionally pruned on lookup.
const MAX_OPERATOR_COOLDOWNS: usize = 32;

/// Deterministic jitter source (xorshift); the seed is injectable so tests
/// pin it and never touch wall-clock timing.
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

    /// A jittered backoff: half of the exponential step plus a deterministic
    /// remainder within its other half.
    fn backoff_ms(&mut self, failures: u32) -> u64 {
        let step = BASE_BACKOFF_MS
            .saturating_mul(1 << failures.min(8))
            .min(MAX_BACKOFF_MS);
        let half = (step / 2).max(1);
        half + self.next_raw() % half
    }
}

/// The lifecycle state of one endpoint record.
enum State {
    /// Usable now.
    Healthy,
    /// Failing; usable again at `until_ms`, then once as a half-open probe.
    Cooldown { until_ms: u64, failures: u32 },
    /// Certificate or scope violation: ineligible for the whole process.
    Ineligible,
}

/// One endpoint/transport health record.
struct Record {
    state: State,
    last_success_ms: Option<u64>,
    probing: bool,
}

/// Availability of one endpoint right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Availability {
    Usable,
    /// Cooldown active until this millisecond.
    CooldownUntil(u64),
    /// Expired cooldown whose half-open probe slot is free.
    ProbeReady,
    /// Permanently ineligible, or an expired cooldown already probed.
    Blocked,
    /// The operator is rate-limited until this millisecond.
    OperatorCooldownUntil(u64),
}

/// Shared endpoint and operator health.
pub(super) struct Health {
    records: Vec<(EndpointKey, Record)>,
    operator_cooldown: HashMap<OperatorId, u64>,
    jitter: Jitter,
}

impl Health {
    pub(super) fn new(seed: u64) -> Self {
        Self {
            records: Vec::new(),
            operator_cooldown: HashMap::new(),
            jitter: Jitter::new(seed),
        }
    }

    fn record_mut(&mut self, key: EndpointKey) -> Option<&mut Record> {
        self.records
            .iter_mut()
            .find_map(|(k, r)| (*k == key).then_some(r))
    }

    /// Availability of `key` for attempts on behalf of `operator`.
    pub(super) fn availability(
        &mut self,
        key: EndpointKey,
        operator: OperatorId,
        now_ms: u64,
    ) -> Availability {
        if let Some(until) = self.operator_cooldown.get(&operator).copied() {
            if until > now_ms {
                return Availability::OperatorCooldownUntil(until);
            }
            // Expired: prune the stale key instead of leaving it forever.
            self.operator_cooldown.remove(&operator);
        }
        match self.record_mut(key) {
            None => Availability::Usable,
            Some(Record {
                state: State::Healthy,
                ..
            }) => Availability::Usable,
            Some(Record {
                state: State::Ineligible,
                ..
            }) => Availability::Blocked,
            Some(Record {
                state: State::Cooldown { until_ms, .. },
                probing,
                ..
            }) => {
                if *until_ms > now_ms {
                    Availability::CooldownUntil(*until_ms)
                } else if *probing {
                    Availability::Blocked
                } else {
                    Availability::ProbeReady
                }
            }
        }
    }

    /// Recency of the last local success, for shortlist ordering.
    pub(super) fn last_success_ms(&self, key: EndpointKey) -> Option<u64> {
        self.records.iter().find_map(|(k, r)| {
            let found = *k == key;
            found.then_some(r.last_success_ms).flatten()
        })
    }

    /// Claim the endpoint's single half-open probe slot; false when taken.
    pub(super) fn begin_probe(&mut self, key: EndpointKey) -> bool {
        match self.record_mut(key) {
            Some(record) if record.probing => false,
            Some(record) => {
                record.probing = true;
                true
            }
            None => true,
        }
    }

    /// End a probe slot (success or cancellation alike).
    pub(super) fn end_probe(&mut self, key: EndpointKey) {
        if let Some(record) = self.record_mut(key) {
            record.probing = false;
        }
    }

    /// Record a success: clears any cooldown and failures.
    pub(super) fn record_success(&mut self, key: EndpointKey, now_ms: u64) {
        match self.record_mut(key) {
            Some(record) => {
                record.state = State::Healthy;
                record.last_success_ms = Some(now_ms);
                record.probing = false;
            }
            None => {
                if self.records.len() >= MAX_RECORDS {
                    self.records.remove(0);
                }
                self.records.push((
                    key,
                    Record {
                        state: State::Healthy,
                        last_success_ms: Some(now_ms),
                        probing: false,
                    },
                ));
            }
        }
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
            // Certificate or scope violation: never again in this process.
            WireError::Identity | WireError::Oversize => {
                self.set_state(key, State::Ineligible);
            }
            WireError::RateLimited => {
                let until = now_ms + RATE_LIMIT_MS;
                self.set_operator_cooldown(operator, until, now_ms);
                self.set_state(key, State::Healthy);
            }
            _ => {
                let failures = match self.record_mut(key) {
                    Some(Record {
                        state: State::Cooldown { failures, .. },
                        ..
                    }) => *failures,
                    _ => 0,
                };
                let until = now_ms + self.jitter.backoff_ms(failures);
                let state = State::Cooldown {
                    until_ms: until,
                    failures: failures + 1,
                };
                self.set_state(key, state);
            }
        }
    }

    fn set_operator_cooldown(&mut self, operator: OperatorId, until: u64, now_ms: u64) {
        if self.operator_cooldown.len() >= MAX_OPERATOR_COOLDOWNS
            && !self.operator_cooldown.contains_key(&operator)
        {
            // Evict an already-expired entry first; otherwise the one that
            // lifts soonest, so the bounded map keeps the freshest limits.
            let evict = self
                .operator_cooldown
                .iter()
                .filter(|(_, at)| **at <= now_ms)
                .next()
                .or_else(|| self.operator_cooldown.iter().min_by_key(|(_, at)| **at))
                .map(|(op, _)| *op);
            if let Some(op) = evict {
                self.operator_cooldown.remove(&op);
            }
        }
        self.operator_cooldown
            .entry(operator)
            .and_modify(|at| *at = (*at).max(until))
            .or_insert(until);
    }

    fn set_state(&mut self, key: EndpointKey, state: State) {
        match self.record_mut(key) {
            Some(record) => record.state = state,
            None => {
                if self.records.len() >= MAX_RECORDS {
                    self.records.remove(0);
                }
                self.records.push((
                    key,
                    Record {
                        state,
                        last_success_ms: None,
                        probing: false,
                    },
                ));
            }
        }
    }

    /// Drop all health state (network-generation bump).
    pub(super) fn clear(&mut self) {
        self.records.clear();
        self.operator_cooldown.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> EndpointKey {
        EndpointKey {
            provider: super::super::descriptor::ProviderId(1),
            is_dot: true,
        }
    }

    #[test]
    fn operator_cooldowns_are_bounded_and_expired_keys_are_pruned() {
        let mut health = Health::new(7);
        let key = key();
        for operator in 0..(MAX_OPERATOR_COOLDOWNS as u64 + 8) {
            health.record_failure(key, OperatorId(operator), 1_000, WireError::RateLimited);
        }
        assert!(health.operator_cooldown.len() <= MAX_OPERATOR_COOLDOWNS);
        // The freshest limit survived the eviction of the oldest entries.
        let last = OperatorId(MAX_OPERATOR_COOLDOWNS as u64 + 7);
        assert!(health.operator_cooldown.contains_key(&last));
        // Lookup past the expiry prunes the stale key.
        let after = 1_000 + RATE_LIMIT_MS + 1;
        assert_eq!(health.availability(key, last, after), Availability::Usable);
        assert!(!health.operator_cooldown.contains_key(&last));
    }
}
