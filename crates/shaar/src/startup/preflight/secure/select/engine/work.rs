//! The shared resolve work: batch drive loop, bounded attempts, and witness
//! agreement. Split out of the selector module so each code file stays well
//! under its line bound; every item here is reachable only through the
//! parent engine module.
//!
//! Deadlines are strictly separated: the shared drive fixes its batch
//! deadline once at leader start (never clipped to any caller's deadline),
//! while each caller wraps the shared flight poll with its own deadline.
//! Attempts run inside a fixed window that starts before admission and
//! covers both semaphore waits, connect, TLS, and body.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use futures::Stream;
use futures::stream::{FuturesUnordered, StreamExt};
use tokio::sync::{Notify, watch};

use super::super::cache::MAX_TTL_SECS;
use super::super::descriptor::CanonicalName;
use super::super::outcome::{Outcome, StaleCause, VerifiedAddress};
#[cfg(test)]
use super::Clock;
use super::attempt::run_attempt;
use super::plan::{Plan, Step, Witness, build_plan, common, independent, snapshot_candidates};
use super::{BATCH_MS, MAX_NAME_ATTEMPTS, MAX_TOTAL_NAME_ATTEMPTS, Selector};

/// Wrap the shared flight poll with one caller's independent deadline. An
/// already-expired caller returns `Deadline` (or `Closed` when the sticky
/// close flag is set) WITHOUT canceling the shared work: the drive future
/// keeps running for remaining subscribers until its own fixed batch expiry.
pub(super) async fn wait_for_flight(
    selector: &Selector,
    mut subscriber: super::flight::FlightSubscriber,
    deadline_ms: Option<u64>,
) -> Outcome {
    if let Some(deadline) = deadline_ms {
        if selector.clock.now_ms() >= deadline {
            return timeout_outcome(selector);
        }
        tokio::select! {
            biased;
            _ = selector.clock.sleep_until_ms(deadline) => timeout_outcome(selector),
            outcome = std::future::poll_fn(|cx| std::pin::Pin::new(&mut subscriber).poll(cx)) => {
                if selector.clock.now_ms() >= deadline {
                    timeout_outcome(selector)
                } else {
                    outcome
                }
            }
        }
    } else {
        std::future::poll_fn(|cx| std::pin::Pin::new(&mut subscriber).poll(cx)).await
    }
}

/// Sticky close outranks a plain caller deadline.
pub(super) fn timeout_outcome(selector: &Selector) -> Outcome {
    if selector
        .shared
        .lock()
        .map(|shared| shared.closed)
        .unwrap_or(true)
    {
        Outcome::Closed
    } else {
        Outcome::Deadline
    }
}

/// Test-facing frozen clock helper (relocated verbatim from the engine
/// module's gate test to keep that file under its line bound): `now_ms`
/// is always 0 and every sleep stays pending forever. `cfg(test)` only;
/// reachable through the parent engine module exactly like the rest of
/// this file.
#[cfg(test)]
pub(super) struct GateClock;

#[cfg(test)]
impl Clock for GateClock {
    fn now_ms(&self) -> u64 {
        0
    }

    fn sleep_until_ms(&self, _deadline_ms: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::pending())
    }
}

impl Selector {
    /// Restore persisted positive entries into the engine's OWN shared
    /// cache — the same cache every fresh hit and stale fallback of B1
    /// reads — so persisted state participates only as the selector cache
    /// and never bypasses admission (every lookup still goes through the
    /// registered flight's epoch-gated cache check).
    ///
    /// The persisted Unix-millisecond rows enter the ENGINE cache through
    /// the cache's ONE explicit conversion path: each row's engine
    /// coordinate is rebased against the wall-minus-monotonic offset at
    /// import (SIGNED `i128`, so an entry OLDER than the clock's zero —
    /// uptime 0 with a 31-day-old snapshot — keeps its TRUE age) and its
    /// ORIGINAL Unix agreement SECONDS are stored verbatim inside the
    /// entry for every future export. Wall and engine times are sampled
    /// TOGETHER by the caller at the persistence boundary (see
    /// [`Selector::engine_now_ms`]); this method samples no clock of its
    /// own. Only the shared selector mutex is taken, never across an
    /// await.
    pub(in crate::startup::preflight) fn restore_persisted(
        &self,
        entries: Vec<(String, std::net::Ipv4Addr, u64)>,
        unix_now_ms: u64,
        engine_now_ms: u64,
    ) {
        let mut shared = self.shared.lock().expect("selector mutex poisoned");
        shared.cache.restore(entries, unix_now_ms, engine_now_ms);
    }

    /// Export the engine's shared cache for persistence. The cache samples
    /// the wall-minus-monotonic offset ONCE per export batch and rebases
    /// every LIVE entry through it; imported entries skip the rebase and
    /// export their SAVED original Unix seconds VERBATIM, whatever the
    /// current offset is (the exact counterpart of
    /// [`Selector::restore_persisted`]). The caller samples wall and
    /// engine times together (see [`Selector::engine_now_ms`]); this
    /// method samples no clock of its own. Rows that cannot convert to
    /// Unix milliseconds are dropped (fail closed), never clamped. The
    /// shared selector mutex is held only for the bounded copy; no await
    /// happens while it is held.
    pub(in crate::startup::preflight) fn export_persisted(
        &self,
        unix_now_ms: u64,
        engine_now_ms: u64,
    ) -> Vec<(String, std::net::Ipv4Addr, u64)> {
        let shared = self.shared.lock().expect("selector mutex poisoned");
        shared.cache.export(unix_now_ms, engine_now_ms)
    }

    /// The engine monotonic clock sample for the persistence boundary:
    /// callers sample this immediately AFTER (restore) or BEFORE (export)
    /// their `unix_now_ms()` wall sample so wall and monotonic times form
    /// ONE explicit pair per restore/export, never two independent
    /// samples taken inside and outside the engine.
    pub(in crate::startup::preflight) fn engine_now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Install the coalescing writer's wake handle (leaf DNS-CACHE-B3b),
    /// once, at resolver assembly: agreements clone this handle out of the
    /// insert critical section and notify AFTER the lock is released.
    pub(in crate::startup::preflight) fn install_persist_wake(&self, notify: Arc<Notify>) {
        let mut shared = self.shared.lock().expect("selector mutex poisoned");
        shared.persist_notify = Some(notify);
    }

    /// Take the writer dirty flag; the writer runs OUTSIDE the selector
    /// lock and this is its only read of it.
    pub(in crate::startup::preflight) fn take_persist_dirty(&self) -> bool {
        let mut shared = self.shared.lock().expect("selector mutex poisoned");
        std::mem::take(&mut shared.persist_dirty)
    }
}

/// The one shared drive future of a flight: fixed batch window, initial
/// concurrent pair, hot-hedged third attempt, and witness agreement.
/// Fresh cache hits are valid for seven days from live pair acceptance.
pub(super) async fn drive(
    selector: Selector,
    name: CanonicalName,
    permits: Arc<super::NamePermit>,
    closed: watch::Receiver<bool>,
    generation: u64,
) -> Outcome {
    let selector_ref = &selector;
    if !selector_ref.endpoints_valid {
        return Outcome::NoEligibleOperators;
    }
    enum CacheCheck {
        Fresh(VerifiedAddress),
        Miss(Option<(std::net::Ipv4Addr, i128)>),
    }
    let (candidate, batch_deadline) = {
        let shared = selector_ref.shared.lock().expect("selector mutex poisoned");
        if shared.closed {
            return Outcome::Closed;
        }
        let now = selector_ref.clock.now_ms();
        let batch_deadline = now.saturating_add(BATCH_MS);
        if now >= batch_deadline {
            return Outcome::Deadline;
        }
        let health = shared.health.clone();
        let candidate = match health.if_epoch(generation, |_health| {
            if let Some((address, ttl_secs)) = shared.cache.get(name.as_str(), now) {
                CacheCheck::Fresh(VerifiedAddress { address, ttl_secs })
            } else {
                CacheCheck::Miss(shared.cache.snapshot(name.as_str()))
            }
        }) {
            None => return Outcome::Closed,
            Some(CacheCheck::Fresh(verified)) => return Outcome::Verified(verified),
            Some(CacheCheck::Miss(candidate)) => candidate,
        };
        (candidate, batch_deadline)
    };
    let outcome = drive_inner(
        selector.clone(),
        name.clone(),
        permits,
        closed,
        generation,
        batch_deadline,
    )
    .await;
    let cause = match outcome {
        Outcome::Deadline => Some(StaleCause::Deadline),
        Outcome::NoQuorum => Some(StaleCause::NoQuorum),
        Outcome::NoEligibleOperators => Some(StaleCause::NoEligibleOperators),
        _ => None,
    };
    let Some((address, agreed_at_ms)) = candidate else {
        return outcome;
    };
    let Some(cause) = cause else {
        return outcome;
    };
    // The stale decision is NOT made here: the pending candidate travels
    // to the flight publication gate, which computes the age while the
    // selector shared lock is held and applies the `MAX_STALE_MS` cutoff
    // atomically with close and generation gating (see `Flight::gate`).
    Outcome::PendingStale {
        address,
        agreed_at_ms,
        cause,
    }
}

async fn drive_inner(
    selector: Selector,
    name: CanonicalName,
    permits: Arc<super::NamePermit>,
    closed: watch::Receiver<bool>,
    generation: u64,
    batch_deadline: u64,
) -> Outcome {
    let selector = &selector;
    if !selector.endpoints_valid {
        return Outcome::NoEligibleOperators;
    }
    // The batch deadline is FIXED at leader drive start: it is captured ONCE
    // in the leader's cache-lookup critical section above and passed in here
    // — this flight never measures a second deadline of its own, and it is
    // never clipped to any subscriber's caller deadline.
    if let Some(outcome) = stop_reason(selector, batch_deadline, generation) {
        return outcome;
    }
    // Snapshot candidates under the shared lock, then RELEASE the lock
    // before pair planning (planning touches no shared state).
    let plan = {
        let ranked = {
            let mut shared = selector.shared.lock().expect("selector mutex poisoned");
            if shared.closed || !shared.health.epoch_matches(generation) {
                return Outcome::Closed;
            }
            let now = selector.clock.now_ms();
            if now >= batch_deadline {
                return Outcome::Deadline;
            }
            if let Some((address, ttl_secs)) = shared.cache.get(name.as_str(), now) {
                return Outcome::Verified(VerifiedAddress { address, ttl_secs });
            }
            // Snapshot candidates atomically with the epoch check: the
            // candidate snapshot mutates health state, so it runs inside the
            // SAME health critical section as the epoch revalidation (`None`
            // = stale epoch, whole pre-reset drive dead).
            match snapshot_candidates(&mut shared, &selector.endpoints, now, generation) {
                Some(ranked) => ranked,
                None => return Outcome::Closed,
            }
        };
        build_plan(&selector.endpoints, &ranked)
    };
    let (first, second) = match plan {
        Plan::Pair(first, second) => (first, second),
        Plan::Nothing(outcome) => return outcome,
    };
    let mut used_keys = vec![first.endpoint_key(), second.endpoint_key()];
    let mut witnesses: Vec<Witness> = Vec::new();
    let mut saw_attempt_timeout = false;
    let mut saw_admission_timeout = false;
    let mut third_started = false;
    // Hard cap of total attempts per name, including the hot hedge.
    let mut attempts_started = 2usize;
    let mut active: FuturesUnordered<Pin<Box<dyn Future<Output = Step> + Send + '_>>> =
        FuturesUnordered::new();
    active.push(Box::pin(run_attempt(
        selector,
        name.as_str(),
        first,
        batch_deadline,
        &permits,
        closed.clone(),
        generation,
    )));
    active.push(Box::pin(run_attempt(
        selector,
        name.as_str(),
        second,
        batch_deadline,
        &permits,
        closed.clone(),
        generation,
    )));

    loop {
        if let Some(outcome) = stop_reason(selector, batch_deadline, generation) {
            return outcome;
        }
        // Drain every already-ready step before deciding on a third attempt,
        // so the hedge sees the freshest witness set.
        loop {
            let Some(step) = poll_ready(&mut active).await else {
                break;
            };
            if let Some(outcome) = handle_step(
                selector,
                name.as_str(),
                step,
                &mut witnesses,
                batch_deadline,
                generation,
                &mut saw_attempt_timeout,
                &mut saw_admission_timeout,
            ) {
                return outcome;
            }
        }
        // Hot hedge: as soon as a usable (nonempty, unexpired) witness exists
        // and a name slot is free, start a third independent endpoint without
        // waiting for the whole first pair. Empty answers are not witnesses.
        if !third_started
            && !witnesses.is_empty()
            && active.len() < MAX_NAME_ATTEMPTS
            && attempts_started < MAX_TOTAL_NAME_ATTEMPTS
        {
            let fresh = selector.clock.now_ms();
            let third = {
                let ranked = {
                    let mut shared = selector.shared.lock().expect("selector mutex poisoned");
                    if shared.closed || !shared.health.epoch_matches(generation) {
                        return Outcome::Closed;
                    }
                    // Batch expiry suppresses the hedge before any new
                    // attempt is admitted: the third future may not be
                    // polled for a while, so the drive must not launch a
                    // last ask into an expired batch. This check sits after
                    // closed/generation in the same critical section.
                    if fresh >= batch_deadline {
                        return Outcome::Deadline;
                    }
                    // The hedge snapshot is epoch-gated identically to the
                    // initial one: candidate health mutations and the epoch
                    // revalidation are one atomic health critical section.
                    match snapshot_candidates(&mut shared, &selector.endpoints, fresh, generation) {
                        Some(ranked) => ranked,
                        None => return Outcome::Closed,
                    }
                };
                // Selection runs outside the shared lock on the owned
                // snapshot; per-witness independence only.
                ranked
                    .into_iter()
                    .find(|candidate| {
                        !used_keys.contains(&selector.endpoints[candidate.index].endpoint_key())
                            && witnesses.iter().any(|witness| {
                                witness.expires_at_ms > fresh
                                    && !witness.addresses.is_empty()
                                    && independent(&witness.independence, &candidate.independence)
                            })
                    })
                    .map(|candidate| &selector.endpoints[candidate.index])
            };
            if let Some(endpoint) = third {
                third_started = true;
                attempts_started += 1;
                used_keys.push(endpoint.endpoint_key());
                active.push(Box::pin(run_attempt(
                    selector,
                    name.as_str(),
                    endpoint,
                    batch_deadline,
                    &permits,
                    closed.clone(),
                    generation,
                )));
            }
        }
        // Wait for the next step; deadline/close races are re-checked at the
        // top of the loop and inside each attempt.
        let Some(step) = active.next().await else {
            break;
        };
        if let Some(outcome) = stop_reason(selector, batch_deadline, generation) {
            return outcome;
        }
        if let Some(outcome) = handle_step(
            selector,
            name.as_str(),
            step,
            &mut witnesses,
            batch_deadline,
            generation,
            &mut saw_attempt_timeout,
            &mut saw_admission_timeout,
        ) {
            return outcome;
        }
    }
    if let Some(outcome) = stop_reason(selector, batch_deadline, generation) {
        return outcome;
    }
    // Attempt-window expirations (endpoint or admission) report Deadline:
    // endpoint timeouts DID record failure/cooldown, admission timeouts did
    // not, and neither is fabricated into NoQuorum or NoEligibleOperators.
    if saw_attempt_timeout || saw_admission_timeout {
        Outcome::Deadline
    } else {
        Outcome::NoQuorum
    }
}

/// Apply one finished attempt step; `Some` carries a terminal drive outcome.
// One call site; bundling the two timeout flags would only add a type.
#[allow(clippy::too_many_arguments)]
fn handle_step(
    selector: &Selector,
    name: &str,
    step: Step,
    witnesses: &mut Vec<Witness>,
    batch_deadline: u64,
    generation: u64,
    saw_attempt_timeout: &mut bool,
    saw_admission_timeout: &mut bool,
) -> Option<Outcome> {
    match step {
        Step::Witnessed(witness) => agree(
            selector,
            name,
            witness,
            witnesses,
            batch_deadline,
            selector.clock.now_ms(),
            generation,
        )
        .map(Outcome::Verified),
        Step::Failed => None,
        Step::AttemptTimeout => {
            *saw_attempt_timeout = true;
            None
        }
        Step::AdmissionTimeout => {
            *saw_admission_timeout = true;
            None
        }
        Step::Halted(outcome) => Some(outcome),
    }
}

/// Non-blocking drain: the next ALREADY-ready step, if any.
async fn poll_ready(
    active: &mut FuturesUnordered<Pin<Box<dyn Future<Output = Step> + Send + '_>>>,
) -> Option<Step> {
    std::future::poll_fn(|cx| match Pin::new(&mut *active).poll_next(cx) {
        Poll::Ready(step) => Poll::Ready(step),
        Poll::Pending => Poll::Ready(None),
    })
    .await
}

/// Shutdown and batch expiry have precedence over any attempt result.
fn stop_reason(selector: &Selector, batch_deadline: u64, generation: u64) -> Option<Outcome> {
    if !selector.endpoints_valid {
        return Some(Outcome::NoEligibleOperators);
    }
    let shared = match selector.shared.lock() {
        Ok(shared) => shared,
        Err(_) => return Some(Outcome::Closed),
    };
    if shared.closed || !shared.health.epoch_matches(generation) {
        Some(Outcome::Closed)
    } else if selector.clock.now_ms() >= batch_deadline {
        Some(Outcome::Deadline)
    } else {
        None
    }
}

/// Try to agree the new witness with a prior independent one.
///
/// The absolute TTL set at answer receipt is validated at acceptance against
/// the batch deadline and the injected clock; it is never restarted.
/// Expiration is STRICT: a witness (or pair) whose expiry equals the
/// acceptance time is already expired. Fewer than one whole remaining
/// second — including a zero-TTL agreement — means the answer cannot be
/// reused or cached: it is neither returned nor stored (no-reuse policy for
/// expired and zero-TTL answers alike).
fn agree(
    selector: &Selector,
    name: &str,
    witness: Witness,
    witnesses: &mut Vec<Witness>,
    batch_deadline: u64,
    now_ms: u64,
    generation: u64,
) -> Option<VerifiedAddress> {
    // Strict expiration: expiry equal to the clock is already expired.
    if now_ms >= batch_deadline || witness.expires_at_ms <= now_ms || witness.addresses.is_empty() {
        return None;
    }
    for prior in witnesses.iter() {
        if prior.expires_at_ms <= now_ms || !independent(&prior.independence, &witness.independence)
        {
            continue;
        }
        if let Some(address) = common(&prior.addresses, &witness.addresses) {
            let expires_at_ms = prior.expires_at_ms.min(witness.expires_at_ms);
            // Gate agreement atomically with close under the shared lock and
            // with the network generation under the SAME health critical
            // section as the cache insert: a peer selector's reset (its own
            // selector mutex, then this health mutex) can no longer slip a
            // `clear` between the epoch check and `cache.insert`, so stale
            // work can never publish into fresh-epoch local cache state.
            let mut shared = selector.shared.lock().ok()?;
            let accepted_at = selector.clock.now_ms();
            if shared.closed || accepted_at >= batch_deadline {
                return None;
            }
            // Clone the `Health` handle out of `shared` before taking the
            // field borrow: `if_epoch` takes the whole `Health` receiver by
            // reference, so borrowing `shared.health` directly would pin a
            // borrow of `*shared` across the call while the closure mutably
            // borrows `shared.cache` (E0502). The cloned handle owns its own
            // `Arc`, so the method borrow no longer aliases `*shared`.
            let health = shared.health.clone();
            // Field-split borrows (same E0502 reasoning as above): the
            // wake handle is cloned out, and the dirty flag of the
            // coalescing writer (leaf DNS-CACHE-B3b) is marked INSIDE this
            // same critical section as the cache insert.
            let wake = shared.persist_notify.clone();
            // Two disjoint fields of the guarded state, split through one reborrow
            // (the guard would otherwise be mutably dereferenced twice).
            let state = &mut *shared;
            let dirty = &mut state.persist_dirty;
            let cache = &mut state.cache;
            let agreed = health.if_epoch(generation, |_health| {
                // Strict expiry re-check on the ACTUAL acceptance clock,
                // before any zero-TTL consideration: an answer whose expiry
                // equals the acceptance time is expired and must not be
                // accepted at all.
                if expires_at_ms <= accepted_at {
                    return None;
                }
                // Stale (fewer than one whole remaining second, which
                // includes every zero-TTL agreement): skip this pair
                // entirely; do not cache, return, or retain as a witness
                // for reuse.
                let remaining_ms = expires_at_ms.saturating_sub(accepted_at);
                if remaining_ms < 1_000 {
                    return None;
                }
                let ttl_secs = u32::try_from(remaining_ms / 1_000)
                    .unwrap_or(u32::MAX)
                    .min(MAX_TTL_SECS);
                if ttl_secs == 0 {
                    return None;
                }
                cache.insert(name, address, ttl_secs, accepted_at);
                *dirty = true;
                Some(VerifiedAddress { address, ttl_secs })
            });
            match agreed {
                // Epoch stale (a peer reset landed): the whole pre-reset
                // drive is dead — return without retaining the witness.
                None => return None,
                Some(Some(verified)) => {
                    // Wake the writer AFTER the critical section: no
                    // notification is ever sent while the selector mutex
                    // is held (parent decision f).
                    drop(shared);
                    if let Some(notify) = wake {
                        notify.notify_one();
                    }
                    return Some(verified);
                }
                // Expired, sub-second, or zero-TTL pair: try the next prior.
                Some(None) => continue,
            }
        }
    }
    // Retain the new witness only when it can still matter for a FUTURE
    // agreement: nonempty addresses (guaranteed above) and at least one
    // whole remaining second of TTL. An expired or sub-second witness is
    // never retained: it would survive later loop iterations as a stale
    // participant, violating the no-reuse rule for stale answers. A
    // witness with exactly one second remaining is kept: it can still
    // agree immediately with another answer arriving on the same tick.
    if witness.expires_at_ms.saturating_sub(now_ms) >= 1_000 {
        witnesses.push(witness);
    }
    None
}

/// Test-only view of a cached entry: its address and ORIGINAL agreement time,
/// exactly as `AnswerCache::snapshot` reports them — the timestamp both the
/// one-week freshness and the stale cutoff are measured from.
#[cfg(test)]
impl Selector {
    // `pub(crate)` only because `select::tests` is a sibling of `engine`, so
    // `pub(super)` would hide this test-only accessor from it; the enclosing
    // `#[cfg(test)]` impl keeps production visibility unchanged.
    pub(crate) fn cached_entry(&self, name: &str) -> Option<(std::net::Ipv4Addr, i128)> {
        let shared = self.shared.lock().expect("selector mutex poisoned");
        shared.cache.snapshot(name)
    }
}
