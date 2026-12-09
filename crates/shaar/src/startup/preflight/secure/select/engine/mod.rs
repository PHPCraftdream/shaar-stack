//! Shared selector state, the injectable clock and attempt client, and the
//! bounded resolve engine.
//!
//! One resolve is one single-flight leader plus any waiting clones of the
//! shared state; nothing is ever spawned, so dropping the last future of a
//! flight is the cancellation and no result can arrive after it. Every
//! caller of one name polls the same shared drive future held by the flight
//! (`engine::flight`), so a dropped caller — even the first poller — leaves
//! the identical pair/attempt futures running for the survivors, which get
//! one result without re-running attempts. The first two attempts of one
//! resolve start concurrently and share the fixed
//! absolute batch deadline; the third runs only after both slots are free and
//! only when one more independent witness could still agree. Every attempt is
//! bounded by a fixed window that starts before admission and covers the
//! permit waits, clipped to the batch deadline; the timeout is driven by the
//! injectable clock, so tests never sleep on wall time. `close` wakes every
//! blocked attempt and waiter; a cancelled attempt is never recorded as a
//! failure. The shared mutex is never held across an await.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::sync::watch;
use tokio::time::Instant;

use self::flight::Flight;
use self::plan::{Plan, Step, Witness, build_plan, common, independent, snapshot_candidates};
use super::super::transport::{Limits, WireError, ask_a};
use super::super::wire::AnswerSet;
use super::cache::{AnswerCache, MAX_TTL_SECS};
use super::descriptor::EndpointDesc;
use super::health::{Availability, Health};
use super::outcome::{Outcome, VerifiedAddress};

mod flight;
mod plan;

/// One encrypted attempt's absolute window, covering admission too.
const ATTEMPT_MS: u64 = 1500;
/// The absolute batch window, clipped to the caller's deadline if earlier.
const BATCH_MS: u64 = 3500;
/// Maximum simultaneously active attempts for one name.
const MAX_NAME_ATTEMPTS: usize = 2;
/// Maximum simultaneously active attempts in the process.
const MAX_PROCESS_ATTEMPTS: usize = 4;

/// Injectable monotonic ms clock; tests replace it so no test sleeps on wall time.
pub(super) trait Clock: Send + Sync + 'static {
    fn now_ms(&self) -> u64;
    /// Resolve when selector time reaches `deadline_ms` (absolute wait).
    fn sleep_until_ms(&self, deadline_ms: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// Real monotonic clock anchored at selector construction.
pub(super) struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub(super) fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from((Instant::now() - self.origin).as_millis()).unwrap_or(u64::MAX)
    }

    fn sleep_until_ms(&self, deadline_ms: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let deadline = self.origin + Duration::from_millis(deadline_ms);
        Box::pin(tokio::time::sleep_until(deadline))
    }
}

/// Injectable encrypted A-attempt client; the real implementation performs
/// one socket attempt, tests replace it so no selector test opens a socket.
pub(super) trait AttemptClient: Send + Sync + 'static {
    fn ask(
        &self,
        endpoint: &EndpointDesc,
        name: &str,
        limits: Limits,
    ) -> Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>>;
}

/// The real single-socket attempt client.
pub(super) struct RealAttempts;

impl AttemptClient for RealAttempts {
    fn ask(
        &self,
        endpoint: &EndpointDesc,
        name: &str,
        limits: Limits,
    ) -> Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>> {
        let resolver = endpoint.resolver();
        let name = name.to_owned();
        Box::pin(async move { ask_a(&resolver, &name, &limits).await })
    }
}

/// Everything mutable in the selector, behind one short critical-section lock.
struct Shared {
    /// Set once by `close` under this mutex; publication gates on it.
    closed: bool,
    rotation: u64,
    seed: u64,
    cache: AnswerCache,
    health: Health,
    /// Weak so the registry never keeps cancelled work alive; entries are
    /// retired by `Flight` completion or final drop.
    flights: std::collections::HashMap<String, Weak<Flight>>,
    /// Weak so a retired per-name budget is removed by its own final drop;
    /// see [`NamePermit`].
    name_permits: std::collections::HashMap<String, Weak<NamePermit>>,
    /// Pinned by each resolve at first poll; stale outcomes never publish or
    /// repopulate cache/health.
    generation: u64,
}

/// The per-name attempt budget: owns the one semaphore bounding concurrent
/// attempts for one name.
///
/// Held strongly by every active [`Flight`] of the name (and by its drive
/// future), weakly by [`Shared`]. Because a generation reset clears the flight
/// registry but does NOT cancel old-generation attempt futures, the budget —
/// unlike the flight — must survive the reset while any old flight still
/// exists: a fresh same-name flight upgrades the weak entry instead of
/// creating a second semaphore, so the per-name cap stays exact across the
/// bump. When the final holder drops, `Drop` removes only its own weak entry
/// (by pointer identity), so the map cannot grow without bound over
/// distinct names and repeated resets. The `Weak<Shared>` back-reference
/// avoids a cycle; `Drop` never resurrects the selector state.
pub(super) struct NamePermit {
    semaphore: Arc<Semaphore>,
    name: String,
    self_weak: Weak<NamePermit>,
    shared: Weak<Mutex<Shared>>,
}

impl NamePermit {
    /// A fresh budget for `name`; the caller inserts the weak handle into
    /// [`Shared`] before any other thread can observe it.
    fn new(name: String, shared: Weak<Mutex<Shared>>) -> Arc<Self> {
        Arc::new_cyclic(|self_weak| Self {
            semaphore: Arc::new(Semaphore::new(MAX_NAME_ATTEMPTS)),
            name,
            self_weak: self_weak.clone(),
            shared,
        })
    }
}

impl Drop for NamePermit {
    fn drop(&mut self) {
        // Only the entry this budget installed, matched by pointer identity:
        // a successor budget for the same name (installed after this one's
        // weak entry was already replaced) must never be deleted here.
        if let Some(shared) = self.shared.upgrade() {
            if let Ok(mut shared) = shared.lock() {
                let ours = shared
                    .name_permits
                    .get(&self.name)
                    .is_some_and(|entry| Weak::ptr_eq(entry, &self.self_weak));
                if ours {
                    shared.name_permits.remove(&self.name);
                }
            }
        }
    }
}

/// The cloneable shared selector: clones share one state, so a rate limit
/// learned in one role cools the operator down in every role. The closed
/// watch wakes every blocked attempt and waiter on shutdown.
#[derive(Clone)]
pub(super) struct Selector {
    shared: Arc<Mutex<Shared>>,
    endpoints: Arc<Vec<EndpointDesc>>,
    process_permits: Arc<Semaphore>,
    closed: watch::Sender<bool>,
    clock: Arc<dyn Clock>,
    client: Arc<dyn AttemptClient>,
}

/// Guard releasing the half-open probe slot; cancellation frees it without
/// recording any failure, and on an answered attempt it is held through the
/// success/failure state transition so no concurrent query can slip an
/// expired half-open probe in between release and update.
struct ProbeGuard {
    shared: Arc<Mutex<Shared>>,
    key: super::descriptor::EndpointKey,
}

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        if let Ok(mut shared) = self.shared.lock() {
            shared.health.end_probe(self.key);
        }
    }
}

/// The bounded resolve future returned by [`Selector::resolve`]. Nothing is
/// registered before the first poll, so dropping this unpolled leaves no
/// stale flight.
pub(super) struct ResolveFuture {
    inner: Pin<Box<dyn Future<Output = Outcome> + Send>>,
}

impl Future for ResolveFuture {
    type Output = Outcome;

    fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Outcome> {
        self.inner.as_mut().poll(cx)
    }
}

impl Selector {
    /// A selector over `endpoints` with the real clock and socket client.
    pub(super) fn new(endpoints: Vec<EndpointDesc>, seed: u64) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let client: Arc<dyn AttemptClient> = Arc::new(RealAttempts);
        Self::with_parts(endpoints, seed, clock, client)
    }

    /// The test constructor: fake clock and fake attempt client injected.
    pub(super) fn with_parts(
        endpoints: Vec<EndpointDesc>,
        seed: u64,
        clock: Arc<dyn Clock>,
        client: Arc<dyn AttemptClient>,
    ) -> Self {
        let (closed, _) = watch::channel(false);
        Self {
            shared: Arc::new(Mutex::new(Shared {
                closed: false,
                rotation: 0,
                seed,
                cache: AnswerCache::new(),
                health: Health::new(seed),
                flights: std::collections::HashMap::new(),
                name_permits: std::collections::HashMap::new(),
                generation: 0,
            })),
            endpoints: Arc::new(endpoints),
            process_permits: Arc::new(Semaphore::new(MAX_PROCESS_ATTEMPTS)),
            closed,
            clock,
            client,
        }
    }

    /// Shut the selector down: every later, waiting, and in-flight resolve is
    /// `Closed` and every blocked attempt wakes without a recorded failure.
    pub(super) fn close(&self) {
        // Flag and broadcast are set under the shared mutex, so a publication
        // holding that mutex can never slip a late `Verified` between the flag
        // check and the broadcast. `send_replace` sticks even with zero
        // receivers, so close-before-`resolve` still sticks.
        if let Ok(mut shared) = self.shared.lock() {
            shared.closed = true;
            self.closed.send_replace(true);
        }
    }

    /// Drop cache and health on a network-generation bump.
    pub(super) fn reset_generation(&self) {
        if let Ok(mut shared) = self.shared.lock() {
            shared.cache.clear();
            shared.health.clear();
            // The old generation's flights must go with the cache and health:
            // otherwise a same-name resolve started after the bump would
            // coalesce onto the stale flight and inherit its
            // registry, but the per-name budget is deliberately kept across
            // the bump while any old flight still holds it: old-generation
            // attempt futures are not cancelled by the reset, so a fresh
            // semaphore here would let a second same-name pair run while the
            // old pair still holds `MAX_NAME_ATTEMPTS` slots — four active
            // attempts for one name. Sharing the old budget keeps the
            // per-name cap exact; the new flight's attempts simply wait for
            // the old slots to release (the process-wide cap is independent).
            // A budget with no surviving flight drops its own weak entry, so
            // this map stays bounded over distinct names and resets.
            shared.flights.clear();
            shared.generation = shared.generation.wrapping_add(1);
        }
    }

    /// Begin one bounded resolve of `name` under an optional absolute caller
    /// deadline in selector milliseconds; the batch deadline is fixed once.
    /// Registration and, for a fresh flight, installing the one shared drive
    /// future happen inside the future body at its first poll, before any
    /// await, so an unpolled resolve registers nothing.
    pub(super) fn resolve(&self, name: String, absolute_deadline_ms: Option<u64>) -> ResolveFuture {
        let selector = self.clone();
        ResolveFuture {
            inner: Box::pin(async move {
                // Pin the generation at the first poll: everything this
                // resolve later writes or publishes is checked against it.
                let generation = selector
                    .shared
                    .lock()
                    .expect("selector mutex poisoned")
                    .generation;
                match selector.register(&name) {
                    Registration::Closed => Outcome::Closed,
                    Registration::Waiter { flight } => {
                        // Poll the leader's one shared drive future.
                        std::future::poll_fn(|cx| flight.poll(cx)).await
                    }
                    Registration::Leader { flight, permits } => {
                        // Install the one shared drive future before any
                        // await: no caller can poll a flight without it.
                        let closed = selector.closed.subscribe();
                        flight.insert(Box::pin(drive(
                            selector.clone(),
                            name,
                            absolute_deadline_ms,
                            permits,
                            closed,
                            generation,
                        )));
                        std::future::poll_fn(|cx| flight.poll(cx)).await
                    }
                }
            }),
        }
    }

    /// Register the name: become the single leader or subscribe as a waiter
    /// on the existing flight's shared future. Synchronous and complete
    /// before the caller's first await point. A stale weak entry — a flight
    /// whose every caller dropped without completing — is cleaned here.
    fn register(&self, name: &str) -> Registration {
        let mut shared = self.shared.lock().expect("selector mutex poisoned");
        if shared.closed {
            return Registration::Closed;
        }
        if let Some(existing) = shared.flights.get(name) {
            if let Some(flight) = existing.upgrade() {
                return Registration::Waiter { flight };
            }
            shared.flights.remove(name);
        }
        // Reuse the surviving budget while any flight of this name still
        // holds it — including across a generation reset — so the per-name
        // cap can never be doubled; otherwise install a fresh one, whose own
        // final drop retires the entry.
        let permits = match shared.name_permits.get(name) {
            Some(existing) => match existing.upgrade() {
                Some(permits) => permits,
                None => {
                    shared.name_permits.remove(name);
                    let permits = NamePermit::new(name.to_owned(), Arc::downgrade(&self.shared));
                    shared
                        .name_permits
                        .insert(name.to_owned(), Arc::downgrade(&permits));
                    permits
                }
            },
            None => {
                let permits = NamePermit::new(name.to_owned(), Arc::downgrade(&self.shared));
                shared
                    .name_permits
                    .insert(name.to_owned(), Arc::downgrade(&permits));
                permits
            }
        };
        let generation = shared.generation;
        let flight = Flight::new(
            Arc::downgrade(&self.shared),
            name.to_owned(),
            generation,
            Arc::clone(&permits),
        );
        shared
            .flights
            .insert(name.to_owned(), Arc::downgrade(&flight));
        Registration::Leader { flight, permits }
    }
}

/// The outcome of registering a name in the shared flight map.
enum Registration {
    Leader {
        flight: Arc<Flight>,
        permits: Arc<NamePermit>,
    },
    Waiter {
        flight: Arc<Flight>,
    },
    Closed,
}

/// Drive one leader resolve through cache, shortlist, and bounded attempts.
/// Owns everything it needs, so it is `'static` and can live inside the one
/// shared flight future polled by every caller of the name.
async fn drive(
    selector: Selector,
    name: String,
    absolute_deadline_ms: Option<u64>,
    permits: Arc<NamePermit>,
    closed: watch::Receiver<bool>,
    generation: u64,
) -> Outcome {
    // Borrow the owned state for the body so the attempt helpers keep their
    // shared-reference signatures.
    let selector = &selector;
    let now = selector.clock.now_ms();
    let batch_deadline = absolute_deadline_ms.unwrap_or(u64::MAX).min(now + BATCH_MS);
    if batch_deadline <= now {
        return Outcome::Deadline;
    }
    let plan = {
        let mut shared = selector.shared.lock().expect("selector mutex poisoned");
        if shared.closed {
            return Outcome::Closed;
        }
        if let Some((address, ttl_secs)) = shared.cache.get(&name, now) {
            return Outcome::Verified(VerifiedAddress { address, ttl_secs });
        }
        let ordered = snapshot_candidates(&mut shared, selector, now);
        build_plan(&ordered)
    };
    let (first, second) = match plan {
        Plan::Pair(first, second) => (first, second),
        Plan::Nothing(outcome) => return outcome,
    };
    let used_keys = vec![first.endpoint_key(), second.endpoint_key()];
    let mut witnesses: Vec<Witness> = Vec::new();
    let (step_first, step_second) = tokio::join!(
        run_attempt(
            selector,
            &name,
            first,
            batch_deadline,
            &permits,
            closed.clone(),
            generation,
        ),
        run_attempt(
            selector,
            &name,
            second,
            batch_deadline,
            &permits,
            closed.clone(),
            generation,
        ),
    );
    for step in [step_first, step_second] {
        match step {
            Step::Witnessed(witness) => {
                let checked = selector.clock.now_ms();
                if let Some(answer) = agree(
                    selector,
                    &name,
                    witness,
                    &mut witnesses,
                    checked,
                    generation,
                ) {
                    // The gate itself lives in `Flight::gate`: close and a
                    // generation bump landing between the attempts and
                    // publication downgrade this to `Closed` under the shared
                    // mutex, atomically with the single publish and the wakes.
                    return Outcome::Verified(answer);
                }
            }
            Step::Failed => {}
            Step::Halted(outcome) => return outcome,
        }
    }
    // The third slot opens only when both initial attempts are finished and a
    // still health-eligible endpoint can form an independent pair with some
    // witness; otherwise quorum is impossible.
    if witnesses.is_empty() {
        return Outcome::NoQuorum;
    }
    let fresh = selector.clock.now_ms();
    let third = {
        let mut shared = selector.shared.lock().expect("selector mutex poisoned");
        if shared.closed || shared.generation != generation {
            return Outcome::Closed;
        }
        snapshot_candidates(&mut shared, selector, fresh)
            .into_iter()
            .find(|(endpoint, _)| {
                !used_keys.contains(&endpoint.endpoint_key())
                    && witnesses.iter().any(|witness| {
                        witness.operator != endpoint.operator
                            && witness.provider != endpoint.provider
                    })
            })
    };
    let Some((endpoint, _)) = third else {
        return Outcome::NoQuorum;
    };
    match run_attempt(
        selector,
        &name,
        endpoint,
        batch_deadline,
        &permits,
        closed,
        generation,
    )
    .await
    {
        Step::Witnessed(witness) => {
            let checked = selector.clock.now_ms();
            if let Some(answer) = agree(
                selector,
                &name,
                witness,
                &mut witnesses,
                checked,
                generation,
            ) {
                return Outcome::Verified(answer);
            }
        }
        Step::Failed => {}
        Step::Halted(outcome) => return outcome,
    }
    Outcome::NoQuorum
}

/// Compare one fresh witness with the earlier ones: an independent pair
/// agreeing on one address is the verified answer and a cache positive.
fn agree(
    selector: &Selector,
    name: &str,
    witness: Witness,
    witnesses: &mut Vec<Witness>,
    now_ms: u64,
    generation: u64,
) -> Option<VerifiedAddress> {
    for prior in witnesses.iter() {
        if !independent(prior, &witness) {
            continue;
        }
        if let Some(address) = common(&prior.addresses, &witness.addresses) {
            // Lifetime is the smaller agreeing TTL, capped by the cache bound.
            let ttl_secs = prior.ttl_secs.min(witness.ttl_secs).min(MAX_TTL_SECS);
            if let Ok(mut shared) = selector.shared.lock() {
                // A prior-generation agreement never repopulates the cache.
                if shared.generation == generation {
                    shared.cache.insert(name, address, ttl_secs, now_ms);
                }
            }
            return Some(VerifiedAddress { address, ttl_secs });
        }
    }
    witnesses.push(witness);
    None
}

/// Run one bounded attempt. The fixed attempt window starts here, before
/// admission, covering the permit waits, clipped to the batch deadline.
/// Shutdown or a dropped future cancels without recording a failure.
async fn run_attempt(
    selector: &Selector,
    name: &str,
    endpoint: &EndpointDesc,
    batch_deadline: u64,
    permits: &Arc<NamePermit>,
    mut closed: watch::Receiver<bool>,
    generation: u64,
) -> Step {
    let started = selector.clock.now_ms();
    if *closed.borrow() {
        return Step::Halted(Outcome::Closed);
    }
    if started >= batch_deadline {
        return Step::Halted(Outcome::Deadline);
    }
    let attempt_deadline = started.saturating_add(ATTEMPT_MS).min(batch_deadline);
    let key = endpoint.endpoint_key();
    let probe_guard = {
        let mut shared = selector.shared.lock().expect("selector mutex poisoned");
        match shared.health.availability(key, endpoint.operator, started) {
            Availability::ProbeReady => {
                if shared.health.begin_probe(key) {
                    Some(ProbeGuard {
                        shared: Arc::clone(&selector.shared),
                        key,
                    })
                } else {
                    return Step::Failed;
                }
            }
            Availability::Usable => None,
            _ => return Step::Failed,
        }
    };
    let name_permit = tokio::select! {
        biased;
        permit = Arc::clone(&permits.semaphore).acquire_owned() => match permit {
            Ok(permit) => permit,
            Err(_) => return Step::Halted(Outcome::Closed),
        },
        _ = selector.clock.sleep_until_ms(attempt_deadline) => {
            return Step::Halted(Outcome::Deadline);
        }
        _ = closed.changed() => return Step::Halted(Outcome::Closed),
    };
    let process_permit = tokio::select! {
        biased;
        permit = Arc::clone(&selector.process_permits).acquire_owned() => match permit {
            Ok(permit) => permit,
            Err(_) => return Step::Halted(Outcome::Closed),
        },
        _ = selector.clock.sleep_until_ms(attempt_deadline) => {
            return Step::Halted(Outcome::Deadline);
        }
        _ = closed.changed() => return Step::Halted(Outcome::Closed),
    };
    // Synchronous re-check under the shared mutex after both permits are held
    // and before any network work: a close or a generation bump that landed
    // while this attempt was waiting on permits can no longer admit traffic
    // past this point. The lock is dropped before any await.
    {
        let shared = selector.shared.lock().expect("selector mutex poisoned");
        if shared.closed || shared.generation != generation {
            return Step::Halted(Outcome::Closed);
        }
    }
    let remaining = attempt_deadline.saturating_sub(selector.clock.now_ms());
    let limits = Limits {
        attempt: Duration::from_millis(remaining),
        ..Limits::default()
    };
    let result = tokio::select! {
        biased;
        // Limitation: the synchronous re-check above cannot fully close the
        // post-close-traffic window. `close` can land between that check and
        // the first poll of the `ask` future inside this select, and the
        // future initiates its TCP connection attempt within that first
        // poll — so connection traffic can still occur after the close flag
        // was set (the transport is TCP, so no DNS datagram is involved).
        // A strict guarantee would require holding the shared mutex across
        // the await (forbidden here) or a close-aware gate inside the
        // transport itself; the select below only ensures no *further*
        // polls happen once the close is observed. Not guaranteed free of
        // post-close traffic.
        result = selector.client.ask(endpoint, name, limits) => result,
        _ = selector.clock.sleep_until_ms(attempt_deadline) => Err(WireError::Deadline),
        _ = closed.changed() => return Step::Halted(Outcome::Closed),
    };
    drop(process_permit);
    drop(name_permit);
    let finished = selector.clock.now_ms();
    // The half-open probe slot is held through the health state transition:
    // releasing it first would let a concurrent query take the just-expired
    // slot half-open before the success/failure update.
    match result {
        Ok(set) => {
            let mut addresses = set.addresses;
            addresses.sort_unstable();
            addresses.dedup();
            {
                let mut shared = selector.shared.lock().expect("selector mutex poisoned");
                // A prior-generation success never repopulates health.
                if shared.generation == generation {
                    shared.health.record_success(key, finished);
                }
            }
            drop(probe_guard);
            Step::Witnessed(Witness {
                operator: endpoint.operator,
                provider: endpoint.provider,
                key,
                addresses,
                ttl_secs: set.min_ttl,
            })
        }
        Err(error) => {
            if let Ok(mut shared) = selector.shared.lock() {
                if shared.generation == generation {
                    shared
                        .health
                        .record_failure(key, endpoint.operator, finished, error);
                }
            }
            drop(probe_guard);
            Step::Failed
        }
    }
}
