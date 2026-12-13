//! Shared resolve engine with injected clock/client and bounded single-flight
//! attempts. The first pair runs concurrently; a third may start after a useful
//! witness arrives. No work is spawned; the shared mutex is never held across
//! an await. This module owns construction, registration, close, and per-name
//! budgets; the batch drive loop, flight state machine, and planner live in
//! [`work`], [`flight`], and [`plan`].

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::Poll;
use std::time::Duration;

use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;

use self::flight::Flight;
use super::super::transport::{Limits, WireError, ask_a};
use super::super::wire::AnswerSet;
use super::cache::AnswerCache;
use super::descriptor::{CanonicalName, EndpointDesc, EndpointKey, NameError};
use super::health::{Health, MAX_ENDPOINTS, ProbeToken};
use super::outcome::Outcome;

mod attempt;
mod flight;
mod plan;
mod work;

const ATTEMPT_MS: u64 = 1500;
const BATCH_MS: u64 = 3500;
/// Per-name concurrent attempt permits (the per-name semaphore capacity).
const MAX_NAME_ATTEMPTS: usize = 2;
/// Hard cap of total attempts per name, including the hot-hedged third.
const MAX_TOTAL_NAME_ATTEMPTS: usize = 3;
pub(super) const MAX_PROCESS_ATTEMPTS: usize = 4;
/// Hard cap of queued+in-flight flights for the whole process: one permit is
/// acquired synchronously (never awaited) per new flight and owned by the
/// `Flight` itself, so a cancelled flight releases its permit at drop.
pub(super) const MAX_PROCESS_FLIGHTS: usize = 32;

/// The whole-process budget: one semaphore for concurrent attempt admission,
/// one for concurrently live flights, and the process-wide endpoint health
/// (operator cooldowns and permanent bans), shared by every independently
/// constructed selector through a single `OnceLock`.
#[derive(Clone)]
pub(super) struct ProcessBudget {
    attempts: Arc<Semaphore>,
    flights: Arc<Semaphore>,
    health: Health,
}

impl ProcessBudget {
    pub(super) fn new() -> Self {
        Self {
            attempts: Arc::new(Semaphore::new(MAX_PROCESS_ATTEMPTS)),
            flights: Arc::new(Semaphore::new(MAX_PROCESS_FLIGHTS)),
            // Process-wide health jitter seed; per-selector rotation seeds
            // remain untouched on `Shared`.
            health: Health::new(0),
        }
    }
}

static PROCESS_BUDGET: OnceLock<ProcessBudget> = OnceLock::new();

fn process_budget() -> ProcessBudget {
    PROCESS_BUDGET.get_or_init(ProcessBudget::new).clone()
}

pub(in crate::startup::preflight) trait Clock:
    Send + Sync + 'static
{
    fn now_ms(&self) -> u64;
    fn sleep_until_ms(&self, deadline_ms: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

pub(super) struct SystemClock {
    origin: Instant,
}

/// One monotonic origin per process: `Health` cooldown timestamps are shared
/// through the global `ProcessBudget`, so every production `SystemClock` must
/// measure `now_ms` against the same base or cross-selector comparisons
/// (e.g. `until_ms` deadlines) disagree. Test fake clocks stay injectable and
/// are unaffected.
static CLOCK_ORIGIN: OnceLock<Instant> = OnceLock::new();

impl SystemClock {
    pub(super) fn new() -> Self {
        Self {
            origin: *CLOCK_ORIGIN.get_or_init(Instant::now),
        }
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from((Instant::now() - self.origin).as_millis()).unwrap_or(u64::MAX)
    }

    fn sleep_until_ms(&self, deadline_ms: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        // Safe clipping: an extreme deadline must neither panic on Instant
        // overflow nor spin; fall back to a far but representable deadline.
        let delta = Duration::from_millis(deadline_ms);
        let deadline = self
            .origin
            .checked_add(delta)
            .unwrap_or_else(|| self.origin + Duration::from_secs(3600 * 24 * 365 * 100));
        Box::pin(tokio::time::sleep_until(deadline))
    }
}

pub(in crate::startup::preflight) trait AttemptClient:
    Send + Sync + 'static
{
    fn ask(
        &self,
        endpoint: &EndpointDesc,
        name: &str,
        limits: Limits,
    ) -> Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>>;
}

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

struct Shared {
    closed: bool,
    rotation: u64,
    seed: u64,
    cache: AnswerCache,
    health: Health,
    flights: std::collections::HashMap<String, Weak<Flight>>,
    name_permits: std::collections::HashMap<String, Weak<NamePermit>>,
}

pub(super) struct NamePermit {
    semaphore: Arc<Semaphore>,
    name: String,
    self_weak: Weak<NamePermit>,
    shared: Weak<Mutex<Shared>>,
}

impl NamePermit {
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
        if let Some(shared) = self.shared.upgrade()
            && let Ok(mut shared) = shared.lock()
        {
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

#[derive(Clone)]
pub(in crate::startup::preflight) struct Selector {
    shared: Arc<Mutex<Shared>>,
    endpoints: Arc<Vec<EndpointDesc>>,
    endpoints_valid: bool,
    budget: ProcessBudget,
    closed: watch::Sender<bool>,
    clock: Arc<dyn Clock>,
    client: Arc<dyn AttemptClient>,
}

struct ProbeGuard {
    shared: Arc<Mutex<Shared>>,
    key: EndpointKey,
    token: ProbeToken,
}

impl Drop for ProbeGuard {
    fn drop(&mut self) {
        // Cancellation path: release the half-open reservation with no
        // failure recorded.
        if let Ok(shared) = self.shared.lock() {
            shared.health.end_probe(self.key, self.token);
        }
    }
}

pub(in crate::startup::preflight) struct ResolveFuture {
    inner: Pin<Box<dyn Future<Output = Outcome> + Send>>,
}

impl Future for ResolveFuture {
    type Output = Outcome;

    fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Outcome> {
        self.inner.as_mut().poll(cx)
    }
}

impl Selector {
    /// The production constructor: the whole-process budget (attempt and
    /// flight semaphores plus endpoint health) is shared by every
    /// independently constructed selector via one `OnceLock`.
    pub(super) fn new(endpoints: Vec<EndpointDesc>, seed: u64) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let client: Arc<dyn AttemptClient> = Arc::new(RealAttempts);
        Self::assemble(endpoints, seed, clock, client, process_budget())
    }

    #[cfg(test)]
    pub(in crate::startup::preflight) fn with_parts(
        endpoints: Vec<EndpointDesc>,
        seed: u64,
        clock: Arc<dyn Clock>,
        client: Arc<dyn AttemptClient>,
    ) -> Self {
        // Test constructors isolate their own process budget.
        Self::assemble(endpoints, seed, clock, client, ProcessBudget::new())
    }

    /// Test constructor with an explicit (possibly shared) process budget
    /// carrying both the attempt and the flight semaphores.
    #[cfg(test)]
    pub(super) fn with_parts_and_process_budget(
        endpoints: Vec<EndpointDesc>,
        seed: u64,
        clock: Arc<dyn Clock>,
        client: Arc<dyn AttemptClient>,
        budget: ProcessBudget,
    ) -> Self {
        Self::assemble(endpoints, seed, clock, client, budget)
    }

    /// Synchronous assembly shared by every constructor. An oversized
    /// endpoint catalog (more than `health::MAX_ENDPOINTS`) is fail-closed:
    /// the selector is built, marked invalid, and pre-closed so it can never
    /// carry traffic.
    fn assemble(
        endpoints: Vec<EndpointDesc>,
        seed: u64,
        clock: Arc<dyn Clock>,
        client: Arc<dyn AttemptClient>,
        budget: ProcessBudget,
    ) -> Self {
        let endpoints_valid = endpoints.len() <= MAX_ENDPOINTS;
        let (closed, _) = watch::channel(false);
        if !endpoints_valid {
            closed.send_replace(true);
        }
        Self {
            shared: Arc::new(Mutex::new(Shared {
                closed: false,
                rotation: 0,
                seed,
                cache: AnswerCache::new(),
                health: budget.health.clone(),
                flights: std::collections::HashMap::new(),
                name_permits: std::collections::HashMap::new(),
            })),
            endpoints: Arc::new(endpoints),
            endpoints_valid,
            budget,
            closed,
            clock,
            client,
        }
    }

    /// Set the sticky close flag under the shared lock, RELEASE the lock,
    /// and only then broadcast on the watch channel (parent decision f):
    /// no notification is ever sent while a selector mutex is held.
    pub(super) fn close(&self) {
        {
            let mut shared = self.shared.lock().expect("selector mutex poisoned");
            shared.closed = true;
        };
        self.closed.send_replace(true);
    }

    /// Reset the per-selector cache, flight registry, and network generation.
    /// The cleared health state is PROCESS-WIDE (shared by every selector of
    /// the same `ProcessBudget`, like the budget's semaphores): a generation
    /// bump is a process-level network change, so stale cooldowns are dropped
    /// for all such selectors while lifetime bans are preserved. The
    /// generation IS the process health epoch: `clear` advances it under the
    /// health mutex, so every pre-reset flight of the budget fails the epoch
    /// gate at admission, recording, and publication. No selector-local
    /// counter exists; the advance never wraps (at `u64::MAX` the epoch
    /// closes permanently — see `HealthState::clear`).
    pub(super) fn reset_generation(&self) {
        if let Ok(mut shared) = self.shared.lock() {
            shared.cache.clear();
            shared.health.clear();
            shared.flights.clear();
        }
    }

    /// Canonical input is validated BEFORE any registration, cache, health,
    /// or traffic: an invalid name returns the redacted `Outcome::InvalidName`
    /// with zero side effects. Everything downstream keys on
    /// `canonical.as_str()`.
    pub(in crate::startup::preflight) fn resolve(
        &self,
        name: String,
        absolute_deadline_ms: Option<u64>,
    ) -> ResolveFuture {
        let selector = self.clone();
        ResolveFuture {
            inner: Box::pin(async move {
                let canonical = match CanonicalName::parse(&name) {
                    Ok(canonical) => canonical,
                    Err(NameError) => return Outcome::InvalidName,
                };
                if !selector.endpoints_valid {
                    return Outcome::NoEligibleOperators;
                }
                if absolute_deadline_ms.is_some_and(|deadline| selector.clock.now_ms() >= deadline)
                {
                    return work::timeout_outcome(&selector);
                }
                match selector.register(canonical.as_str()) {
                    Registration::Closed => Outcome::Closed,
                    Registration::Waiter { flight } => {
                        let subscriber = match flight.subscribe() {
                            Ok(subscriber) => subscriber,
                            Err(outcome) => return outcome,
                        };
                        work::wait_for_flight(&selector, subscriber, absolute_deadline_ms).await
                    }
                    Registration::Leader {
                        flight,
                        permits,
                        generation,
                    } => {
                        let closed = selector.closed.subscribe();
                        flight.insert(Box::pin(work::drive(
                            selector.clone(),
                            canonical,
                            permits,
                            closed,
                            generation,
                        )));
                        let subscriber = match flight.subscribe() {
                            Ok(subscriber) => subscriber,
                            Err(outcome) => return outcome,
                        };
                        work::wait_for_flight(&selector, subscriber, absolute_deadline_ms).await
                    }
                    Registration::Overloaded => Outcome::Overloaded,
                }
            }),
        }
    }

    /// Register (or join) the single flight for `name`; the process health
    /// epoch is read exactly once inside the registration critical section
    /// (through the shared `Health` handle, so the epoch pinned here is the
    /// one every selector of the budget validates against).
    fn register(&self, name: &str) -> Registration {
        let mut shared = self.shared.lock().expect("selector mutex poisoned");
        if shared.closed {
            return Registration::Closed;
        }
        if let Some(existing) = shared.flights.get(name) {
            if let Some(flight) = existing.upgrade() {
                // Never join a flight pinned to a stale epoch: a peer reset
                // advanced the epoch, so the pre-reset flight can only ever
                // publish `Closed`. The revalidation runs INSIDE one
                // `Health::if_epoch` critical section over a cloned handle:
                // comparing against a separately-read `generation()` would
                // let a reset linearize between comparison and return,
                // parking a fresh resolve on an already-stale flight.
                // Residual race: a reset landing strictly AFTER this decision
                // still hands back a pre-reset waiter — unavoidable
                // linearization — but that flight's publication gate and the
                // drive's epoch checks close it, so the waiter sees `Closed`.
                let health = shared.health.clone();
                if health.if_epoch(flight.generation, |_state| ()).is_none() {
                    // Removing the registry's Weak entry is safe under the
                    // lock: a Weak drop can never release the last strong
                    // `Arc`. The strong clone held by `flight` is dropped
                    // only AFTER the shared guard is released below — if it
                    // were the flight's last strong reference, `Flight::drop`
                    // would re-lock this same mutex re-entrantly.
                    shared.flights.remove(name);
                    drop(shared);
                    drop(flight);
                    return Registration::Closed;
                }
                return Registration::Waiter { flight };
            }
            shared.flights.remove(name);
        }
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
        // No wholesale registry sweep here: any stale entries are removed
        // per-name above (line where a dead weak ref is found), and
        // `Flight::drop` retires its own entry when the last strong ref
        // dies. A `retain` that calls `upgrade()` under the shared-lock
        // guard can momentarily create the *only* strong `Arc<Flight>` for
        // a dying flight and then drop it while we still hold the mutex,
        // invoking `Flight::drop` -> re-lock -> self-deadlock.
        // One flight permit per new flight, acquired synchronously — no wait
        // queue — and owned by the `Flight`, so drop releases it.
        let Ok(flight_permit) = self.budget.flights.clone().try_acquire_owned() else {
            // Release the shared guard BEFORE dropping `permits`:
            // NamePermit::drop re-locks the same mutex and would
            // self-deadlock while the guard is held. No manual removal:
            // `permits` may be a clone of a still-live old-flight permit,
            // and only `NamePermit::drop` (last strong owner) may retire
            // the registry entry.
            drop(shared);
            drop(permits);
            return Registration::Overloaded;
        };
        let generation = shared.health.generation();
        let flight = Flight::new(
            Arc::downgrade(&self.shared),
            name.to_owned(),
            generation,
            Arc::clone(&permits),
            Some(flight_permit),
            Arc::clone(&self.clock),
        );
        shared
            .flights
            .insert(name.to_owned(), Arc::downgrade(&flight));
        Registration::Leader {
            flight,
            permits,
            generation,
        }
    }
}

enum Registration {
    Leader {
        flight: Arc<Flight>,
        permits: Arc<NamePermit>,
        generation: u64,
    },
    Waiter {
        flight: Arc<Flight>,
    },
    Closed,
    /// The process-wide flight bound rejected the new flight.
    Overloaded,
}

#[cfg(test)]
mod gated_first_poll_tests {
    use super::super::descriptor::{EndpointKind, OperatorId, ProviderId};
    use super::plan::Step;
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct GateClock;
    impl Clock for GateClock {
        fn now_ms(&self) -> u64 {
            0
        }
        fn sleep_until_ms(
            &self,
            _deadline_ms: u64,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(std::future::pending())
        }
    }

    /// Counts every `ask` construction AND every poll of the constructed
    /// client future. The FIRST poll of a constructed future performs a
    /// synchronous rendezvous with the test: it announces entry over a
    /// zero-capacity channel, then blocks until the test's closer thread
    /// releases it. This lets an external thread observe, while the client
    /// poll is in flight inside the gate's critical section, that the
    /// `Shared` mutex is held — the property ONLY the first-and-every-poll
    /// mutex gate provides (a bare `biased` watch branch would leave the
    /// mutex free and let `close()` complete during the poll).
    /// `ask(&self)` receives `&CountingClient` (not `&Arc<CountingClient>`),
    /// so the shared state lives behind an `Arc` FIELD; `ask` clones that
    /// field into each constructed future. `CountingClient` itself is still
    /// handed to the selector as `Arc<CountingClient>`; the counters/channels
    /// are `Send + Sync` (`AtomicUsize`, `Mutex`, `SyncSender`).
    struct CountingClient {
        inner: Arc<CountingInner>,
    }

    struct CountingInner {
        constructions: AtomicUsize,
        polls: AtomicUsize,
        entered_tx: std::sync::mpsc::SyncSender<()>,
        release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    struct CountingAsk {
        inner: Arc<CountingInner>,
    }

    impl Future for CountingAsk {
        type Output = Result<AnswerSet, WireError>;

        fn poll(self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
            let inner = &self.inner;
            inner.polls.fetch_add(1, Ordering::SeqCst);
            // First poll only: rendezvous with the closer thread, then stay
            // pending until released. Every later poll is pure Pending. The
            // release wait is time-bounded: a closer thread that died (or
            // never ran) fails this poll instead of parking the whole test
            // binary inside the gate forever.
            if let Some(release) = inner
                .release_rx
                .lock()
                .expect("release channel lock poisoned")
                .take()
            {
                inner
                    .entered_tx
                    .send(())
                    .expect("closer thread waits for poll entry");
                release
                    .recv_timeout(Duration::from_secs(30))
                    .expect("closer thread releases the in-gate poll in time");
            }
            Poll::Pending
        }
    }

    impl AttemptClient for CountingClient {
        fn ask(
            &self,
            _endpoint: &EndpointDesc,
            _name: &str,
            _limits: Limits,
        ) -> Pin<Box<dyn Future<Output = Result<AnswerSet, WireError>> + Send>> {
            self.inner.constructions.fetch_add(1, Ordering::SeqCst);
            Box::pin(CountingAsk {
                inner: Arc::clone(&self.inner),
            })
        }
    }

    fn poll_once<'a>(fut: &mut Pin<Box<impl Future<Output = Step> + 'a>>) -> Option<Step> {
        match fut
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            Poll::Ready(step) => Some(step),
            Poll::Pending => None,
        }
    }

    /// Deterministic, executor-free, and gate-DISTINGUISHING:
    ///
    /// 1. The first `run_attempt` poll enters the gate's critical section,
    ///    constructs exactly one ask, and blocks inside the client's first
    ///    `Future::poll` while still holding the `Shared` mutex.
    /// 2. A closer `std::thread` (the runtime thread is intentionally blocked
    ///    inside the poll) first `try_lock`s the `Shared` mutex: with the
    ///    mutex gate this is `WouldBlock`; if the gate is removed the mutex
    ///    is free and the assertion fails. It then releases the poll and
    ///    calls `close()`, which can only acquire the mutex AFTER the gate
    ///    drops it — i.e. after the client poll has finished. Close is thus
    ///    linearized against an in-flight client poll, never after a
    ///    post-close poll.
    /// 3. The resumed attempt poll returns `Closed` and NEITHER counter
    ///    moves: the client was constructed and polled exactly once, and no
    ///    poll happens after close.
    ///
    /// The biased watch branch alone cannot provide step 2: without the
    /// gate, `close()` completes while the client poll is mid-flight, and
    /// only the `try_lock` observation catches that. (Whether the final
    /// `Closed` comes from the gate recheck or the watch branch is, by
    /// design, NOT asserted — that is cancellation-surface, not gating.)
    // Hang guard: the whole body is bounded at 30s (the inner thread waits
    // are already `recv_timeout`, but a stuck gate poll would otherwise hang
    // the runtime forever).
    #[tokio::test]
    async fn close_after_network_poll_prevents_later_client_poll() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(0);
            let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(0);
            let client = Arc::new(CountingClient {
                inner: Arc::new(CountingInner {
                    constructions: AtomicUsize::new(0),
                    polls: AtomicUsize::new(0),
                    entered_tx,
                    release_rx: Mutex::new(Some(release_rx)),
                }),
            });
            let selector = Selector::with_parts(
                vec![EndpointDesc {
                    provider: ProviderId(1),
                    operator: OperatorId(1),
                    tls_name: "p1.example.test".to_owned(),
                    ip: std::net::Ipv4Addr::new(10, 0, 0, 1),
                    port: 853,
                    kind: EndpointKind::Dot,
                    region: None,
                }],
                0,
                Arc::new(GateClock),
                client.clone(),
            );
            let permits =
                NamePermit::new("close.test".to_owned(), Arc::downgrade(&selector.shared));
            let mut attempt = Box::pin(attempt::run_attempt(
                &selector,
                "close.test",
                &selector.endpoints[0],
                10_000,
                &permits,
                selector.closed.subscribe(),
                selector.budget.health.generation(),
            ));
            // The closer thread waits for the client poll to announce entry (it
            // is then inside the gate's critical section on THIS thread), checks
            // that the `Shared` mutex is held, releases the poll, and only then
            // closes. `try_lock` failing to fail is the gate-removal detector.
            let closer_selector = selector.clone();
            let closer = std::thread::spawn(move || {
                // Both waits are bounded: if the client poll never announces
                // entry (a regression that halts the attempt before any ask is
                // polled) or the client vanished before the release, this
                // thread returns an error instead of blocking forever, so the
                // `join` below always completes and never leaks a parked thread
                // when an assertion elsewhere fails.
                entered_rx
                    .recv_timeout(Duration::from_secs(30))
                    .map_err(|_| "client poll never entered the gate in time".to_owned())?;
                let gate_holds_mutex = matches!(
                    closer_selector.shared.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                );
                release_tx
                    .send(())
                    .map_err(|_| "client poll no longer waits for release".to_owned())?;
                closer_selector.close();
                if gate_holds_mutex {
                    Ok(())
                } else {
                    Err("Shared mutex was free during an in-flight client poll: \
                     the first-and-every-poll mutex gate is missing"
                        .to_owned())
                }
            });
            // (a) The first outer attempt poll blocks inside the client's first
            // poll (rendezvous above), then returns Pending: the client was
            // constructed and polled exactly once.
            assert!(poll_once(&mut attempt).is_none());
            assert_eq!(client.inner.constructions.load(Ordering::SeqCst), 1);
            assert_eq!(client.inner.polls.load(Ordering::SeqCst), 1);
            // (b)/(c) close() was linearized strictly after the in-gate poll.
            closer
                .join()
                .expect("closer thread panicked")
                .expect("mutex gate must hold the Shared lock across the client poll");
            // The next attempt poll halts Closed and neither counter moves:
            // no construction or poll of the network branch after close.
            let step = poll_once(&mut attempt).expect("attempt halts after close");
            assert!(matches!(step, Step::Halted(Outcome::Closed)));
            assert_eq!(client.inner.constructions.load(Ordering::SeqCst), 1);
            assert_eq!(client.inner.polls.load(Ordering::SeqCst), 1);
        })
        .await
        .expect("test timed out after 30s");
    }
}
