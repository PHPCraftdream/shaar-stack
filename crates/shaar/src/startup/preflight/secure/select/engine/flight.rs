//! The true single-flight core: one shared in-flight resolve future, held
//! strongly by every caller and weakly by the selector registry.
//!
//! Concurrent equal-name callers all poll the SAME drive future through one
//! [`Flight`]: a caller that is dropped — including whichever caller first
//! registered or polled — leaves that future alive for the surviving
//! callers, which continue the same pair/attempt futures and receive one
//! result without re-running any attempt. When the last caller drops, the
//! `Flight` — and with it the drive future and its in-flight attempts — is
//! dropped: the work is cancelled, no detached task exists, and no late
//! result can arrive. Completion publishes once under the shared selector
//! mutex, atomically with close and the network generation, and wakes every
//! registered caller waker. Nothing is ever spawned.
//!
//! Subscribers: callers join a flight through [`Flight::subscribe`], which
//! is bounded by [`MAX_FLIGHT_SUBSCRIBERS`] and yields a [`FlightSubscriber`]
//! future that owns an `Arc<Flight>` and a subscriber id. Dropping the
//! subscriber deregisters its waker and frees its slot — including when the
//! caller's own future is dropped — so the bound tracks live subscriptions.
//! A drive future that PANICS mid-poll is caught, dropped, and terminalized:
//! a fixed terminal outcome is gated and published atomically, no panic
//! payload is ever formatted or logged, and every waiter receives it.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker};

use tokio::sync::OwnedSemaphorePermit;

use super::super::cache::MAX_STALE_MS;
use super::super::outcome::Outcome;
use super::Clock;
use super::NamePermit;
use super::Shared;

/// Hard bound of concurrent subscribers of one flight. Subscribing beyond it
/// fails fast with `Outcome::Overloaded`; the count tracks live subscribers
/// because every subscriber deregisters on drop.
const MAX_FLIGHT_SUBSCRIBERS: usize = 32;

/// The single in-flight resolve future shared by every caller of one name.
type Drive = Pin<Box<dyn Future<Output = Outcome> + Send>>;

/// One parked caller's registration: its subscriber id (0 for the test-only
/// anonymous registration path) and its current waker.
struct Waiter {
    id: u64,
    waker: Waker,
}

struct FlightState {
    /// The one drive future; taken out only while one caller polls it, so
    /// concurrent polls serialize and exactly one caller observes completion.
    fut: Option<Drive>,
    /// The one published outcome, claimed exactly once by the caller whose
    /// poll observed the drive future complete.
    done: Option<Outcome>,
    /// Every registered caller's waker, keyed by subscriber id; the drive
    /// future's wake reaches all of them, so a dropped poller never silences
    /// the surviving callers.
    waiters: Vec<Waiter>,
    /// Live subscriber count; every `FlightSubscriber` holds one slot from
    /// `subscribe` until its drop deregisters it.
    subscribers: usize,
    /// Next subscriber id (ids start at 1; 0 is the anonymous test path).
    next_id: u64,
    /// True while some caller holds the drive future out of the state and is
    /// polling it outside every lock.
    polling: bool,
    /// A fanout wake arrived while the future was taken; after the poller
    /// restores the future and releases the mutex it must re-wake every
    /// registered waiter, otherwise that wake is lost and waiters hang.
    wake_pending: bool,
}

/// One in-flight resolve of one name: the shared drive future plus the
/// caller wakers. Callers hold `Arc<Flight>` strongly (via their subscriber);
/// the selector registry holds only a weak entry, so the registry never keeps
/// cancelled work alive.
pub(super) struct Flight {
    state: Mutex<FlightState>,
    name: String,
    /// The generation pinned at registration; publication is gated on it.
    /// Read by `register` so a same-name resolve never joins a pre-reset
    /// (stale-epoch) flight.
    pub(super) generation: u64,
    self_weak: Weak<Flight>,
    /// Weak on purpose: the flight must not resurrect the selector state.
    shared: Weak<Mutex<Shared>>,
    /// The name's attempt budget, held strongly so the budget — and with it
    /// the shared per-name semaphore — survives exactly as long as any
    /// flight of this name does, including across a generation reset.
    permits: Arc<NamePermit>,
    /// The process-wide flight permit, owned here: drop releases it. `None`
    /// only for the hand-built test flights, which bypass the selector.
    flight_permit: Option<OwnedSemaphorePermit>,
    /// The injected clock, used ONLY by the publication gate to compute the
    /// pending stale candidate's age while the shared lock is held.
    clock: Arc<dyn Clock>,
}

impl Flight {
    /// A fresh flight for `name`, registered in the caller's generation.
    pub(super) fn new(
        shared: Weak<Mutex<Shared>>,
        name: String,
        generation: u64,
        permits: Arc<NamePermit>,
        flight_permit: Option<OwnedSemaphorePermit>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|self_weak| Self {
            state: Mutex::new(FlightState {
                fut: None,
                done: None,
                waiters: Vec::new(),
                subscribers: 0,
                next_id: 1,
                polling: false,
                wake_pending: false,
            }),
            name,
            generation,
            self_weak: self_weak.clone(),
            shared,
            permits,
            flight_permit,
            clock,
        })
    }

    /// Join this flight as a bounded subscriber. Fails fast with
    /// `Outcome::Overloaded` when [`MAX_FLIGHT_SUBSCRIBERS`] live
    /// subscriptions exist; dropping the returned subscriber frees the slot.
    pub(super) fn subscribe(self: &Arc<Self>) -> Result<FlightSubscriber, Outcome> {
        let id = {
            let mut state = self.state.lock().expect("flight mutex poisoned");
            if state.subscribers >= MAX_FLIGHT_SUBSCRIBERS {
                return Err(Outcome::Overloaded);
            }
            state.subscribers += 1;
            // Ids must never collide with the anonymous test id 0 and must
            // never collide with a live subscriber: saturating advance, and
            // at exhaustion the flight is declared overloaded even though a
            // slot is free — id reuse is never allowed while waiters live.
            let id = state.next_id;
            if id == u64::MAX {
                state.subscribers = state.subscribers.saturating_sub(1);
                return Err(Outcome::Overloaded);
            }
            state.next_id = id.saturating_add(1).max(1);
            id
        };
        Ok(FlightSubscriber {
            flight: Arc::clone(self),
            id,
        })
    }

    /// Install the one drive future; done synchronously at the leader's
    /// first poll, before any await, so no other caller can poll a flight
    /// that has no future yet.
    ///
    /// Registration-to-install race: `register()` publishes the flight into
    /// `Shared.flights` before this runs, so a waiter may already be parked
    /// on an empty `fut`. After installing, drain and wake those waiters —
    /// outside the lock, so no waker is called under any lock.
    pub(super) fn insert(&self, fut: Drive) {
        let waiters = {
            let mut state = self.state.lock().expect("flight mutex poisoned");
            state.fut = Some(fut);
            std::mem::take(&mut state.waiters)
        };
        for waiter in waiters {
            waiter.waker.wake();
        }
    }

    /// Poll the shared drive future on behalf of one caller.
    ///
    /// Lock discipline:
    /// - The caller's waker is registered under the flight-state lock BEFORE
    ///   any inner poll, so a synchronous `wake_by_ref` during the poll can
    ///   never observe an empty waiter list (no lost wake).
    /// - The drive future is polled with NO flight or shared lock held; the
    ///   fanout waker may therefore lock the flight state synchronously
    ///   during the poll without deadlocking.
    /// - Completion takes the shared mutex FIRST and then the flight-state
    ///   mutex (never the reverse), so `close`/`reset_generation` — which
    ///   lock the shared mutex only — cannot linearize between the outcome
    ///   gate and recording it as done/published. No path acquires
    ///   flight-state before shared (`FlightWake` takes flight-state only;
    ///   `Drop for Flight` takes shared only), so no deadlock is possible.
    /// - No waker is ever woken while any lock is held.
    ///
    /// Panic safety: the inner poll runs inside `catch_unwind`; a panicking
    /// drive future is dropped by the unwind and the flight is terminalized
    /// with a fixed outcome — never left pending.
    fn poll_for(&self, id: u64, cx: &mut Context<'_>) -> Poll<Outcome> {
        // Phase 1: under the flight-state lock — early-out, register the
        // caller's waker, then take the drive future if it is present.
        let mut state = self.state.lock().expect("flight mutex poisoned");
        if let Some(done) = state.done {
            return Poll::Ready(done);
        }
        // A displaced waker is dropped only after the guard: its destructor may drop
        // another subscriber that locks this same flight.
        let displaced = Self::register_waiter(&mut state, id, cx.waker());
        let Some(mut fut) = state.fut.take() else {
            // Another caller on another thread is mid-poll: the waker is
            // already parked above; the drive future's wake reaches this
            // caller (or, if that wake landed while the future was taken,
            // the poller re-wakes everyone on restore), and every parked
            // caller observes the same result.
            drop(state);
            drop(displaced);
            return Poll::Pending;
        };
        state.polling = true;
        drop(state);
        drop(displaced);

        // Phase 2: poll the inner future outside all flight/shared locks,
        // with the fanout waker so registration survives any caller drop.
        let fanout = Arc::new(FlightWake {
            flight: self.self_weak.clone(),
        });
        // Bind the waker before borrowing it: `Context::from_waker(&Waker::from(fanout))`
        // would borrow a temporary dropped at the end of the statement.
        let fanout_waker = Waker::from(fanout);
        let mut inner = Context::from_waker(&fanout_waker);
        let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            fut.as_mut().poll(&mut inner)
        }));
        match polled {
            Ok(Poll::Pending) => {
                // Phase 3a: re-lock. A fanout wake during the poll may have
                // drained (and woken) the waiters, including this caller; a
                // concurrent completion may have recorded `done`. If done,
                // hand back the published outcome; otherwise restore the
                // future and make sure the caller's waker is registered
                // again before reporting Pending. If a fanout wake arrived
                // while the future was taken (`wake_pending`), it was NOT
                // delivered to the parked waiters — including possibly new
                // ones registered mid-poll — so after restoring the future
                // and releasing the mutex, re-wake every registered waiter.
                let (waiters, displaced) = {
                    let mut state = self.state.lock().expect("flight mutex poisoned");
                    if let Some(done) = state.done {
                        state.polling = false;
                        state.wake_pending = false;
                        drop(state);
                        drop(fut);
                        return Poll::Ready(done);
                    }
                    state.fut = Some(fut);
                    state.polling = false;
                    let displaced = Self::register_waiter(&mut state, id, cx.waker());
                    let wake_pending = std::mem::take(&mut state.wake_pending);
                    if wake_pending {
                        (std::mem::take(&mut state.waiters), displaced)
                    } else {
                        (Vec::new(), displaced)
                    }
                };
                drop(displaced);
                for waiter in waiters {
                    waiter.waker.wake();
                }
                Poll::Pending
            }
            Ok(Poll::Ready(outcome)) => self.publish(outcome),
            Err(_panic) => {
                // The drive future panicked; the unwind already dropped it
                // (it was borrowed by the caught closure). The payload is
                // deliberately discarded — never formatted, logged, or
                // resumed. Terminalize with a fixed outcome through the same
                // gated publish path as an ordinary completion: close and
                // generation are checked atomically, done becomes sticky,
                // the registry entry is retired, and every waiter is woken
                // outside the locks.
                drop(fut);
                self.publish(Outcome::NoQuorum)
            }
        }
    }

    /// Publish one final outcome: gate it atomically against close and the
    /// network generation, retire the registry entry, record `done` sticky,
    /// and wake every waiter — outside all locks.
    fn publish(&self, outcome: Outcome) -> Poll<Outcome> {
        match self.shared.upgrade() {
            Some(shared) => {
                let Ok(mut shared) = shared.lock() else {
                    // Poisoned selector mutex: nothing to gate
                    // against; record with the flight-state lock.
                    let state = self.state.lock().expect("flight mutex poisoned");
                    return Poll::Ready(
                        self.finish_done(state, outcome.without_pending_stale()),
                    );
                };
                let mut state = self.state.lock().expect("flight mutex poisoned");
                if let Some(done) = state.done {
                    return Poll::Ready(done);
                }
                // Shared then flight state, BOTH held across the gate; the
                // epoch check and the `done` transition are additionally
                // atomic under the health mutex inside `gate`. Both locks
                // are released before waking.
                let published = Self::gate(&mut shared, self, outcome, &mut state);
                state.fut = None;
                state.polling = false;
                state.wake_pending = false;
                let waiters = std::mem::take(&mut state.waiters);
                drop(state);
                drop(shared);
                for waiter in waiters {
                    waiter.waker.wake();
                }
                Poll::Ready(published)
            }
            // The selector is gone: record the raw outcome with the
            // flight-state lock only; there is nothing left to gate.
            None => {
                let state = self.state.lock().expect("flight mutex poisoned");
                if let Some(done) = state.done {
                    return Poll::Ready(done);
                }
                Poll::Ready(self.finish_done(state, outcome.without_pending_stale()))
            }
        }
    }

    /// Record done exactly once and return the published value. Caller
    /// holds the flight-state lock.
    fn record_done(state: &mut FlightState, outcome: Outcome) -> Outcome {
        match state.done {
            Some(done) => done,
            None => {
                state.done = Some(outcome);
                outcome
            }
        }
    }

    /// Record done, drop the drive future and the waiter list, RELEASE the
    /// flight-state lock, and only then wake every waiter — no waker is woken
    /// under any lock. Takes the guard by value so the release is real; the
    /// drive future itself (the poller's `fut` local) drops after this
    /// returns, still cancelling the in-flight attempts. Only for the
    /// no-selector path: nothing else is locked here.
    fn finish_done(
        &self,
        state: std::sync::MutexGuard<'_, FlightState>,
        published: Outcome,
    ) -> Outcome {
        let mut state = state;
        let outcome = Self::record_done(&mut state, published);
        state.fut = None;
        state.polling = false;
        state.wake_pending = false;
        let waiters = std::mem::take(&mut state.waiters);
        drop(state);
        for waiter in waiters {
            waiter.waker.wake();
        }
        outcome
    }

    /// Register `waker` under `id`: update the existing entry when the waker
    /// changed (not `will_wake`), otherwise push a new one. Caller holds the
    /// flight-state lock and drops the returned displaced waker only after
    /// releasing it (a waker destructor may re-enter this flight).
    fn register_waiter(state: &mut FlightState, id: u64, waker: &Waker) -> Option<Waker> {
        if let Some(existing) = state.waiters.iter_mut().find(|w| w.id == id) {
            if !existing.waker.will_wake(waker) {
                return Some(std::mem::replace(&mut existing.waker, waker.clone()));
            }
            return None;
        }
        state.waiters.push(Waiter {
            id,
            waker: waker.clone(),
        });
        None
    }

    /// Gate one outcome and publish it atomically with respect to close and
    /// generation reset, then retire the registry entry and the per-name
    /// permits under the same critical section. A close or a generation bump
    /// landing after the attempts returned still yields `Closed`, never a
    /// late `Verified`. A private pending stale candidate is resolved HERE,
    /// under the already-held shared selector lock, so its age cutoff is
    /// atomic with close and generation gating too. Must be called with the
    /// shared mutex AND the flight-state mutex already held (lock order:
    /// shared, then flight state), so it cannot linearize inside
    /// `close`/`reset_generation`.
    ///
    /// The epoch gate and the sticky `done` transition share ONE health
    /// critical section via `Health::if_epoch`: a peer selector's reset —
    /// which takes its own selector mutex and then the same health mutex —
    /// can no longer linearize between the epoch check and the publication,
    /// so a pre-reset outcome can never be recorded as done in the new
    /// epoch. The health lock is never held across an await here, and the
    /// health mutex is never acquired before a selector mutex anywhere, so
    /// no lock cycle exists.
    fn gate(
        shared: &mut Shared,
        flight: &Flight,
        outcome: Outcome,
        state: &mut FlightState,
    ) -> Outcome {
        // Shutdown cancels with no late result: if close or a generation bump
        // has linearized before publication, EVERY outcome — not just a
        // `Verified` — is `Closed`. Recording or publishing a stale
        // `NoQuorum`/`Deadline`/`NoEligibleOperators` from a pre-close attempt
        // would leak pre-shutdown state into the new generation.
        // The epoch gate is the PROCESS-WIDE health generation: a reset on
        // any selector sharing the budget (which advances the epoch through
        // `HealthState::clear`) closes publication for every other
        // selector's pre-reset flights too. An exhausted epoch never
        // re-matches.
        let published = match shared.health.if_epoch(flight.generation, |_health| {
            let gated = if shared.closed {
                Outcome::Closed
            } else {
                Self::resolve_pending_stale(shared, flight, outcome)
            };
            Self::record_done(state, gated)
        }) {
            Some(published) => published,
            // Stale epoch: record the `Closed` outcome INSIDE the same
            // health critical section discipline (the lock has been
            // released by `if_epoch` returning `None`, but the recording
            // still happens exactly once, before any retirement below).
            None => Self::record_done(state, Outcome::Closed),
        };
        let ours = shared
            .flights
            .get(&flight.name)
            .is_some_and(|entry| Weak::ptr_eq(entry, &flight.self_weak));
        if ours {
            // The permit budget is NOT removed here: the flight still holds
            // it (and it must stay shared with any successor flight of the
            // same name until this flight is gone); `NamePermit::drop`
            // retires the weak entry at the final drop.
            shared.flights.remove(&flight.name);
        }
        published
    }

    /// Resolve a private pending stale candidate at publication time, with
    /// the selector shared lock already held: the candidate is served as the
    /// final `StaleIfError { address, age_secs, cause }` only when the cached
    /// entry still matches the captured snapshot AND its age — measured by
    /// the flight's clock against the ORIGINAL agreement time — is within
    /// `MAX_STALE_MS` (exactly 30 days is allowed). Otherwise the ORIGINAL
    /// refresh failure is published and the cache entry is retained. Every
    /// other outcome passes through untouched.
    fn resolve_pending_stale(shared: &Shared, flight: &Flight, outcome: Outcome) -> Outcome {
        let Outcome::PendingStale {
            address,
            agreed_at_ms,
            cause,
        } = outcome
        else {
            return outcome;
        };
        let failure = outcome.without_pending_stale();
        if !shared
            .cache
            .matches_snapshot(&flight.name, address, agreed_at_ms)
        {
            return failure;
        }
        let age_ms = flight.clock.now_ms().saturating_sub(agreed_at_ms);
        if age_ms > MAX_STALE_MS {
            return failure;
        }
        Outcome::stale_if_error(address, age_ms / 1_000, cause)
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        // The last caller dropped: the drive future inside `state` drops with
        // this flight, cancelling every in-flight attempt, and the owned
        // process flight permit is released. Retire the stale registry entry
        // so a fresh same-name resolve starts a new flight instead of finding
        // a dead one. The guard is released before the struct fields drop, so
        // `NamePermit::drop` never locks the shared mutex re-entrantly.
        if let Some(shared) = self.shared.upgrade()
            && let Ok(mut shared) = shared.lock()
        {
            let ours = shared
                .flights
                .get(&self.name)
                .is_some_and(|entry| Weak::ptr_eq(entry, &self.self_weak));
            if ours {
                shared.flights.remove(&self.name);
            }
        }
    }
}

/// A bounded subscription to one flight: owns an `Arc<Flight>` and a unique
/// subscriber id, polls the shared drive state, and deregisters its waker and
/// slot on drop — including when the caller's enclosing future is dropped.
pub(super) struct FlightSubscriber {
    flight: Arc<Flight>,
    id: u64,
}

impl Future for FlightSubscriber {
    type Output = Outcome;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Outcome> {
        // No interior pin projection is needed: the type is structurally
        // `Unpin` (Arc + u64), so `self.get_mut`-free field access is sound.
        self.flight.poll_for(self.id, cx)
    }
}

impl Drop for FlightSubscriber {
    fn drop(&mut self) {
        // The removed waker is dropped after the guard: its destructor may drop another
        // subscriber of this flight, which locks the same mutex.
        let removed = {
            let mut state = self.flight.state.lock().expect("flight mutex poisoned");
            let index = state.waiters.iter().position(|waiter| waiter.id == self.id);
            state.subscribers = state.subscribers.saturating_sub(1);
            // No wake is needed: removing a registration never loses a wake.
            index.map(|index| state.waiters.swap_remove(index))
        };
        drop(removed);
    }
}

/// The drive future's waker: wakes every registered caller, so work continues
/// (or reports its one result) even after the polling caller is dropped.
struct FlightWake {
    flight: Weak<Flight>,
}

impl Wake for FlightWake {
    fn wake(self: Arc<Self>) {
        Wake::wake_by_ref(&self);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let Some(flight) = self.flight.upgrade() else {
            return;
        };
        let waiters = {
            let mut state = flight.state.lock().expect("flight mutex poisoned");
            if state.polling {
                // Wake-during-poll race: the future is taken, so waiters
                // re-polling now would park on `fut: None` and this wake
                // would be lost when the poller restores the future. Mark
                // it pending instead; the poller re-wakes everyone after
                // restoring the future and releasing the mutex.
                state.wake_pending = true;
                Vec::new()
            } else {
                std::mem::take(&mut state.waiters)
            }
        };
        for waiter in waiters {
            waiter.waker.wake();
        }
    }
}

/// Deterministic unit tests for the publication-time stale cutoff in
/// [`Flight::gate`]: a controllable fake clock drives the age computation.
#[cfg(test)]
mod stale_gate_tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::super::super::cache::{AnswerCache, MAX_STALE_MS};
    use super::super::super::outcome::StaleCause;
    use super::super::Health;
    use super::*;

    /// A test clock whose `now_ms` the test sets directly; `gate` never sleeps.
    struct GateClock {
        now_ms: AtomicU64,
    }

    impl super::super::Clock for GateClock {
        fn now_ms(&self) -> u64 {
            self.now_ms.load(Ordering::SeqCst)
        }

        fn sleep_until_ms(
            &self,
            _deadline_ms: u64,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(std::future::pending())
        }
    }

    /// A flight of `syncwake.test` whose gate clock reads `now_ms`, plus a
    /// shared state whose cache holds that name's entry (address accepted at
    /// `agreed_at_ms` with a 60-second DNS TTL).
    fn gated(
        now_ms: u64,
        address: Ipv4Addr,
        agreed_at_ms: u64,
        closed: bool,
        epoch: u64,
    ) -> (Arc<Flight>, Shared) {
        let health = Health::new(0);
        (0..epoch).for_each(|_| health.clear());
        let mut cache = AnswerCache::new();
        cache.insert("syncwake.test", address, 60, agreed_at_ms);
        let shared = Shared {
            closed,
            rotation: 0,
            seed: 0,
            cache,
            health,
            flights: std::collections::HashMap::new(),
            name_permits: std::collections::HashMap::new(),
        };
        let permits = NamePermit::new("syncwake.test".into(), Weak::new());
        let clock = Arc::new(GateClock { now_ms: AtomicU64::new(now_ms) });
        let flight = Flight::new(Weak::new(), "syncwake.test".into(), 0, permits, None, clock);
        (flight, shared)
    }

    /// A fresh, gate-owned poll state: no published outcome, no waiters.
    fn empty_state() -> FlightState {
        FlightState {
            fut: None,
            done: None,
            waiters: Vec::new(),
            subscribers: 0,
            next_id: 1,
            polling: false,
            wake_pending: false,
        }
    }

    /// The publication-time cutoff: within `MAX_STALE_MS` (exactly 30 days
    /// allowed) the candidate publishes as the final `StaleIfError`; one
    /// millisecond past it publishes the ORIGINAL `NoQuorum` while the cache entry is
    /// retained; a replaced snapshot, close, or epoch bump never publishes a stale
    /// address at all.
    #[test]
    fn gate_applies_the_stale_cutoff_at_publication_time() {
        let address = Ipv4Addr::new(192, 0, 2, 7);
        let agreed_at_ms = 1_000;
        let candidate = Outcome::PendingStale {
            address,
            agreed_at_ms,
            cause: StaleCause::NoQuorum,
        };
        // (clock, replacing insert, closed, epoch bump, expected outcome).
        let scenarios = [
            // Exactly 30 days past the original agreement: allowed, inclusive.
            (
                agreed_at_ms + MAX_STALE_MS,
                None,
                false,
                0,
                Outcome::stale_if_error(address, MAX_STALE_MS / 1_000, StaleCause::NoQuorum),
            ),
            // One millisecond past: the ORIGINAL failure, never a stale address.
            (agreed_at_ms + MAX_STALE_MS + 1, None, false, 0, Outcome::NoQuorum),
            // A replaced snapshot blocks publication even WITHIN the cutoff.
            (agreed_at_ms + 60_000, Some(Ipv4Addr::new(192, 0, 2, 9)), false, 0, Outcome::NoQuorum),
            // Close and a generation bump each map the candidate to `Closed`.
            (agreed_at_ms, None, true, 0, Outcome::Closed),
            (agreed_at_ms, None, false, 1, Outcome::Closed),
        ];
        for (now_ms, replacement, closed, epoch, expected) in scenarios {
            let (flight, mut shared) = gated(now_ms, address, agreed_at_ms, closed, epoch);
            if let Some(replacement) = replacement {
                shared.cache.insert("syncwake.test", replacement, 60, agreed_at_ms + 1);
            }
            let mut state = empty_state();
            assert_eq!(Flight::gate(&mut shared, &flight, candidate, &mut state), expected);
            assert_eq!(state.done, Some(expected));
            // Just past the cutoff the gate RETAINED the original entry: the SAME shared
            // state still holds the address at the ORIGINAL agreement time after publication.
            if now_ms > agreed_at_ms + MAX_STALE_MS {
                assert_eq!(shared.cache.snapshot("syncwake.test"), Some((address, agreed_at_ms)));
            }
        }
    }
}

/// Unit tests for the flight poll state machine itself. `Flight` is private
/// to the engine, so the synchronous-wake scenarios live here rather than in
/// the selector test module. No selector is constructed (the shared weak is
/// empty), so no wallclock or sockets are involved.
#[cfg(test)]
#[path = "flight_tests.rs"]
mod tests;
