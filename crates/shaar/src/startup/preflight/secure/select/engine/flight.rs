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

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker};

use super::super::outcome::Outcome;
use super::NamePermit;
use super::Shared;

/// The single in-flight resolve future shared by every caller of one name.
type Drive = Pin<Box<dyn Future<Output = Outcome> + Send>>;

struct FlightState {
    /// The one drive future; taken out only while one caller polls it, so
    /// concurrent polls serialize and exactly one caller observes completion.
    fut: Option<Drive>,
    /// The one published outcome, claimed exactly once by the caller whose
    /// poll observed the drive future complete.
    done: Option<Outcome>,
    /// Every caller's waker; the drive future's wake reaches all of them, so
    /// a dropped poller never silences the surviving callers.
    waiters: Vec<Waker>,
    /// True while some caller holds the drive future out of the state and is
    /// polling it outside every lock.
    polling: bool,
    /// A fanout wake arrived while the future was taken; after the poller
    /// restores the future and releases the mutex it must re-wake every
    /// registered waiter, otherwise that wake is lost and waiters hang.
    wake_pending: bool,
}

/// One in-flight resolve of one name: the shared drive future plus the
/// caller wakers. Callers hold `Arc<Flight>` strongly; the selector registry
/// holds only a weak entry, so the registry never keeps cancelled work alive.
pub(super) struct Flight {
    state: Mutex<FlightState>,
    name: String,
    /// The generation pinned at registration; publication is gated on it.
    generation: u64,
    self_weak: Weak<Flight>,
    /// Weak on purpose: the flight must not resurrect the selector state.
    shared: Weak<Mutex<Shared>>,
    /// The name's attempt budget, held strongly so the budget — and with it
    /// the shared per-name semaphore — survives exactly as long as any
    /// flight of this name does, including across a generation reset.
    permits: Arc<NamePermit>,
}

impl Flight {
    /// A fresh flight for `name`, registered in the caller's generation.
    pub(super) fn new(
        shared: Weak<Mutex<Shared>>,
        name: String,
        generation: u64,
        permits: Arc<NamePermit>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|self_weak| Self {
            state: Mutex::new(FlightState {
                fut: None,
                done: None,
                waiters: Vec::new(),
                polling: false,
                wake_pending: false,
            }),
            name,
            generation,
            self_weak: self_weak.clone(),
            shared,
            permits,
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
        for waker in waiters {
            waker.wake();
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
    pub(super) fn poll(&self, cx: &mut Context<'_>) -> Poll<Outcome> {
        // Phase 1: under the flight-state lock — early-out, register the
        // caller's waker, then take the drive future if it is present.
        let mut state = self.state.lock().expect("flight mutex poisoned");
        if let Some(done) = state.done {
            return Poll::Ready(done);
        }
        Self::register_waiter(&mut state, cx.waker());
        let Some(mut fut) = state.fut.take() else {
            // Another caller on another thread is mid-poll: the waker is
            // already parked above; the drive future's wake reaches this
            // caller (or, if that wake landed while the future was taken,
            // the poller re-wakes everyone on restore), and every parked
            // caller observes the same result.
            return Poll::Pending;
        };
        state.polling = true;
        drop(state);

        // Phase 2: poll the inner future outside all flight/shared locks,
        // with the fanout waker so registration survives any caller drop.
        let fanout = Arc::new(FlightWake {
            flight: self.self_weak.clone(),
        });
        // Bind the waker before borrowing it: `Context::from_waker(&Waker::from(fanout))`
        // would borrow a temporary dropped at the end of the statement.
        let fanout_waker = Waker::from(fanout);
        let mut inner = Context::from_waker(&fanout_waker);
        match fut.as_mut().poll(&mut inner) {
            Poll::Pending => {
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
                let waiters = {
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
                    Self::register_waiter(&mut state, cx.waker());
                    let wake_pending = std::mem::take(&mut state.wake_pending);
                    let waiters = if wake_pending {
                        std::mem::take(&mut state.waiters)
                    } else {
                        Vec::new()
                    };
                    waiters
                };
                for waker in waiters {
                    waker.wake();
                }
                Poll::Pending
            }
            Poll::Ready(outcome) => {
                // Phase 3b: completion. Shared mutex first, then flight
                // state, both held across the gate and the `done` transition
                // so a concurrent `close`/`reset_generation` (shared-only)
                // cannot slip between gate and publish. Only one poller can
                // be here: the drive future was taken, so any concurrent
                // poller parks as a waiter.
                let published = match self.shared.upgrade() {
                    Some(shared) => {
                        let Ok(mut shared) = shared.lock() else {
                            // Poisoned selector mutex: nothing to gate
                            // against; record with the flight-state lock.
                            let state = self.state.lock().expect("flight mutex poisoned");
                            return Poll::Ready(self.finish_done(state, outcome));
                        };
                        let mut state = self.state.lock().expect("flight mutex poisoned");
                        if let Some(done) = state.done {
                            return Poll::Ready(done);
                        }
                        // Shared then flight state, BOTH held across the
                        // gate and the `done` transition (see lock
                        // discipline above); both released before waking.
                        let published = Self::gate(&mut shared, self, outcome);
                        Self::record_done(&mut state, published);
                        state.fut = None;
                        state.polling = false;
                        state.wake_pending = false;
                        let waiters = std::mem::take(&mut state.waiters);
                        drop(state);
                        drop(shared);
                        for waker in waiters {
                            waker.wake();
                        }
                        return Poll::Ready(published);
                    }
                    // The selector is gone: record the raw outcome with the
                    // flight-state lock only; there is nothing left to gate.
                    None => {
                        let state = self.state.lock().expect("flight mutex poisoned");
                        if let Some(done) = state.done {
                            return Poll::Ready(done);
                        }
                        self.finish_done(state, outcome)
                    }
                };
                Poll::Ready(published)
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
        for waker in waiters {
            waker.wake();
        }
        outcome
    }

    /// Register `waker` in the waiter list unless already present
    /// (`will_wake` dedup). Caller holds the flight-state lock.
    fn register_waiter(state: &mut FlightState, waker: &Waker) {
        if !state.waiters.iter().any(|w| w.will_wake(waker)) {
            state.waiters.push(waker.clone());
        }
    }

    /// Gate one outcome and publish it atomically with respect to close and
    /// generation reset, then retire the registry entry and the per-name
    /// permits under the same critical section. A close or a generation bump
    /// landing after the attempts returned still yields `Closed`, never a
    /// late `Verified`. Must be called with the shared mutex already held
    /// and the flight-state mutex NOT held (lock order: shared, then flight
    /// state), so it cannot linearize inside `close`/`reset_generation`.
    fn gate(shared: &mut Shared, flight: &Flight, outcome: Outcome) -> Outcome {
        // Shutdown cancels with no late result: if close or a generation bump
        // has linearized before publication, EVERY outcome — not just a
        // `Verified` — is `Closed`. Recording or publishing a stale
        // `NoQuorum`/`Deadline`/`NoEligibleOperators` from a pre-close attempt
        // would leak pre-shutdown state into the new generation.
        let published = if shared.closed || shared.generation != flight.generation {
            Outcome::Closed
        } else {
            outcome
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
}

impl Drop for Flight {
    fn drop(&mut self) {
        // The last caller dropped: the drive future inside `state` drops with
        // this flight, cancelling every in-flight attempt. Retire the stale
        // registry entry so a fresh same-name resolve starts a new flight
        // instead of finding a dead one. The guard is released before the
        // struct fields drop, so `NamePermit::drop` never locks the shared
        // mutex re-entrantly.
        if let Some(shared) = self.shared.upgrade() {
            if let Ok(mut shared) = shared.lock() {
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
        for waker in waiters {
            waker.wake();
        }
    }
}

/// Unit tests for the flight poll state machine itself. `Flight` is private
/// to the engine, so the synchronous-wake scenarios live here rather than in
/// the selector test module. No selector is constructed (the shared weak is
/// empty), so no wallclock or sockets are involved.
#[cfg(test)]
mod tests {
    use super::super::super::outcome::VerifiedAddress;
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A waker counting its wakes.
    struct CountingWaker {
        wakes: AtomicUsize,
    }

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting_waker() -> (Arc<CountingWaker>, Waker) {
        let counter = Arc::new(CountingWaker {
            wakes: AtomicUsize::new(0),
        });
        let waker = Waker::from(counter.clone());
        (counter, waker)
    }

    fn context_of(waker: &Waker) -> Context<'_> {
        Context::from_waker(waker)
    }

    /// A future that, on each Pending poll, wakes the flight's fanout waker
    /// SYNCHRONOUSLY inside `poll` (via `cx.waker().wake_by_ref()`) before
    /// returning Pending; once `finish` is set it completes with `Deadline`.
    struct SyncWakeFuture {
        finish: Arc<AtomicBool>,
        polls: Arc<AtomicUsize>,
    }

    impl Future for SyncWakeFuture {
        type Output = Outcome;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Outcome> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            if self.finish.load(Ordering::SeqCst) {
                return Poll::Ready(Outcome::Deadline);
            }
            // The poison: a synchronous self-wake during poll. Under the old
            // implementation this deadlocked (state mutex held across the
            // inner poll) or lost the wake (waiter registered only after).
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    fn flight() -> Arc<Flight> {
        let permits = NamePermit::new("syncwake.test".into(), Weak::new());
        Flight::new(Weak::new(), "syncwake.test".into(), 0, permits)
    }

    /// A synchronous wake during the inner poll must neither deadlock nor be
    /// lost: the first poll returns Pending, the caller is re-registered, and
    /// completion is delivered to the same caller on the next poll.
    #[test]
    fn synchronous_wake_during_poll_is_neither_deadlock_nor_lost() {
        let flight = flight();
        let finish = Arc::new(AtomicBool::new(false));
        let polls = Arc::new(AtomicUsize::new(0));
        flight.insert(Box::pin(SyncWakeFuture {
            finish: finish.clone(),
            polls: polls.clone(),
        }));
        let (_counter, caller) = counting_waker();
        let mut cx = context_of(&caller);
        // Must return (not deadlock) despite the in-poll synchronous wake.
        assert!(matches!(flight.poll(&mut cx), Poll::Pending));
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        // The synchronous wake drained the waiter list; the poll state
        // machine must have re-registered the caller before returning.
        let state = flight.state.lock().expect("flight mutex poisoned");
        assert_eq!(
            state.waiters.len(),
            1,
            "caller waker re-registered after sync wake"
        );
        assert!(state.waiters[0].will_wake(&caller));
        drop(state);
        // Complete the drive future; the next poll observes the outcome.
        finish.store(true, Ordering::SeqCst);
        assert!(matches!(
            flight.poll(&mut cx),
            Poll::Ready(Outcome::Deadline)
        ));
        // Done is sticky: further polls return the same result without
        // touching the drive future again.
        assert!(matches!(
            flight.poll(&mut cx),
            Poll::Ready(Outcome::Deadline)
        ));
        assert_eq!(polls.load(Ordering::SeqCst), 2);
    }

    /// A concurrent poll while the drive future is taken parks its waker
    /// (polls no duplicated work) and, on completion, is woken and observes
    /// the same published result.
    #[test]
    fn concurrent_poll_while_taken_parks_and_gets_the_same_result() {
        let flight = flight();
        let finish = Arc::new(AtomicBool::new(false));
        let polls = Arc::new(AtomicUsize::new(0));
        flight.insert(Box::pin(SyncWakeFuture {
            finish: finish.clone(),
            polls: polls.clone(),
        }));
        let (_leader_counter, leader) = counting_waker();
        let (waiter_counter, waiter) = counting_waker();
        let mut leader_cx = context_of(&leader);
        let mut waiter_cx = context_of(&waiter);
        assert!(matches!(flight.poll(&mut leader_cx), Poll::Pending));
        // The leader is mid-poll (future taken): the waiter's poll must park
        // without polling the drive future again.
        assert!(matches!(flight.poll(&mut waiter_cx), Poll::Pending));
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        assert_eq!(waiter_counter.wakes.load(Ordering::SeqCst), 0);
        // Completion wakes every parked waiter and returns the same outcome
        // to the completing caller.
        finish.store(true, Ordering::SeqCst);
        assert!(matches!(
            flight.poll(&mut leader_cx),
            Poll::Ready(Outcome::Deadline)
        ));
        assert!(waiter_counter.wakes.load(Ordering::SeqCst) >= 1);
        // The parked waiter, on its wake-up poll, observes the same result.
        assert!(matches!(
            flight.poll(&mut waiter_cx),
            Poll::Ready(Outcome::Deadline)
        ));
    }

    /// A hand-built shared selector state: no sockets, no clock, no tokio
    /// runtime — `gate` only reads `closed`/`generation` and the registry.
    fn shared_state(closed: bool, generation: u64) -> Shared {
        use super::super::super::cache::AnswerCache;
        use super::super::super::health::Health;
        Shared {
            closed,
            rotation: 0,
            seed: 0,
            cache: AnswerCache::new(),
            health: Health::new(0),
            flights: std::collections::HashMap::new(),
            name_permits: std::collections::HashMap::new(),
            generation,
        }
    }

    /// Close or generation bump before publication maps EVERY outcome — not
    /// only `Verified` — to `Closed`; with the selector open and the
    /// generation matching, the outcome passes through unchanged.
    #[test]
    fn gate_maps_every_outcome_closed_after_close_or_generation_bump() {
        let flight = flight();
        let verified = Outcome::Verified(VerifiedAddress {
            address: std::net::Ipv4Addr::LOCALHOST,
            ttl_secs: 1,
        });
        let pass_through = [
            Outcome::NoQuorum,
            Outcome::Deadline,
            Outcome::NoEligibleOperators,
        ];
        // Open selector, matching generation: outcomes pass through.
        let mut open = shared_state(false, 0);
        for outcome in pass_through {
            assert_eq!(Flight::gate(&mut open, &flight, outcome), outcome);
        }
        assert_eq!(Flight::gate(&mut open, &flight, verified), verified);
        // Closed before publication: every outcome, including a `Verified`,
        // yields `Closed`.
        let mut closed = shared_state(true, 0);
        for outcome in pass_through {
            assert_eq!(Flight::gate(&mut closed, &flight, outcome), Outcome::Closed);
        }
        assert_eq!(
            Flight::gate(&mut closed, &flight, verified),
            Outcome::Closed
        );
        // Generation bumped (selector not closed): same mapping.
        let mut bumped = shared_state(false, 1);
        for outcome in pass_through {
            assert_eq!(Flight::gate(&mut bumped, &flight, outcome), Outcome::Closed);
        }
    }

    /// Race 1 (registration-to-install): a waiter that parked on `fut: None`
    /// (the flight is already published but the leader has not yet installed
    /// the drive future) must be woken by `insert` after the future lands.
    /// Deterministic: park first, then install; no threads, no wallclock.
    #[test]
    fn insert_wakes_waiters_parked_before_install() {
        let flight = flight();
        let (waiter_counter, waiter) = counting_waker();
        let mut waiter_cx = context_of(&waiter);
        // The drive future is not installed yet: this poll parks the waiter.
        assert!(matches!(flight.poll(&mut waiter_cx), Poll::Pending));
        assert_eq!(waiter_counter.wakes.load(Ordering::SeqCst), 0);
        // The leader installs the future; the parked waiter must be woken.
        flight.insert(Box::pin(SyncWakeFuture {
            finish: Arc::new(AtomicBool::new(false)),
            polls: Arc::new(AtomicUsize::new(0)),
        }));
        assert!(
            waiter_counter.wakes.load(Ordering::SeqCst) >= 1,
            "insert must wake waiters parked on an uninstalled future"
        );
        // And on re-poll the waiter now drives the real future.
        assert!(matches!(flight.poll(&mut waiter_cx), Poll::Pending));
    }

    /// A drive future that reproduces the wake-during-poll race on ONE
    /// thread: while the leader holds the future out (`polling == true`), it
    /// first parks a second caller through a full `Flight::poll` (registering
    /// its waker on `fut: None`) and THEN fires the fanout wake. Under the
    /// fixed implementation that wake must be recorded as pending and
    /// re-delivered after the leader restores the future.
    struct ParkThenWakeDuringPoll {
        flight: Arc<Flight>,
        parked: Arc<AtomicUsize>,
        waiter: Waker,
    }

    impl Future for ParkThenWakeDuringPoll {
        type Output = Outcome;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Outcome> {
            if self.parked.fetch_add(1, Ordering::SeqCst) == 0 {
                // Waiter parks: the future is taken, so this registers the
                // waiter's waker and returns Pending.
                let mut waiter_cx = Context::from_waker(&self.waiter);
                assert!(matches!(self.flight.poll(&mut waiter_cx), Poll::Pending));
            }
            // The fanout wake fires WHILE the future is taken: under the
            // fixed state machine this sets `wake_pending` instead of
            // draining the waiters.
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    /// Race 2 (wake-during-poll): a fanout wake that lands while the drive
    /// future is taken must not be lost. The waiter parked mid-poll is
    /// re-woken after the poller restores the future, so it can never hang.
    #[test]
    fn wake_during_poll_is_replayed_after_the_future_is_restored() {
        let flight = flight();
        let (waiter_counter, waiter) = counting_waker();
        flight.insert(Box::pin(ParkThenWakeDuringPoll {
            flight: flight.clone(),
            parked: Arc::new(AtomicUsize::new(0)),
            waiter,
        }));
        let (_leader_counter, leader) = counting_waker();
        let mut leader_cx = context_of(&leader);
        // The leader's poll parks the waiter, fires the fanout wake mid-poll,
        // returns Pending — and must re-wake the parked waiter on restore.
        assert!(matches!(flight.poll(&mut leader_cx), Poll::Pending));
        assert_eq!(
            flight.state.lock().expect("flight mutex poisoned").polling,
            false
        );
        assert!(
            waiter_counter.wakes.load(Ordering::SeqCst) >= 1,
            "wake delivered during poll must be replayed once the future is restored"
        );
    }
}
