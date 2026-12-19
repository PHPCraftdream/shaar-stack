//! Unit tests for the flight poll state machine (child of the `flight`
//! module so it can inspect its private state). All futures here are
//! hand-built; no selector, socket, clock, or tokio runtime is involved.
//! Tests use distinct subscriber ids to simulate independent callers.

use super::super::super::outcome::VerifiedAddress;
use super::*;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[path = "gate.rs"]
mod gate;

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

/// A frozen clock for hand-built flights: `gate` reads it only when
/// resolving a pending stale candidate, which these tests never produce.
struct FrozenClock;

impl super::super::Clock for FrozenClock {
    fn now_ms(&self) -> u64 {
        0
    }

    fn sleep_until_ms(&self, _deadline_ms: u64) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::pending())
    }
}

fn flight() -> Arc<Flight> {
    let permits = NamePermit::new("syncwake.test".into(), Weak::new());
    Flight::new(
        Weak::new(),
        "syncwake.test".into(),
        0,
        permits,
        None,
        Arc::new(FrozenClock),
    )
}

/// A fresh, empty per-flight poll state: no drive future, no published
/// outcome, no waiters or subscribers. `Flight::gate` requires the caller
/// to own the state it records into.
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

/// A synchronous wake during the inner poll must neither deadlock nor be
/// lost: the first poll returns Pending AND the in-poll self-wake — which
/// lands while the future is taken and is recorded as `wake_pending` — is
/// replayed to the caller's waker, which is re-registered so a later wake
/// still reaches it; completion is delivered to the same caller.
#[test]
fn synchronous_wake_during_poll_is_neither_deadlock_nor_lost() {
    let flight = flight();
    let finish = Arc::new(AtomicBool::new(false));
    let polls = Arc::new(AtomicUsize::new(0));
    flight.insert(Box::pin(SyncWakeFuture {
        finish: finish.clone(),
        polls: polls.clone(),
    }));
    let (counter, caller) = counting_waker();
    let mut cx = context_of(&caller);
    let wakes_before = counter.wakes.load(Ordering::SeqCst);
    // Must return (not deadlock) despite the in-poll synchronous wake.
    assert!(matches!(flight.poll_for(1, &mut cx), Poll::Pending));
    assert_eq!(polls.load(Ordering::SeqCst), 1);
    // The synchronous self-wake reaches the CALLER's waker: it was recorded
    // as `wake_pending` (the future was taken mid-poll) and replayed to the
    // registered waiter on restore. Under the lost-wake bug this count
    // stays at the baseline.
    assert_eq!(
        counter.wakes.load(Ordering::SeqCst),
        wakes_before + 1,
        "the caller's waker must be woken by the replayed synchronous self-wake"
    );
    // The replay drained the waiter list after re-registering the caller,
    // so the list is empty until the caller re-polls.
    let state = flight.state.lock().expect("flight mutex poisoned");
    assert!(
        state.waiters.is_empty(),
        "replayed wake drained the waiters"
    );
    drop(state);
    // Re-registration for future wake: the next pending poll registers the
    // caller again, and the same synchronous self-wake fires once more.
    let wakes_before = counter.wakes.load(Ordering::SeqCst);
    assert!(matches!(flight.poll_for(1, &mut cx), Poll::Pending));
    assert_eq!(polls.load(Ordering::SeqCst), 2);
    assert_eq!(
        counter.wakes.load(Ordering::SeqCst),
        wakes_before + 1,
        "the caller's waker must be re-registered and woken again"
    );
    // Complete the drive future; the next poll observes the outcome.
    finish.store(true, Ordering::SeqCst);
    assert!(matches!(
        flight.poll_for(1, &mut cx),
        Poll::Ready(Outcome::Deadline)
    ));
    // Done is sticky: further polls return the same result without
    // touching the drive future again.
    assert!(matches!(
        flight.poll_for(1, &mut cx),
        Poll::Ready(Outcome::Deadline)
    ));
    assert_eq!(polls.load(Ordering::SeqCst), 3);
}

/// A concurrent poll while the drive future is taken parks its waker
/// (polls no duplicated work) and, on completion, is woken and observes
/// the same published result. The "concurrent" poller is a REAL other
/// thread launched from inside the leader's in-flight `Future::poll`
/// (the drive future is taken out of the state) — so the waiter poll
/// provably runs while the leader is mid-poll — and the thread is JOINED
/// inside the same drive poll through an unbounded rendezvous channel
/// (a `SyncSender` rendezvous would self-deadlock inside one poll). No
/// thread is detached: the waiter thread is joined before the drive poll
/// returns.
#[test]
fn concurrent_poll_while_taken_parks_and_gets_the_same_result() {
    struct InterleavedDrive {
        finish: Arc<AtomicBool>,
        polls: Arc<AtomicUsize>,
        flight: Arc<Flight>,
        waiter: Waker,
    }
    impl Future for InterleavedDrive {
        type Output = Outcome;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Outcome> {
            let first = self.polls.fetch_add(1, Ordering::SeqCst) == 0;
            if first {
                // We are inside the leader's poll: the drive future is
                // provably taken. Spawn the concurrent waiter poll on
                // another thread, block on its observed result, and JOIN
                // the thread before finishing this poll.
                let (observed_tx, observed_rx) = std::sync::mpsc::channel();
                let flight = self.flight.clone();
                let waiter = self.waiter.clone();
                let handle = std::thread::spawn(move || {
                    let mut waiter_cx = Context::from_waker(&waiter);
                    let _ = observed_tx.send(flight.poll_for(2, &mut waiter_cx));
                });
                // The wait is time-bounded: if a broken state machine makes
                // the waiter poll block (a flight-state lock held across the
                // inner poll), this poll fails instead of deadlocking the
                // whole test binary; the caught unwind releases the leader's
                // locks, so the waiter thread still finishes and the join
                // below stays bounded.
                let parked = observed_rx
                    .recv_timeout(Duration::from_secs(30))
                    .expect("the spawned waiter thread parks and reports in time");
                handle.join().expect("waiter thread joins cleanly");
                assert!(
                    matches!(parked, Poll::Pending),
                    "the concurrent poll must park while the future is taken"
                );
                assert_eq!(
                    self.polls.load(Ordering::SeqCst),
                    1,
                    "the parked waiter must not poll the drive future again"
                );
            }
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
    let flight = flight();
    let finish = Arc::new(AtomicBool::new(false));
    let polls = Arc::new(AtomicUsize::new(0));
    let (waiter_counter, waiter) = counting_waker();
    flight.insert(Box::pin(InterleavedDrive {
        finish: finish.clone(),
        polls: polls.clone(),
        flight: flight.clone(),
        waiter: waiter.clone(),
    }));
    let (_leader_counter, leader) = counting_waker();
    let mut leader_cx = context_of(&leader);
    assert!(matches!(flight.poll_for(1, &mut leader_cx), Poll::Pending));
    assert_eq!(polls.load(Ordering::SeqCst), 1);
    // The leader's synchronous self-wake was replayed after the future was
    // restored, reaching the concurrently parked waiter's waker.
    assert!(
        waiter_counter.wakes.load(Ordering::SeqCst) >= 1,
        "the parked waiter's waker must be woken on restore"
    );
    // Completion wakes every parked waiter and returns the same outcome
    // to the completing caller.
    finish.store(true, Ordering::SeqCst);
    assert!(matches!(
        flight.poll_for(1, &mut leader_cx),
        Poll::Ready(Outcome::Deadline)
    ));
    assert!(
        waiter_counter.wakes.load(Ordering::SeqCst) >= 1,
        "terminal publication must wake the concurrently parked waiter"
    );
    // The parked waiter, on its wake-up poll, observes the same result
    // (`done` is sticky) without re-polling the drive future.
    assert_eq!(polls.load(Ordering::SeqCst), 2);
    let mut waiter_cx = context_of(&waiter);
    assert!(matches!(
        flight.poll_for(2, &mut waiter_cx),
        Poll::Ready(Outcome::Deadline)
    ));
    assert_eq!(polls.load(Ordering::SeqCst), 2);
}

/// A hand-built shared selector state: no sockets, no clock, no tokio
/// runtime — `gate` only reads `closed`/epoch and the registry. The epoch is
/// the process health generation, advanced by one `clear` per unit.
fn shared_state(closed: bool, generation: u64) -> Shared {
    use super::super::super::cache::AnswerCache;
    use super::super::super::health::Health;
    let health = Health::new(0);
    for _ in 0..generation {
        health.clear();
    }
    Shared {
        closed,
        rotation: 0,
        seed: 0,
        cache: AnswerCache::new(),
        health,
        persist_notify: None,
        persist_dirty: false,
        flights: std::collections::HashMap::new(),
        name_permits: std::collections::HashMap::new(),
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
        Outcome::Overloaded,
    ];
    // Open selector, matching generation: outcomes pass through and each is
    // recorded exactly once as `done` in the gate-owned state (`done` is
    // sticky-first, so every gate call gets a fresh state).
    let mut open = shared_state(false, 0);
    for outcome in pass_through {
        let mut state = empty_state();
        assert_eq!(
            Flight::gate(&mut open, &flight, outcome, &mut state),
            outcome
        );
        assert_eq!(state.done, Some(outcome));
    }
    let mut open_state = empty_state();
    assert_eq!(
        Flight::gate(&mut open, &flight, verified, &mut open_state),
        verified
    );
    assert_eq!(open_state.done, Some(verified));
    // Closed before publication: every outcome, including a `Verified`,
    // yields `Closed` (and is recorded as `Closed`).
    let mut closed = shared_state(true, 0);
    let mut closed_state = empty_state();
    for outcome in pass_through {
        assert_eq!(
            Flight::gate(&mut closed, &flight, outcome, &mut closed_state),
            Outcome::Closed
        );
    }
    assert_eq!(closed_state.done, Some(Outcome::Closed));
    assert_eq!(
        Flight::gate(&mut closed, &flight, verified, &mut closed_state),
        Outcome::Closed
    );
    // Generation bumped (selector not open): same mapping; the stale-epoch
    // path also records `Closed` exactly once.
    let mut bumped = shared_state(false, 1);
    let mut bumped_state = empty_state();
    for outcome in pass_through {
        assert_eq!(
            Flight::gate(&mut bumped, &flight, outcome, &mut bumped_state),
            Outcome::Closed
        );
    }
    assert_eq!(bumped_state.done, Some(Outcome::Closed));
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
    assert!(matches!(flight.poll_for(1, &mut waiter_cx), Poll::Pending));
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
    assert!(matches!(flight.poll_for(1, &mut waiter_cx), Poll::Pending));
}

/// A drive future that reproduces the wake-during-poll race on ONE
/// thread: while the leader holds the future out (`polling == true`), it
/// first parks a second caller through a full `poll_for` (registering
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
            assert!(matches!(
                self.flight.poll_for(2, &mut waiter_cx),
                Poll::Pending
            ));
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
    assert!(matches!(flight.poll_for(1, &mut leader_cx), Poll::Pending));
    assert!(!flight.state.lock().expect("flight mutex poisoned").polling);
    assert!(
        waiter_counter.wakes.load(Ordering::SeqCst) >= 1,
        "wake delivered during poll must be replayed once the future is restored"
    );
}

/// The live subscriber count is directly observable here (the flight state
/// is private to this module): each `subscribe` bumps it by exactly one and
/// each dropped subscriber releases exactly one slot, so the bound tracks
/// live subscriptions, not lifetime registrations.
#[test]
fn subscriber_count_tracks_live_subscriptions() {
    let flight = flight();
    let state = flight.state.lock().expect("flight mutex poisoned");
    assert_eq!(state.subscribers, 0);
    drop(state);
    let first = flight.subscribe().expect("first subscription");
    let second = flight.subscribe().expect("second subscription");
    let state = flight.state.lock().expect("flight mutex poisoned");
    assert_eq!(state.subscribers, 2);
    drop(state);
    drop(first);
    let state = flight.state.lock().expect("flight mutex poisoned");
    assert_eq!(state.subscribers, 1);
    drop(state);
    drop(second);
    let state = flight.state.lock().expect("flight mutex poisoned");
    assert_eq!(state.subscribers, 0);
    drop(state);
}

/// Subscribing is bounded: the first `MAX_FLIGHT_SUBSCRIBERS` subscriptions
/// succeed, the next one fails fast with `Outcome::Overloaded`, and dropping
/// a subscriber frees exactly one slot for a new subscriber. Dropped
/// subscribers also deregister their parked waker.
#[test]
fn subscriber_bound_is_enforced_and_slots_are_freed_on_drop() {
    let flight = flight();
    let mut subscribers = Vec::new();
    for _ in 0..MAX_FLIGHT_SUBSCRIBERS {
        let subscriber = flight
            .subscribe()
            .expect("subscriptions below the bound must succeed");
        subscribers.push(subscriber);
    }
    assert_eq!(
        flight
            .subscribe()
            .err()
            .expect("subscription beyond the bound must fail"),
        Outcome::Overloaded,
        "overflow must fail fast with the typed Overloaded outcome"
    );
    // Dropping one subscriber frees exactly one slot; the replacement is
    // HELD in a binding for the rest of the test so the bound stays full.
    drop(subscribers.pop());
    let replacement = flight.subscribe().expect("freed slot must be reusable");
    assert!(
        flight.subscribe().is_err(),
        "only the freed slot must have been released"
    );
    // A parked subscriber's waker is deregistered when it drops.
    drop(replacement);
    let (waiter_counter, waiter) = counting_waker();
    let mut waiter_cx = context_of(&waiter);
    let mut parked = flight.subscribe().expect("slot available");
    // Park the subscriber on an empty future (pre-install poll path).
    let mut pinned = Pin::new(&mut parked);
    assert!(matches!(
        pinned.as_mut().poll(&mut waiter_cx),
        Poll::Pending
    ));
    let state = flight.state.lock().expect("flight mutex poisoned");
    assert_eq!(
        state.waiters.len(),
        1,
        "parked subscriber waker must be registered"
    );
    drop(state);
    drop(parked);
    let state = flight.state.lock().expect("flight mutex poisoned");
    assert!(
        state.waiters.is_empty(),
        "dropped subscriber must deregister its waker"
    );
    drop(state);
    assert_eq!(waiter_counter.wakes.load(Ordering::SeqCst), 0);
}

/// Regression: a drive future that PANICS inside poll is caught; the flight
/// is terminalized with a fixed outcome (gated, sticky, registry retired)
/// instead of staying pending forever, and the other waiter is woken and
/// observes the same terminal result. The panic payload is never surfaced.
/// A drive future that parks a second caller on its first poll and THEN
/// panics, so the waiter is genuinely parked (waker registered, future
/// taken) at the moment of publication.
struct PanicAfterParking {
    flight: Arc<Flight>,
    parked: Arc<AtomicUsize>,
    waiter: Waker,
}

impl Future for PanicAfterParking {
    type Output = Outcome;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Outcome> {
        if self.parked.fetch_add(1, Ordering::SeqCst) == 0 {
            // The future is taken (we are mid-poll), so this parks the
            // waiter's waker without polling the drive future again.
            let mut waiter_cx = Context::from_waker(&self.waiter);
            assert!(matches!(
                self.flight.poll_for(2, &mut waiter_cx),
                Poll::Pending
            ));
        }
        panic!("attempt future exploded");
    }
}

#[test]
fn panic_in_drive_future_is_caught_and_terminalized_for_every_waiter() {
    let flight = flight();
    let parked = Arc::new(AtomicUsize::new(0));
    let (waiter_counter, waiter) = counting_waker();
    // The drive future is installed FIRST; the waiter parks only during the
    // leader's panicking poll, so `insert` cannot be what satisfies the
    // wake assertion below.
    flight.insert(Box::pin(PanicAfterParking {
        flight: flight.clone(),
        parked: parked.clone(),
        waiter: waiter.clone(),
    }));
    let wakes_baseline = waiter_counter.wakes.load(Ordering::SeqCst);
    let (_leader_counter, leader) = counting_waker();
    let mut leader_cx = context_of(&leader);
    // The panicking poll yields the fixed terminal outcome to the poller...
    match flight.poll_for(1, &mut leader_cx) {
        Poll::Ready(Outcome::NoQuorum) => {}
        other => panic!("expected terminal NoQuorum, got {other:?}"),
    }
    assert_eq!(parked.load(Ordering::SeqCst), 1, "exactly one inner poll");
    // ...the waiter parked mid-poll was woken by the terminal publication
    // (an ADDITIONAL wake beyond the pre-insert baseline; if publication
    // does not wake, this fails)...
    assert!(
        waiter_counter.wakes.load(Ordering::SeqCst) > wakes_baseline,
        "terminal publication must wake every waiter"
    );
    // ...observes the same terminal result, and done is sticky.
    let mut waiter_cx = Context::from_waker(&waiter);
    assert!(matches!(
        flight.poll_for(2, &mut waiter_cx),
        Poll::Ready(Outcome::NoQuorum)
    ));
    assert!(matches!(
        flight.poll_for(1, &mut leader_cx),
        Poll::Ready(Outcome::NoQuorum)
    ));
    // The drive future is gone: no empty-fut pending flight is left behind.
    let state = flight.state.lock().expect("flight mutex poisoned");
    assert!(state.fut.is_none());
    assert!(!state.polling);
    drop(state);
}

/// A waker whose last owner holds a subscriber of the same flight: dropping the waker re-enters
/// the flight lock through `FlightSubscriber::drop`.
struct HoldsSubscriber {
    _victim: FlightSubscriber,
}

// Not a plain no-op waker: it owns a subscriber, whose drop is the point of the tests.
#[allow(clippy::manual_noop_waker)]
impl Wake for HoldsSubscriber {
    fn wake(self: Arc<Self>) {}
}

/// Runs `body` on its own thread and fails when it does not finish in 30 s: a self-deadlock on
/// the flight mutex would otherwise hang the whole test binary.
fn finishes_in_time(body: impl FnOnce() + Send + 'static) {
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        body();
        let _ = done_tx.send(());
    });
    done_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("a waker drop must not re-enter the flight lock");
}

/// A pending flight with two subscribers; the returned waker is the only owner of the first one.
fn flight_with_holder_waker() -> (Arc<Flight>, FlightSubscriber, Waker) {
    let flight = flight();
    flight.insert(Box::pin(std::future::pending::<Outcome>()));
    let victim = flight.subscribe().expect("first subscriber");
    let second = flight.subscribe().expect("second subscriber");
    let holder = Waker::from(Arc::new(HoldsSubscriber { _victim: victim }));
    (flight, second, holder)
}

/// Regression: a waker displaced by a re-poll was dropped under the flight mutex; when it was the
/// last owner of another subscriber, that subscriber's drop locked the same mutex (self-deadlock).
#[test]
fn a_displaced_waker_is_dropped_outside_the_flight_lock() {
    finishes_in_time(|| {
        let (flight, second, holder) = flight_with_holder_waker();
        let id = second.id;
        assert!(matches!(
            flight.poll_for(id, &mut context_of(&holder)),
            Poll::Pending
        ));
        drop(holder);
        let (_, other) = counting_waker();
        assert!(matches!(
            flight.poll_for(id, &mut context_of(&other)),
            Poll::Pending
        ));
        assert_eq!(
            flight
                .state
                .lock()
                .expect("flight mutex poisoned")
                .subscribers,
            1
        );
        drop(second);
    });
}

/// Regression: the waker removed when a subscriber is dropped was itself dropped under the flight
/// mutex, with the same re-entry when it owned another subscriber.
#[test]
fn a_removed_waker_is_dropped_outside_the_flight_lock() {
    finishes_in_time(|| {
        let (flight, second, holder) = flight_with_holder_waker();
        assert!(matches!(
            flight.poll_for(second.id, &mut context_of(&holder)),
            Poll::Pending
        ));
        drop(holder);
        drop(second);
        assert_eq!(
            flight
                .state
                .lock()
                .expect("flight mutex poisoned")
                .subscribers,
            0
        );
    });
}
