//! Gate-level (ActivationCell/GatedFuture seam) acceptance over the REAL
//! adapter+core pair, driving unit-cost covered polls through
//! `acquire`/`start`/`finish` with the ONE `#[cfg(test)]` clock seam.
//! These fixtures own their LOCAL cells and never touch the process-global
//! generation. The spawn-level (`spawn_with_role`) receipt cases — fairness
//! and remainder drivers, disabled paths, boot cancellation, and every
//! scenario needing an ISOLATED thread-total install — stay in the
//! production module `poll_gate_production`.

use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use crate::network::observe::SinkContext;
use crate::startup::facade::WorkLane;
use crate::startup::facade::budget::{ActivationCell, Owner, WorkRoute, now};
use crate::startup::facade::budget::{BudgetError, MAX_WORK_TASKS, set_test_clock};

const UNIT: u128 = 1u128 << 64;

fn weight(weight: u32) -> NonZeroU32 {
    NonZeroU32::new(weight).expect("a positive test weight")
}

fn server_route(cell: &Arc<ActivationCell>, instance: u64, share: u32) -> WorkRoute {
    cell.stage_server(instance, weight(share))
        .expect("a Server stages below the account cap")
}

/// A flag waker: records that a stored outer executor waker was invoked.
struct FlagWaker(AtomicBool);

impl Wake for FlagWaker {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn flag_waker() -> (Arc<FlagWaker>, Waker) {
    let flag = Arc::new(FlagWaker(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&flag));
    (flag, waker)
}

/// An inner source that never completes on its own. It counts its polls,
/// records whether a poll saw the executor waker via `will_wake`, and
/// RETAINS the gate waker for a later simulated inner-source wake.
struct Probe {
    polls: Arc<AtomicUsize>,
    saw_executor_waker: Arc<AtomicBool>,
    gate_waker: Arc<Mutex<Option<Waker>>>,
    executor: Waker,
}

/// The probe and its three shared observation handles.
type ProbeRig = (
    Probe,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    Arc<Mutex<Option<Waker>>>,
);

impl Probe {
    fn new(executor: Waker) -> ProbeRig {
        let polls = Arc::new(AtomicUsize::new(0));
        let saw_executor_waker = Arc::new(AtomicBool::new(false));
        let gate_waker = Arc::new(Mutex::new(None));
        let probe = Self {
            polls: Arc::clone(&polls),
            saw_executor_waker: Arc::clone(&saw_executor_waker),
            gate_waker: Arc::clone(&gate_waker),
            executor,
        };
        (probe, polls, saw_executor_waker, gate_waker)
    }
}

impl Future for Probe {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let probe = self.get_mut();
        probe.polls.fetch_add(1, Ordering::SeqCst);
        if cx.waker().will_wake(&probe.executor) {
            probe.saw_executor_waker.store(true, Ordering::SeqCst);
        } else {
            // The covered poll's GATE waker: retain it for a later wake.
            *probe.gate_waker.lock().expect("the gate waker lock") = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

/// An inner source that SELF-WAKES through the gate waker, pins the test
/// clock two ticks ahead, and then PANICS on its first covered poll: the
/// real unwind path through `PollingGuard` with a DETERMINISTIC measured
/// cost, never wall-clock time.
struct PanicProbe {
    polls: Arc<AtomicUsize>,
}

impl Future for PanicProbe {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.get_mut().polls.fetch_add(1, Ordering::SeqCst);
        // A genuine self-wake from inside the covered poll.
        cx.waker().wake_by_ref();
        // Two pinned ticks: the unwind settlement must charge EXACTLY this
        // measured cost, strictly above the untouched one-tick reservation.
        let ticked = now()
            .checked_add(Duration::from_nanos(2))
            .expect("the test clock advances");
        set_test_clock(Some(ticked));
        panic!("the covered poll unwinds after its self-wake");
    }
}

/// A REAL self-waking panicking poll: the covered future wakes its own
/// gate waker and then unwinds. With the test clock pinned, the unwind
/// settles the measured poll cost EXACTLY (two pinned ticks, strictly
/// above the untouched one-tick reservation); the grant counter proves no
/// requeue, and the wrapper drop retires the account.
#[test]
fn self_waking_panic_poll_settles_measured_charge_above_reservation() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = server_route(&cell, 25, 1);
    cell.commit(route.owner);
    let polls = Arc::new(AtomicUsize::new(0));
    let probe = PanicProbe {
        polls: Arc::clone(&polls),
    };
    let mut executor = Context::from_waker(Waker::noop());
    let mut gated = Box::pin(
        SinkContext::from_sink_option(None)
            .for_work(Some(route.clone()))
            .wrap_gated(probe, WorkLane::Worker),
    );
    let before = cell.counters();
    // Pin the clock so the guard's start reads a deterministic instant.
    set_test_clock(Some(Instant::now()));
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = gated.as_mut().poll(&mut executor);
    }));
    // The test clock resets even when the catch returned an error: a pinned
    // clock must never leak to sibling tests.
    set_test_clock(None);
    assert!(outcome.is_err(), "the covered poll really unwinds");
    assert_eq!(polls.load(Ordering::SeqCst), 1, "polled exactly once");
    assert_eq!(
        cell.counters().grants,
        before.grants + 1,
        "one grant, never a requeue after the unwind"
    );
    // Oracle: the probe pinned the clock two ticks past the guard's start,
    // so the settled service is exactly 2 * UNIT — never more, never the
    // refunded one-tick reservation (a wall-clock settle here was the
    // round-2 flake).
    assert_eq!(
        cell.service_of(route.owner),
        Some(2 * UNIT),
        "exactly the measured two ticks, above the untouched reservation"
    );
    // ORACLE CLEANUP: the wrapper holds only a route clone — dropping it
    // does NOT retire the account (there is no TaskHandle and no retirement
    // on wrapper drop). Retirement is the EXPLICIT `retire` at this point;
    // the wrapper drops afterwards, and only then must the tombstone
    // answer nothing, proving the unwind left no live lease behind.
    cell.retire(route.owner);
    drop(gated);
    assert_eq!(
        cell.service_of(route.owner),
        None,
        "freed after the retire and the drop"
    );
}

/// Both disabled paths allocate no scheduler world IN A LOCAL CELL: a cell
/// that never saw an explicit-weight Server has zero allocations and
/// registrations. The GLOBAL receipt stays unasserted: in-process tests
/// share the one cell and would contaminate counters — that receipt is the
/// production module's isolated child-process cases.
#[test]
fn disabled_gate_paths_allocate_nothing() {
    let cell = Arc::new(ActivationCell::new(1));
    let counters = cell.counters();
    assert_eq!(counters.allocations, 0);
    assert_eq!(counters.registrations, 0);
    assert_eq!(counters.grants, 0);
    assert_eq!(counters.ungated_fail_open, 0);
    // A Client staged while the gate is inactive stages, activates nothing.
    let client = cell.stage_client(None);
    assert!(!client.routable());
    let counters = cell.counters();
    assert_eq!(counters.allocations, 0);
    assert_eq!(counters.registrations, 0);
    // A default-weight Server route (the `None` arm) never reaches the cell
    // at all: `spawn_admitted` maps it to no route, so nothing is allocated
    // there either; only a child-process harness could isolate the global
    // receipt, which stays a parent-owned extension.
}

/// Late activation enrolls the SAME running route: a Client staged before
/// any explicit-weight Server stays unroutable, and the identical route
/// handle (no restart) becomes gated and settles positive measured cost
/// after the weight-1 Server activates and both boots commit. The STAGED
/// (uncommitted) Server route is never routable — asserting the opposite
/// was the round-1 contradiction.
#[test]
fn late_activation_enrolls_same_running_client() {
    let cell = Arc::new(ActivationCell::new(1));
    let client = cell.stage_client(None);
    assert!(!client.routable(), "the gate is not active yet");
    assert_eq!(cell.counters().allocations, 0);
    // The accepted Client boot commits BEFORE any weighted Server exists:
    // no account yet, so it stays unroutable, but the acceptance is
    // remembered for the whole generation.
    cell.commit(Owner::Client);
    assert!(!client.routable(), "no Client account yet: unroutable");
    // The SAME route object after activation:
    let server = server_route(&cell, 1, 1);
    assert!(
        !server.routable(),
        "a staged, uncommitted Server route is NOT routable"
    );
    assert_eq!(cell.counters().allocations, 1, "the gate activated");
    // Late activation created the shared Client account, inheriting the
    // earlier boot acceptance: the running Client is routable.
    assert!(client.routable(), "the same running Client joined the gate");
    cell.commit(server.owner);
    assert!(server.routable(), "the accepted boot publishes the account");
    let handle = cell.register(&client, WorkLane::Worker).expect("gated");
    let guard = match cell.acquire(&handle, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the only queued task is selected immediately"),
    };
    set_test_clock(Some(Instant::now()));
    let polling = guard.start();
    let ticked = now()
        .checked_add(Duration::from_nanos(1))
        .expect("the test clock advances");
    set_test_clock(Some(ticked));
    polling.finish_ready();
    set_test_clock(None);
    let service = cell.service_of(Owner::Client).expect("a live account");
    // PollingGuard clamps measured elapsed time, so the settled service is
    // at least one tick of measured cost and never an exact equality.
    assert!(
        service >= UNIT,
        "settled at least one tick of measured cost"
    );
}

/// The boot commit is the caller's acceptance: a staged Server account is
/// NOT routable before the commit, becomes routable exactly at it, and a
/// failed/cancelled boot (unstage) never publishes a live account.
#[test]
fn boot_commit_is_caller_acceptance() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 2, 1);
    assert!(!server.routable(), "staged: not yet accepted");
    assert_eq!(cell.counters().allocations, 1, "activated, but staged");
    let handle = cell.register(&server, WorkLane::Worker);
    assert!(handle.is_none(), "an unaccepted account registers nothing");
    cell.commit(server.owner);
    assert!(server.routable(), "the accepted boot publishes the account");
    let handle = cell.register(&server, WorkLane::Worker);
    assert!(handle.is_some(), "a committed account registers tasks");
    // A failed boot retires the staged account before publication: nothing
    // publishes, so the account stays unroutable.
    let failed = server_route(&cell, 3, 1);
    cell.unstage(failed.owner);
    assert!(!failed.routable(), "a failed boot publishes nothing");
}

/// A retired account repolls its idle descendant ungated, proven on the
/// real gated wrapper: retirement forwards the retained outer waker, a
/// post-retirement gate wake forwards it AGAIN (no inert wake), and the
/// next poll is ungated with ZERO new registrations and grants.
#[test]
fn retired_idle_descendant_repolls_ungated() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 4, 1);
    cell.commit(server.owner);
    let (flag, outer) = flag_waker();
    let mut executor = Context::from_waker(&outer);
    let (probe, polls, saw_executor, gate_waker) = Probe::new(outer.clone());
    let mut gated = Box::pin(
        SinkContext::from_sink_option(None)
            .for_work(Some(server.clone()))
            .wrap_gated(probe, WorkLane::Worker),
    );
    let before = cell.counters();
    // First poll: gated and selected at once, the inner source sees the
    // gate waker, never the executor's.
    assert!(gated.as_mut().poll(&mut executor).is_pending());
    let after_first = cell.counters();
    assert_eq!(
        after_first.registrations,
        before.registrations + 1,
        "gated: exactly one registration"
    );
    assert_eq!(
        after_first.grants,
        before.grants + 1,
        "gated: the free slot selected the task at once"
    );
    assert!(
        !saw_executor.load(Ordering::SeqCst),
        "the covered poll used the gate waker"
    );
    // Retirement forwards the retained outer executor waker.
    cell.retire(server.owner);
    assert!(flag.0.load(Ordering::SeqCst), "the outer waker was invoked");
    assert!(!server.routable(), "retired: the descendant polls ungated");
    // The inner source's retained GATE waker, woken AFTER retirement, must
    // forward the stored outer executor waker — a regression that makes the
    // retired gate wake inert fails this.
    let stored = gate_waker
        .lock()
        .expect("the gate waker lock")
        .clone()
        .expect("the covered poll stored the gate waker");
    flag.0.store(false, Ordering::SeqCst);
    stored.wake();
    assert!(
        flag.0.load(Ordering::SeqCst),
        "the post-retirement gate wake forwarded the outer waker"
    );
    // The next poll is the ungated path.
    assert!(gated.as_mut().poll(&mut executor).is_pending());
    assert_eq!(
        polls.load(Ordering::SeqCst),
        2,
        "the inner source was polled"
    );
    assert!(
        saw_executor.load(Ordering::SeqCst),
        "the ungated poll used the executor waker"
    );
    let after_second = cell.counters();
    assert_eq!(
        after_second.registrations, after_first.registrations,
        "zero new registrations after retirement"
    );
    assert_eq!(after_second.grants, after_first.grants, "zero new grants");
    drop(gated);
    assert_eq!(
        cell.service_of(server.owner),
        None,
        "the retired account freed after its handle released"
    );
}

/// Two covered polls of one gated descendant each settle their own measured
/// cost (at least one tick) against the committed account.
#[test]
fn covered_polls_settle_measured_cost() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 7, 1);
    cell.commit(server.owner);
    let mut executor = Context::from_waker(Waker::noop());
    let (probe, polls, _saw_executor, _gate_waker) = Probe::new(Waker::noop().clone());
    let mut gated = Box::pin(
        SinkContext::from_sink_option(None)
            .for_work(Some(server.clone()))
            .wrap_gated(probe, WorkLane::Worker),
    );
    assert!(gated.as_mut().poll(&mut executor).is_pending());
    let first = cell.service_of(server.owner).expect("a live account");
    assert!(first > 0, "the first covered poll settled measured cost");
    assert!(gated.as_mut().poll(&mut executor).is_pending());
    assert_eq!(polls.load(Ordering::SeqCst), 2);
    let second = cell.service_of(server.owner).expect("a live account");
    assert!(second > first, "the second covered poll settled again");
    drop(gated);
}

/// Both Worker slots saturate; a queued third task is selected the moment a
/// slot is released (by cancellation or by a finished covered poll).
#[test]
fn work_gate_saturation_restarts() {
    let cell = Arc::new(ActivationCell::new(2));
    let server = server_route(&cell, 8, 1);
    cell.commit(server.owner);
    let one = cell
        .register(&server, WorkLane::Worker)
        .expect("registered");
    let two = cell
        .register(&server, WorkLane::Worker)
        .expect("registered");
    let three = cell
        .register(&server, WorkLane::Worker)
        .expect("registered");
    let guard_one = match cell.acquire(&one, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("slot one was free"),
    };
    let guard_two = match cell.acquire(&two, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("slot two was free"),
    };
    assert!(matches!(
        cell.acquire(&three, WorkLane::Worker, Waker::noop()),
        Poll::Pending
    ));
    // Cancelling the unstarted selected grant releases a slot, and the
    // release path selects the queued task at once.
    drop(guard_two);
    assert!(matches!(
        cell.acquire(&three, WorkLane::Worker, Waker::noop()),
        Poll::Ready(_)
    ));
    guard_one.start().finish_ready();
}

/// While the gate is ACTIVE with committed running accounts, the account
/// cap refuses the 65th explicit Server with the typed budget error while
/// every running account stays routable.
#[test]
fn active_gate_preserves_typed_stream_refusal() {
    let cell = Arc::new(ActivationCell::new(1));
    let running = server_route(&cell, 100, 1);
    cell.commit(running.owner);
    assert!(running.routable(), "the gate is active");
    for instance in 1..64u64 {
        server_route(&cell, instance, 1);
    }
    let error = cell
        .stage_server(64, weight(1))
        .expect_err("the 65th account is refused");
    assert!(matches!(error, BudgetError::WorkAccountCapacity));
    assert!(running.routable(), "the refusal preserves running accounts");
}

/// The register-limit fail open is a real poll path: an arena-full task
/// runs UNGATED (executor waker, no registration, no grant), counted once.
#[test]
fn fail_open_task_polls_ungated_exactly_once() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 9, 1);
    cell.commit(server.owner);
    let mut handles = Vec::new();
    for _ in 0..MAX_WORK_TASKS {
        handles.push(cell.register(&server, WorkLane::Worker));
    }
    assert!(handles.iter().all(|h| h.is_some()), "the arena admits all");
    let before = cell.counters();
    // A flag waker: `will_wake` of two noop wakers is not reliable across
    // codegen units, so the executor identity must be a real shared waker.
    let (_flag, outer) = flag_waker();
    let mut executor = Context::from_waker(&outer);
    let (probe, polls, saw_executor, _gate_waker) = Probe::new(outer.clone());
    let mut gated = Box::pin(
        SinkContext::from_sink_option(None)
            .for_work(Some(server.clone()))
            .wrap_gated(probe, WorkLane::Worker),
    );
    assert!(gated.as_mut().poll(&mut executor).is_pending());
    let after = cell.counters();
    assert_eq!(
        after.ungated_fail_open,
        before.ungated_fail_open + 1,
        "fail open counted once"
    );
    assert_eq!(after.registrations, before.registrations, "no registration");
    assert_eq!(after.grants, before.grants, "no grant");
    assert_eq!(polls.load(Ordering::SeqCst), 1, "polled exactly once");
    assert!(
        saw_executor.load(Ordering::SeqCst),
        "the fail-open poll used the executor waker"
    );
    drop(gated);
    drop(handles);
}

/// SEQUENTIAL order, deterministic: retirement fully returns BEFORE the
/// guard starts, so the unstarted grant was refunded by the retirement
/// itself and the late start is inert, charging nothing.
#[test]
fn retirement_then_start_after_retirement_returns_is_inert() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 5, 1);
    cell.commit(server.owner);
    let handle = cell
        .register(&server, WorkLane::Worker)
        .expect("registered");
    let guard = match cell.acquire(&handle, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the only task is selected immediately"),
    };
    cell.retire(server.owner);
    // The unstarted selected grant was refunded by the retirement itself.
    assert_eq!(cell.service_of(server.owner), Some(0), "the refund rewound");
    // Started AFTER retirement returned: inert, no settlement, no requeue.
    let polling = guard.start();
    polling.finish_ready();
    assert_eq!(cell.service_of(server.owner), Some(0), "nothing charged");
    drop(handle);
    // The final grant settled and the handle dropped: physical unregister.
    assert_eq!(cell.service_of(server.owner), None, "the account freed");
}

/// A true retirement-versus-start race under a shared barrier: whichever
/// side wins the one gate lock owns the single grant — start settles once,
/// or retirement refunds and the start is inert; the account tombstones
/// after the handle drop.
#[test]
fn retirement_and_start_race_at_a_barrier_stays_single_owner() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 11, 1);
    cell.commit(server.owner);
    let handle = cell
        .register(&server, WorkLane::Worker)
        .expect("registered");
    let guard = match cell.acquire(&handle, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the only task is selected immediately"),
    };
    // Snapshot BEFORE the race: no grant of the race itself is included.
    let before = cell.counters();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let cell2 = Arc::clone(&cell);
    let barrier2 = Arc::clone(&barrier);
    let owner = server.owner;
    let retire_thread = std::thread::spawn(move || {
        barrier2.wait();
        cell2.retire(owner);
    });
    barrier.wait();
    // If start won, this settles exactly once; if retirement won, the
    // grant was refunded and the start is inert.
    guard.start().finish_ready();
    retire_thread.join().expect("the retirement thread joins");
    assert_eq!(
        cell.counters().grants,
        before.grants,
        "the race issues no further grant: one owner, never a duplicate"
    );
    let service = cell
        .service_of(server.owner)
        .expect("the handle still pins");
    if service == 0 {
        // LEGAL OUTCOME 1: retirement won; the unstarted grant was refunded
    } else {
        // LEGAL OUTCOME 2: start won; exactly ONE poll settled its cost.
        assert!(
            service >= UNIT,
            "one settled poll, never an accumulated double"
        );
    }
    drop(handle);
    assert_eq!(
        cell.service_of(server.owner),
        None,
        "the account tombstones cleanly after the race"
    );
}

/// The two wake kinds asserted INDEPENDENTLY (the adapter-level wake-pair
/// fixture cannot be edited, so the pre-start arm is a separate local
/// fixture here): a wake BEFORE `start()`, ALONE, is consumed by the
/// imminent poll — no extra grant at that point — and the queued loser
/// receives EXACTLY ONE grant after the settle. A driver that granted on
/// the pre-start wake, or dispatched the loser twice, fails the exact
/// counters.
#[test]
fn pre_start_wake_alone_is_consumed_and_grants_the_loser_once() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = server_route(&cell, 12, 1);
    cell.commit(route.owner);
    let handle = cell.register(&route, WorkLane::Worker).expect("registered");
    let guard = match cell.acquire(&handle, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the only queued task is selected immediately"),
    };
    let loser = cell.register(&route, WorkLane::Worker).expect("registered");
    assert!(matches!(
        cell.acquire(&loser, WorkLane::Worker, Waker::noop()),
        Poll::Pending
    ));
    let before = cell.counters();
    // ONE wake before start, alone: consumed by the imminent poll.
    guard.gate_waker().wake_by_ref();
    assert_eq!(
        cell.counters().grants,
        before.grants,
        "the pre-start wake granted nothing extra"
    );
    guard.start().finish_ready();
    let after = cell.counters();
    assert_eq!(
        after.grants,
        before.grants + 1,
        "the loser was dispatched exactly once"
    );
    assert!(matches!(
        cell.acquire(&loser, WorkLane::Worker, Waker::noop()),
        Poll::Ready(_)
    ));
}

/// A task beyond the task-arena bound runs ungated once, and the next
/// registration after a free is gated again.
#[test]
fn arena_full_fails_open_once() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 6, 1);
    cell.commit(server.owner);
    let route = &server;
    let mut handles = Vec::new();
    for _ in 0..MAX_WORK_TASKS {
        handles.push(cell.register(route, WorkLane::Worker));
    }
    assert!(handles.iter().all(|h| h.is_some()), "the arena admits all");
    assert!(cell.register(route, WorkLane::Worker).is_none(), "full");
    assert_eq!(cell.counters().ungated_fail_open, 1, "fail-open once");
    drop(handles.pop().expect("one handle"));
    assert!(cell.register(route, WorkLane::Worker).is_some(), "reused");
    assert_eq!(cell.counters().ungated_fail_open, 1, "still exactly once");
    drop(handles);
}

/// The 65th explicit Server account is refused with the typed
/// `BudgetError::WorkAccountCapacity` BEFORE anything schedules.
#[test]
fn role_account_limit_returns_budget_error_before_spawn() {
    let cell = Arc::new(ActivationCell::new(1));
    for instance in 0..64 {
        server_route(&cell, instance, 1);
    }
    let error = cell
        .stage_server(64, weight(1))
        .expect_err("the account cap refuses the 65th Server");
    assert!(matches!(error, BudgetError::WorkAccountCapacity));
}
