//! The async-poll work-gate regressions (slice B1a).
//!
//! Gate-level (ActivationCell/GatedFuture seam) acceptance, NOT the
//! required production host+worker+composed unequal-cost integration: that
//! seam lives in the generation wiring and a child-process harness, which
//! stay outside this file. Deterministic gate-level scenarios: activation,
//! the boot commit, retirement forwarding, fail-open, the account cap and
//! the measured settlement. End-to-end executor scenarios over real
//! `Server::start` / `Client::start` rounds (thread-total install, stop/
//! join/restart, real stream refusal) stay a parent-owned extension; these
//! tests pin the same contracts at the seam the production spawn path
//! (`spawn_with_role`) drives.

use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker, Wake};

use crate::network::forwarding::observe::trace::work::GatedFuture;
use crate::startup::facade::budget::BudgetError;
use crate::startup::facade::{ActivationCell, Owner, WorkLane, WorkRoute};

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
/// records whether a poll saw the executor waker (an ungated poll) rather
/// than the gate waker via `will_wake` identity, and RETAINS the gate waker
/// it received so a test can simulate the inner source waking after the
/// account was retired.
struct Probe {
    polls: Arc<AtomicUsize>,
    saw_executor_waker: Arc<AtomicBool>,
    gate_waker: Arc<Mutex<Option<Waker>>>,
    executor: Waker,
}

impl Probe {
    fn new(
        executor: Waker,
    ) -> (
        Self,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        Arc<Mutex<Option<Waker>>>,
    ) {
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
            *probe.gate_waker.lock().expect("the gate waker lock") =
                Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

/// Both disabled paths allocate no scheduler world IN A LOCAL CELL: a cell
/// that never saw an explicit-weight Server (even with a Client staged, i.e.
/// a thread total installed) has zero allocations and zero registrations,
/// and building a route alone activates nothing. The GLOBAL singleton
/// receipt is intentionally not asserted here: in-process tests share the
/// one cell and would contaminate each other's counters.
#[test]
fn disabled_gate_paths_allocate_nothing() {
    let cell = Arc::new(ActivationCell::new(1));
    let counters = cell.counters();
    assert_eq!(counters.allocations, 0);
    assert_eq!(counters.registrations, 0);
    assert_eq!(counters.grants, 0);
    assert_eq!(counters.ungated_fail_open, 0);
    // A Client staged while the gate is inactive stages, activates nothing.
    let client = cell.stage_client();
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
/// any explicit-weight Server stays unroutable and allocation-free, and the
/// identical route handle (no restart, no re-capture) becomes gated and
/// settles positive measured cost after a weight-1 Server activates.
#[test]
fn late_activation_enrolls_same_running_client() {
    let cell = Arc::new(ActivationCell::new(1));
    let client = cell.stage_client();
    assert!(!client.routable(), "the gate is not active yet");
    assert_eq!(cell.counters().allocations, 0);
    // The SAME route object after activation:
    let server = server_route(&cell, 1, 1);
    assert!(server.routable(), "the explicit weight-1 Server activated");
    assert!(client.routable(), "the same running Client joined the gate");
    assert_eq!(cell.counters().allocations, 1);
    let handle = cell.register(&client, WorkLane::Worker).expect("gated");
    let guard = match cell.acquire(&handle, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the only queued task is selected immediately"),
    };
    let polling = guard.start();
    polling.finish_ready();
    let service = cell.service_of(Owner::Client).expect("a live account");
    // PollingGuard clamps measured elapsed time, so the settled service is
    // at least one tick of measured cost and never an exact equality.
    assert!(service >= UNIT, "settled at least one tick of measured cost");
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
    // A failed boot retires the staged account before publication.
    let failed = server_route(&cell, 3, 1);
    cell.unstage(failed.owner);
    assert!(!failed.routable(), "a failed boot publishes nothing");
}

/// A retired account repolls its idle descendant ungated, proven on the real
/// `GatedFuture` with a real inner source: the free Worker slot selects the
/// first poll at once and the inner source sees and RETAINS the GATE waker;
/// retirement invokes the retained outer executor waker; then the inner
/// source's retained gate waker is WOKEN after retirement and the outer
/// executor waker fires AGAIN (no inert gate wake); finally one poll takes
/// the ungated path with ZERO new registrations and ZERO new grants.
#[test]
fn retired_idle_descendant_repolls_ungated() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 4, 1);
    cell.commit(server.owner);
    let context = crate::network::forwarding::observe::trace::SinkContext::from_sink_option(None);
    let (flag, outer) = flag_waker();
    let mut executor = Context::from_waker(&outer);
    let (probe, polls, saw_executor, gate_waker) = Probe::new(outer.clone());
    let mut gated = GatedFuture::new(context, probe, WorkLane::Worker, server.clone());
    let before = cell.counters();
    // First poll: gated and selected at once, the inner source sees the
    // gate waker, never the executor's.
    assert!(gated.poll(&mut executor).is_pending());
    let after_first = cell.counters();
    assert_eq!(
        after_first.registrations, before.registrations + 1,
        "gated: exactly one registration"
    );
    assert_eq!(
        after_first.grants, before.grants + 1,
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
    assert!(gated.poll(&mut executor).is_pending());
    assert_eq!(polls.load(Ordering::SeqCst), 2, "the inner source was polled");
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
/// cost (at least one tick) against the committed account. GATE-LEVEL seam
/// test only: it charges one weight-1 account via GatedFuture, not the
/// required composed unequal-cost (heavy/light) production rotation path.
#[test]
fn covered_polls_settle_measured_cost() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 7, 1);
    cell.commit(server.owner);
    let context = crate::network::forwarding::observe::trace::SinkContext::from_sink_option(None);
    let mut executor = Context::from_waker(&Waker::noop());
    let (probe, polls, _saw_executor, _gate_waker) = Probe::new(Waker::noop());
    let mut gated = GatedFuture::new(context, probe, WorkLane::Worker, server.clone());
    assert!(gated.poll(&mut executor).is_pending());
    let first = cell.service_of(server.owner).expect("a live account");
    assert!(first > 0, "the first covered poll settled measured cost");
    assert!(gated.poll(&mut executor).is_pending());
    assert_eq!(polls.load(Ordering::SeqCst), 2);
    let second = cell.service_of(server.owner).expect("a live account");
    assert!(second > first, "the second covered poll settled again");
}

/// Both Worker slots saturate; a queued third task is selected the moment a
/// slot is released (by cancellation or by a finished covered poll).
/// GATE-LEVEL seam test only: it exercises `ActivationCell` Worker-slot
/// saturation and restart directly, not the production T=4 host+worker
/// supervisor stop/join/restart lifecycle.
#[test]
fn work_gate_saturation_restarts() {
    let cell = Arc::new(ActivationCell::new(2));
    let server = server_route(&cell, 8, 1);
    cell.commit(server.owner);
    let one = cell.register(&server, WorkLane::Worker).expect("registered");
    let two = cell.register(&server, WorkLane::Worker).expect("registered");
    let three = cell.register(&server, WorkLane::Worker).expect("registered");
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

/// While the gate is ACTIVE with committed running accounts, the account cap
/// still refuses the 65th explicit Server with the typed budget error, and
/// the refusal leaves every running account routable. GATE-LEVEL seam test
/// only: the refusal is `stage_server`'s typed error, not a real Server
/// start's stream/tube refusal over a live runtime.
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

/// The register-limit fail open is a real poll path: an arena-full task runs
/// UNGATED exactly once per poll — the inner source sees the executor waker,
/// no registration and no grant happen, and the fail-open counter increments
/// exactly once.
#[test]
fn fail_open_task_polls_ungated_exactly_once() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 9, 1);
    cell.commit(server.owner);
    let mut handles = Vec::new();
    for _ in 0..crate::startup::facade::MAX_WORK_TASKS {
        handles.push(cell.register(&server, WorkLane::Worker));
    }
    assert!(handles.iter().all(|h| h.is_some()), "the arena admits all");
    let before = cell.counters();
    let context = crate::network::forwarding::observe::trace::SinkContext::from_sink_option(None);
    let mut executor = Context::from_waker(&Waker::noop());
    let (probe, polls, saw_executor, _gate_waker) = Probe::new(Waker::noop());
    let mut gated = GatedFuture::new(context, probe, WorkLane::Worker, server.clone());
    assert!(gated.poll(&mut executor).is_pending());
    let after = cell.counters();
    assert_eq!(
        after.ungated_fail_open, before.ungated_fail_open + 1,
        "fail open counted once"
    );
    assert_eq!(after.registrations, before.registrations, "no registration");
    assert_eq!(after.grants, before.grants, "no grant");
    assert_eq!(polls.load(Ordering::SeqCst), 1, "polled exactly once");
    assert!(
        saw_executor.load(Ordering::SeqCst),
        "the fail-open poll used the executor waker"
    );
}

/// SEQUENTIAL order, deterministic: retirement fully returns, THEN the
/// guard starts. This is one legal lock order of the retire-vs-start race
/// (the complementary order — start wins, then the account retires while
/// the poll is outstanding — is covered by `retirement_waits_for_last_grant
/// _and_handle` in the gate suite, and the actual barrier race by
/// `retirement_and_start_race_at_a_barrier_stays_single_owner`). Here the
/// unstarted selected grant was refunded by the retirement itself, so the
/// late start is inert and charges nothing.
#[test]
fn retirement_then_start_after_retirement_returns_is_inert() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 5, 1);
    cell.commit(server.owner);
    let handle = cell.register(&server, WorkLane::Worker).expect("registered");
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
/// side wins the one gate lock owns the single grant — start settles its
/// measured cost exactly once, or retirement refunds it and the start is
/// inert; either way the account tombstones cleanly once the handle drops.
#[test]
fn retirement_and_start_race_at_a_barrier_stays_single_owner() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 11, 1);
    cell.commit(server.owner);
    let handle = cell.register(&server, WorkLane::Worker).expect("registered");
    let guard = match cell.acquire(&handle, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the only task is selected immediately"),
    };
    let before = cell.counters();
    // A true race: the retirement thread and the start release the same
    // barrier; the ONE gate lock admits exactly one of the two transitions.
    // Without tools the OS picks the interleaving, so BOTH legal outcomes
    // are asserted below and neither is assumed.
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let cell2 = Arc::clone(&cell);
    let barrier2 = Arc::clone(&barrier);
    let owner = server.owner;
    let retire_thread = std::thread::spawn(move || {
        barrier2.wait();
        cell2.retire(owner);
    });
    barrier.wait();
    // If start won, this settles the measured cost exactly once; if
    // retirement won, the grant was refunded and the start is inert.
    guard.start().finish_ready();
    retire_thread.join().expect("the retirement thread joins");
    assert_eq!(
        cell.counters().grants, before.grants + 1,
        "the single grant: one owner, never a duplicate"
    );
    let service = cell.service_of(server.owner).expect("the handle still pins");
    if service == 0 {
        // LEGAL OUTCOME 1: retirement won the lock; the unstarted grant was
        // refunded exactly once and the late start settled nothing.
    } else {
        // LEGAL OUTCOME 2: start won the lock; exactly ONE poll settled its
        // measured cost (at least one tick) against the retiring account.
        assert!(service >= UNIT, "one settled poll, never an accumulated double");
    }
    drop(handle);
    assert_eq!(
        cell.service_of(server.owner),
        None,
        "the account tombstones cleanly after the race"
    );
}

/// A task beyond the task-arena bound runs ungated: the fail-open counter
/// increments exactly once, the operation is never refused, and the next
/// registration that succeeds after a free is gated again.
#[test]
fn arena_full_fails_open_once() {
    let cell = Arc::new(ActivationCell::new(1));
    let server = server_route(&cell, 6, 1);
    cell.commit(server.owner);
    let route = &server;
    let mut handles = Vec::new();
    for _ in 0..crate::startup::facade::MAX_WORK_TASKS {
        handles.push(cell.register(route, WorkLane::Worker));
    }
    assert!(handles.iter().all(|h| h.is_some()), "the arena admits all");
    assert!(cell.register(route, WorkLane::Worker).is_none(), "full");
    assert_eq!(cell.counters().ungated_fail_open, 1, "fail-open once");
    drop(handles.pop().expect("one handle"));
    assert!(cell.register(route, WorkLane::Worker).is_some(), "reused");
    assert_eq!(cell.counters().ungated_fail_open, 1, "still exactly once");
}

/// The 65th explicit Server account is refused with the typed
/// `BudgetError::WorkAccountCapacity` BEFORE anything schedules; the refusal
/// never becomes a forwarding or wire status.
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
