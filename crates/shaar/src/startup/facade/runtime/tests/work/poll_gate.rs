//! Gate-level (ActivationCell/GatedFuture seam) acceptance over the REAL
//! adapter+core pair plus the `spawn_with_role`-level regressions, driving
//! unit-cost covered polls through `acquire`/`start`/`finish` with the ONE
//! `#[cfg(test)]` clock seam. Scenarios needing an ISOLATED thread-total
//! install or a real socket `Client::start` stay child-process extensions.

use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use crate::network::observe::SinkContext;
use crate::startup::facade::budget::BudgetError;
use crate::startup::facade::budget::set_test_clock;
use crate::startup::facade::{
    ActivationCell, OwnedPollGuard, Owner, TaskHandle, WorkLane, WorkRole, WorkRoute, now,
};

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
            *probe.gate_waker.lock().expect("the gate waker lock") = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

/// An inner source that SELF-WAKES through the gate waker and then PANICS
/// on its first covered poll: the real unwind path through `PollingGuard`.
struct PanicProbe {
    polls: Arc<AtomicUsize>,
}

impl Future for PanicProbe {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.get_mut().polls.fetch_add(1, Ordering::SeqCst);
        // A genuine self-wake from inside the covered poll.
        cx.waker().wake_by_ref();
        panic!("the covered poll unwinds after its self-wake");
    }
}

/// Pins the test clock and drives `polls` unit-cost covered polls through
/// the REAL adapter and core, following the HAND-DERIVED weighted
/// sequence: the caller hands over the already-selected opening grant
/// (index 0), and each later index must acquire the exact handle the
/// weighted dispatcher selected at the previous release (`Ready`, never a
/// retry). Each turn wakes its OWN gate waker DURING `Polling` exactly
/// once, advances the ONE test clock by one tick, and finishes pending,
/// exercising both the wake-pending requeue and the weighted dispatch.
fn drive_weighted_polls(
    cell: &Arc<ActivationCell>,
    first_grant: Option<OwnedPollGuard>,
    handles: &[TaskHandle],
    expected: &dyn Fn(usize) -> usize,
    polls: usize,
) {
    let mut carried = first_grant;
    for index in 0..polls {
        let guard = match carried.take() {
            Some(guard) => guard, // the pre-selected opening grant
            None => match cell.acquire(&handles[expected(index)], WorkLane::Worker, &Waker::noop())
            {
                Poll::Ready(guard) => guard,
                Poll::Pending => panic!("grant {index}: wrong handle selected"),
            },
        };
        let gate_waker = guard.gate_waker();
        set_test_clock(Some(Instant::now()));
        let polling = guard.start();
        // The ONE wake DURING Polling: exactly one pending bit, so the
        // settle requeues once and the release dispatches the next
        // weighted-eligible grant.
        gate_waker.wake_by_ref();
        let ticked = now()
            .checked_add(Duration::from_nanos(1))
            .expect("the test clock advances");
        set_test_clock(Some(ticked));
        polling.finish_pending();
    }
    set_test_clock(None);
}

/// DECISION D: the production-adapter fairness fixture over the SAME core.
/// Three accounts of weights 1024, 1, 1 and unit-cost Worker polls: the
/// hand-derived oracle for 3,079 grants (the opening heavy tie win plus
/// three full rotations of 1,026) is exactly 3,073/3/3; round-robin or a
/// poll-count scheduler, or truncation without the remainder carry, fails.
#[test]
fn adapter_fairness_rotation_matches_the_core_oracle() {
    let cell = Arc::new(ActivationCell::new(1));
    let heavy = server_route(&cell, 21, 1024);
    let light_b = server_route(&cell, 22, 1);
    let light_c = server_route(&cell, 23, 1);
    cell.commit(heavy.owner);
    cell.commit(light_b.owner);
    cell.commit(light_c.owner);
    let heavy_handle = cell.register(&heavy, WorkLane::Worker).expect("registered");
    let b_handle = cell
        .register(&light_b, WorkLane::Worker)
        .expect("registered");
    let c_handle = cell
        .register(&light_c, WorkLane::Worker)
        .expect("registered");
    // Opening heavy grant selected first; B and C queue once while heavy
    // holds the single slot (never by acquiring all before selection).
    let first_grant = match cell.acquire(&heavy_handle, WorkLane::Worker, &Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the free slot selected the weight-1024 account at once"),
    };
    assert!(
        matches!(
            cell.acquire(&b_handle, WorkLane::Worker, &Waker::noop()),
            Poll::Pending
        ),
        "B queues behind the heavy grant"
    );
    assert!(
        matches!(
            cell.acquire(&c_handle, WorkLane::Worker, &Waker::noop()),
            Poll::Pending
        ),
        "C queues behind the heavy grant"
    );
    let handles = [heavy_handle, b_handle, c_handle];
    // Oracle: grant 0 is heavy; index i > 0 has position (i-1) % 1026:
    // 0 => B, 1 => C, else heavy — three full rotations over 3,079 grants.
    drive_weighted_polls(
        &cell,
        Some(first_grant),
        &handles,
        &|index| {
            if index == 0 {
                0
            } else {
                match (index - 1) % 1026 {
                    0 => 1,
                    1 => 2,
                    _ => 0,
                }
            }
        },
        3079,
    );
    assert_eq!(cell.counters().grants, 3079, "exactly 3,079 grants");
    assert_eq!(cell.service_of(heavy.owner), Some(3073 * (UNIT / 1024)));
    assert_eq!(cell.service_of(light_b.owner), Some(3 * UNIT));
    assert_eq!(cell.service_of(light_c.owner), Some(3 * UNIT));
    drop(handles);
}

/// DECISION D (remainder): three one-tick grants at weight 3 accumulate
/// EXACTLY one UNIT through the production adapter, via the SAME driver
/// (opening grant selected; later turns requeue via the during-poll wake).
#[test]
fn adapter_weight_three_remainder_accumulates_exactly_unit() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = server_route(&cell, 24, 3);
    cell.commit(route.owner);
    let handle = cell.register(&route, WorkLane::Worker).expect("registered");
    let first_grant = match cell.acquire(&handle, WorkLane::Worker, &Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the free slot selected the only task at once"),
    };
    drive_weighted_polls(&cell, Some(first_grant), &[handle], &|_| 0, 3);
    assert_eq!(cell.counters().grants, 3, "three grants");
    assert_eq!(
        cell.service_of(route.owner),
        Some(UNIT),
        "the remainder carry makes three weight-3 ticks exactly one UNIT"
    );
    drop(handle);
    assert_eq!(cell.service_of(route.owner), None, "the account freed");
}

/// A REAL self-waking panicking poll: the covered future wakes its own
/// gate waker and then unwinds. The unwind settles the measured poll cost
/// exactly once (strictly above the untouched one-tick reservation); the
/// grant counter proves no requeue, and the account tombstones on drop.
#[test]
fn self_waking_panic_poll_settles_measured_charge_above_reservation() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = server_route(&cell, 25, 1);
    cell.commit(route.owner);
    let polls = Arc::new(AtomicUsize::new(0));
    let probe = PanicProbe {
        polls: Arc::clone(&polls),
    };
    let mut executor = Context::from_waker(&Waker::noop());
    let mut gated = Box::pin(
        SinkContext::from_sink_option(None)
            .for_work(Some(route.clone()))
            .wrap_gated(probe, WorkLane::Worker),
    );
    let before = cell.counters();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = gated.as_mut().poll(&mut executor);
    }));
    assert!(outcome.is_err(), "the covered poll really unwinds");
    assert_eq!(polls.load(Ordering::SeqCst), 1, "polled exactly once");
    assert_eq!(
        cell.counters().grants,
        before.grants + 1,
        "one grant, never a requeue after the unwind"
    );
    assert!(
        cell.service_of(route.owner).expect("still live") >= UNIT,
        "the measured charge exceeds the untouched reservation"
    );
    drop(gated);
    assert_eq!(cell.service_of(route.owner), None, "freed after the drop");
}

/// Both disabled paths allocate nothing AT THE SPAWN LEVEL: a role with no
/// route and an unweighted Server role register and grant NOTHING. Counters
/// are asserted as deltas, so the shared global cell's state never matters.
#[tokio::test]
async fn spawn_disabled_paths_allocate_nothing() {
    use super::super::super::{Ready, Stop, spawn, spawn_with_role};
    let before = super::super::super::generation::work::counters();
    // (a) No explicit weight at all: the test three-argument admission.
    let mut running = spawn(
        "gate-disabled-none",
        None,
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            Ok(())
        },
    )
    .await
    .expect("the no-role role starts");
    assert!(
        tokio::time::timeout(super::super::WAIT, running.wait())
            .await
            .expect("the no-role role joins in time")
            .is_ok()
    );
    // (b) An explicit-role Server WITHOUT a weight stays ungated: no route.
    let mut unweighted = spawn_with_role(
        "gate-disabled-server",
        None,
        WorkRole::Server {
            explicit_weight: None,
        },
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            Ok(())
        },
    )
    .await
    .expect("the default-weight Server starts");
    assert!(
        tokio::time::timeout(super::super::WAIT, unweighted.wait())
            .await
            .expect("the unweighted Server joins in time")
            .is_ok()
    );
    let after = super::super::super::generation::work::counters();
    assert_eq!(after.registrations, before.registrations, "no registration");
    assert_eq!(after.grants, before.grants, "no grant");
    assert_eq!(
        after.ungated_fail_open, before.ungated_fail_open,
        "no fail-open"
    );
}

/// A failed boot at the REAL boot receiver: the build announces an error,
/// `spawn_with_role` surfaces it, and no gated task was registered or
/// granted (the staged account never became routable).
#[tokio::test]
async fn failed_boot_receiver_cancels_the_staged_reservation() {
    use super::super::super::{Ready, Stop, spawn_with_role};
    let before = super::super::super::generation::work::counters();
    let outcome = spawn_with_role(
        "gate-boot-cancel",
        None,
        WorkRole::Server {
            explicit_weight: Some(weight(1)),
        },
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Err(crate::startup::facade::SdkError::Setup("boot refused")));
            Ok(())
        },
    )
    .await;
    assert!(outcome.is_err(), "the failed boot surfaces its typed error");
    let after = super::super::super::generation::work::counters();
    assert_eq!(after.registrations, before.registrations, "no registration");
    assert_eq!(after.grants, before.grants, "no grant");
}

/// Both disabled paths allocate no scheduler world IN A LOCAL CELL: a cell
/// that never saw an explicit-weight Server has zero allocations and
/// registrations. The GLOBAL receipt stays unasserted: in-process tests
/// share the one cell and would contaminate counters.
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
/// any explicit-weight Server stays unroutable, and the identical route
/// handle (no restart) becomes gated and settles positive measured cost
/// after the weight-1 Server activates and both boots commit. The STAGED
/// (uncommitted) Server route is never routable — asserting the opposite
/// was the round-1 contradiction.
#[test]
fn late_activation_enrolls_same_running_client() {
    let cell = Arc::new(ActivationCell::new(1));
    let client = cell.stage_client();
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
    let guard = match cell.acquire(&handle, WorkLane::Worker, &Waker::noop()) {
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
    let mut executor = Context::from_waker(&Waker::noop());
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
    let guard_one = match cell.acquire(&one, WorkLane::Worker, &Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("slot one was free"),
    };
    let guard_two = match cell.acquire(&two, WorkLane::Worker, &Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("slot two was free"),
    };
    assert!(matches!(
        cell.acquire(&three, WorkLane::Worker, &Waker::noop()),
        Poll::Pending
    ));
    // Cancelling the unstarted selected grant releases a slot, and the
    // release path selects the queued task at once.
    drop(guard_two);
    assert!(matches!(
        cell.acquire(&three, WorkLane::Worker, &Waker::noop()),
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
    for _ in 0..crate::startup::facade::MAX_WORK_TASKS {
        handles.push(cell.register(&server, WorkLane::Worker));
    }
    assert!(handles.iter().all(|h| h.is_some()), "the arena admits all");
    let before = cell.counters();
    let mut executor = Context::from_waker(&Waker::noop());
    let (probe, polls, saw_executor, _gate_waker) = Probe::new(Waker::noop().clone());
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
    let guard = match cell.acquire(&handle, WorkLane::Worker, &Waker::noop()) {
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
    let guard = match cell.acquire(&handle, WorkLane::Worker, &Waker::noop()) {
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
        before.grants + 1,
        "the single grant: one owner, never a duplicate"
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

/// A task beyond the task-arena bound runs ungated once, and the next
/// registration after a free is gated again.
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
