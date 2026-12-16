//! Deterministic oracle tests for the synchronous scheduler core.
//!
//! Every expected number below is derived by hand from `service = cost / weight`
//! in fixed-point units of `2^64`; costs are explicit, so no clock or runtime
//! participates.

use super::*;

fn next_for(s: &mut Scheduler, account: AccountId, task: TaskId) -> Grant {
    let grant = s.next_grant().expect("a ready grant");
    assert_eq!(grant.account, account);
    assert_eq!(grant.task, task);
    grant
}

#[test]
fn one_four_tick_poll_matches_four_unit_polls() {
    let mut s = Scheduler::new();
    let b = s.register(1).expect("B register");
    let a = s.register(1).expect("A register");
    let task_b = s.admit(b).expect("B admit");
    let task_a = s.admit(a).expect("A admit");

    // A polls once for four ticks while B is idle: A's service is 4 / 1 = 4.
    assert_eq!(s.wake(task_a), Wake::Queued);
    let grant = next_for(&mut s, a, task_a);
    // B becomes ready during A's grant, keeping the virtual-time floor at 0.
    assert_eq!(s.wake(task_b), Wake::Queued);
    s.settle(grant, 4);
    assert_eq!(s.service(a), Some(4 * UNIT));
    assert_eq!(s.service(b), Some(0));

    // B polls four times for one tick each: service 1, 2, 3, then 4.
    for expected in 1..=4u128 {
        let grant = next_for(&mut s, b, task_b);
        // Wake during the grant keeps B continuously ready, so its own idle
        // floor cannot round the service up.
        assert_eq!(s.wake(task_b), Wake::Deferred);
        s.settle(grant, 1);
        assert_eq!(s.service(b), Some(expected * UNIT));
    }
    assert_eq!(s.service(a), Some(4 * UNIT));
    assert_eq!(s.service(b), Some(4 * UNIT));

    // Equal service: the lower account id (B) must win. A per-wake counter
    // would hold A at 1 and B at 4 and wrongly pick A here.
    assert_eq!(s.wake(task_a), Wake::Queued);
    let grant = next_for(&mut s, b, task_b);
    s.settle(grant, 1);
    assert_eq!(s.service(b), Some(5 * UNIT));
}

#[test]
fn one_thousand_twenty_four_to_one_rotates_both_light_accounts() {
    let mut s = Scheduler::new();
    let heavy = s.register(1024).expect("heavy");
    let light_b = s.register(1).expect("light B");
    let light_c = s.register(1).expect("light C");
    let heavy_task = s.admit(heavy).expect("heavy task");
    let light_b_task = s.admit(light_b).expect("light B task");
    let light_c_task = s.admit(light_c).expect("light C task");
    for task in [heavy_task, light_b_task, light_c_task] {
        assert_eq!(s.wake(task), Wake::Queued);
    }

    // Exact service after n unit-cost grants is n / weight. UNIT is divisible
    // by 1024, so heavy advances 2^54 per grant and each light advances UNIT.
    // The first grant is heavy (all zero); then B and C run once; then heavy
    // takes exactly 1024 grants to reach service 1, including the id tie.
    // Each later rotation is heavy x1024, then B, then C: 1026 polls, so both
    // light accounts recur exactly once, three times over.
    let mut expected = vec![(heavy, heavy_task)];
    for _ in 0..3 {
        expected.push((light_b, light_b_task));
        expected.push((light_c, light_c_task));
        for _ in 0..1024 {
            expected.push((heavy, heavy_task));
        }
    }
    assert_eq!(expected.len(), 1 + 3 * 1026);
    for (account, task) in expected {
        let grant = next_for(&mut s, account, task);
        assert_eq!(s.wake(task), Wake::Deferred);
        s.settle(grant, 1);
    }

    // Heavy: 1 + 3 * 1024 = 3073 grants of 2^54 each.
    // B and C: exactly three grants of one UNIT each.
    assert_eq!(s.service(heavy), Some(3073 * (UNIT / 1024)));
    assert_eq!(s.service(light_b), Some(3 * UNIT));
    assert_eq!(s.service(light_c), Some(3 * UNIT));
}

#[test]
fn idle_rejoin_starts_at_the_floor_without_banked_credit() {
    let mut s = Scheduler::new();
    let a = s.register(1).expect("A");
    let b = s.register(1).expect("B");
    let task_a = s.admit(a).expect("A task");
    let task_b = s.admit(b).expect("B task");

    // A polls once and goes idle: saved service is 1.
    assert_eq!(s.wake(task_a), Wake::Queued);
    let grant = next_for(&mut s, a, task_a);
    s.settle(grant, 1);
    assert_eq!(s.service(a), Some(UNIT));

    // B polls ten ticks while A is idle. With A absent the floor follows B
    // from 1 to 1 + 10 = 11.
    assert_eq!(s.wake(task_b), Wake::Queued);
    let grant = next_for(&mut s, b, task_b);
    s.settle(grant, 10);
    assert_eq!(s.service(b), Some(11 * UNIT));

    // A rejoins at max(saved 1, floor 11) = 11, so the ten idle ticks banked
    // no credit; a saved-service-only policy would give A ten free turns.
    assert_eq!(s.wake(task_a), Wake::Queued);
    assert_eq!(s.service(a), Some(11 * UNIT));
    let grant = next_for(&mut s, a, task_a);
    s.settle(grant, 1);
    assert_eq!(s.service(a), Some(12 * UNIT));
}

#[test]
fn wake_during_grant_requeues_once_and_duplicates_coalesce() {
    let mut s = Scheduler::new();
    let a = s.register(1).expect("A");
    let task = s.admit(a).expect("task");
    assert_eq!(s.wake(task), Wake::Queued);
    assert_eq!(s.wake(task), Wake::AlreadyQueued);
    let grant = next_for(&mut s, a, task);
    assert_eq!(s.wake(task), Wake::Deferred);
    assert_eq!(s.wake(task), Wake::Coalesced);
    // The task is granted, not ready: no second poll can be issued now.
    assert!(s.next_grant().is_none());
    s.settle(grant, 1);
    assert_eq!(s.service(a), Some(UNIT));
    // Exactly one wake was preserved, so exactly one further grant exists.
    let grant = next_for(&mut s, a, task);
    s.settle(grant, 1);
    assert_eq!(s.service(a), Some(2 * UNIT));
    assert!(s.next_grant().is_none());
}

#[test]
fn cancellation_unlinks_without_scanning_and_an_unused_grant_costs_zero() {
    let mut s = Scheduler::new();
    let a = s.register(1).expect("A");
    let first = s.admit(a).expect("first");
    let middle = s.admit(a).expect("middle");
    let last = s.admit(a).expect("last");
    for task in [first, middle, last] {
        assert_eq!(s.wake(task), Wake::Queued);
    }
    // Unlink the middle waiter in O(1); FIFO order keeps first then last.
    assert!(s.cancel(middle));
    let grant = next_for(&mut s, a, first);
    s.settle(grant, 1);
    let grant = next_for(&mut s, a, last);
    s.settle(grant, 1);
    assert!(s.next_grant().is_none());
    assert_eq!(s.service(a), Some(2 * UNIT));

    // A selected winner cancelled before it polls is settled at zero: the
    // one-tick reservation is removed, leaving the two earlier ticks.
    let winner = s.admit(a).expect("winner");
    assert_eq!(s.wake(winner), Wake::Queued);
    let grant = next_for(&mut s, a, winner);
    assert_eq!(s.service(a), Some(3 * UNIT));
    assert!(s.cancel(winner));
    s.settle(grant, 0);
    assert_eq!(s.service(a), Some(2 * UNIT));
    assert!(s.next_grant().is_none());
    assert_eq!(s.wake(winner), Wake::Inert);
    assert_eq!(s.wake(middle), Wake::Inert);
}

#[test]
fn two_outstanding_grants_reconcile_out_of_order() {
    let mut s = Scheduler::new();
    let a = s.register(1).expect("A");
    let first = s.admit(a).expect("first");
    let second = s.admit(a).expect("second");
    assert_eq!(s.wake(first), Wake::Queued);
    assert_eq!(s.wake(second), Wake::Queued);
    let first_grant = next_for(&mut s, a, first);
    assert_eq!(s.service(a), Some(UNIT));
    let second_grant = next_for(&mut s, a, second);
    assert_eq!(s.service(a), Some(2 * UNIT));
    assert!(s.next_grant().is_none());

    // Settle the second grant first: its 5 ticks replace its reservation, so
    // service = first reservation 1 + 5 = 6, not 1 + 1 + 5.
    s.settle(second_grant, 5);
    assert_eq!(s.service(a), Some(6 * UNIT));
    // Then the first grant with 2 ticks: 6 - 1 + 2 = 7, the exact total cost.
    s.settle(first_grant, 2);
    assert_eq!(s.service(a), Some(7 * UNIT));
}

#[test]
fn forced_rebase_subtracts_a_common_offset_and_preserves_order() {
    let mut s = Scheduler::new();
    let a = s.register(1).expect("A");
    let b = s.register(1).expect("B");
    let task_a = s.admit(a).expect("A task");
    let task_b = s.admit(b).expect("B task");

    // Seed A = 3 and B = 5 without letting either leave the ready set while
    // the other is the only backlogged account.
    assert_eq!(s.wake(task_a), Wake::Queued);
    assert_eq!(s.wake(task_b), Wake::Queued);
    let grant = next_for(&mut s, a, task_a);
    s.settle(grant, 3);
    assert_eq!(s.service(a), Some(3 * UNIT));
    assert_eq!(s.wake(task_a), Wake::Queued);
    let grant = next_for(&mut s, b, task_b);
    s.settle(grant, 5);
    assert_eq!(s.service(b), Some(5 * UNIT));
    assert_eq!(s.service(a), Some(3 * UNIT));
    assert_eq!(s.wake(task_b), Wake::Queued);

    // Rebase offset = min(3, 5) = 3: A 0, B 2; the virtual-time floor also
    // drops by 3. Order is unchanged: A (0) still precedes B (2).
    assert!(s.rebase());
    assert_eq!(s.service(a), Some(0));
    assert_eq!(s.service(b), Some(2 * UNIT));
    let grant = next_for(&mut s, a, task_a);
    // No second wake: A leaves contention after this poll (a deferred wake
    // would requeue A at 1 < 2 and A would win again).
    s.settle(grant, 1);
    assert_eq!(s.service(a), Some(UNIT));
    let grant = next_for(&mut s, b, task_b);
    s.settle(grant, 1);
    assert_eq!(s.service(b), Some(3 * UNIT));
}

#[test]
fn a_stale_copied_grant_cannot_settle_the_next_grant_of_the_same_task() {
    let mut s = Scheduler::new();
    let a = s.register(1).expect("A");
    let task = s.admit(a).expect("task");
    assert_eq!(s.wake(task), Wake::Queued);
    let stale = next_for(&mut s, a, task);
    s.settle(stale, 1);
    assert_eq!(s.service(a), Some(UNIT));

    // The same task is granted again. The copy names the same account and
    // task but an old token, exactly the shape Copy hands to a late caller.
    assert_eq!(s.wake(task), Wake::Queued);
    let live = next_for(&mut s, a, task);
    assert_eq!(live.account, stale.account);
    assert_eq!(live.task, stale.task);
    assert_ne!(live.token, stale.token);
    assert_eq!(s.service(a), Some(2 * UNIT));

    // Settling the stale copy changes nothing: no service, no outstanding
    // count, no task state. A design without the token would advance service
    // to 6 and consume the live grant here.
    s.settle(stale, 5);
    assert_eq!(s.service(a), Some(2 * UNIT));
    assert!(
        s.next_grant().is_none(),
        "the live grant is still outstanding"
    );

    // The live grant settles once and exactly once; the duplicate is inert.
    s.settle(live, 3);
    assert_eq!(s.service(a), Some(4 * UNIT));
    s.settle(live, 9);
    assert_eq!(s.service(a), Some(4 * UNIT));
    assert_eq!(s.wake(task), Wake::Queued);
}

#[test]
fn rebase_offsets_by_the_least_contending_service_not_idle_counters() {
    let mut s = Scheduler::new();
    // Registrations fix the ids: `ahead` holds the larger service yet the
    // lower slot, so an order-destroying tie would hand it the grant.
    let saved_high = s.register(1).expect("saved high");
    let ahead = s.register(1).expect("ahead");
    let behind = s.register(1).expect("behind");
    let saved_zero = s.register(1).expect("saved zero");
    assert!(ahead.slot < behind.slot);
    let task_ahead = s.admit(ahead).expect("ahead task");
    let task_behind = s.admit(behind).expect("behind task");
    let task_saved_high = s.admit(saved_high).expect("saved high task");

    // behind polls 25 ticks alone: service 25 and the floor follows to 25.
    assert_eq!(s.wake(task_behind), Wake::Queued);
    let grant = next_for(&mut s, behind, task_behind);
    s.settle(grant, 25);
    assert_eq!(s.service(behind), Some(25 * UNIT));
    assert_eq!(s.vtime, 25 * UNIT);

    // It stays ready at 25 when the account above it joins at the floor 25,
    // wins the tie on its lower slot, polls 75 ticks and idles at 100.
    assert_eq!(s.wake(task_behind), Wake::Queued);
    assert_eq!(s.wake(task_saved_high), Wake::Queued);
    assert_eq!(s.service(saved_high), Some(25 * UNIT));
    let grant = next_for(&mut s, saved_high, task_saved_high);
    s.settle(grant, 75);
    assert_eq!(s.service(saved_high), Some(100 * UNIT));

    // ahead joins at the same floor and polls 15 ticks to 40, then idles and
    // returns ready at 40; behind never moved off 25.
    assert_eq!(s.wake(task_ahead), Wake::Queued);
    let grant = next_for(&mut s, ahead, task_ahead);
    s.settle(grant, 15);
    assert_eq!(s.service(ahead), Some(40 * UNIT));
    assert_eq!(s.wake(task_ahead), Wake::Queued);
    assert_eq!(s.service(ahead), Some(40 * UNIT));
    assert_eq!(s.service(behind), Some(25 * UNIT));

    // Live services are 0 (idle), 25 (ready), 40 (ready), 100 (idle). The
    // least contending service is 25, so the offset is 25 and the ready pair
    // keeps its strict order: behind 0, ahead 15.
    assert!(s.rebase());
    assert_eq!(s.service(behind), Some(0));
    assert_eq!(s.service(ahead), Some(15 * UNIT));
    // Idle saved counters and the floor move by the same offset, so a rejoin
    // still lands where it would have: 100 - 25 = 75, and 0 clamps to 0.
    assert_eq!(s.service(saved_high), Some(75 * UNIT));
    assert_eq!(s.service(saved_zero), Some(0));
    assert_eq!(s.vtime, 0);

    // Order, not the id, decides. The old `highest / 2` fallback used 50,
    // clamped both ready services to 0 and handed this grant to `ahead`.
    let grant = next_for(&mut s, behind, task_behind);
    s.settle(grant, 1);
    assert_eq!(s.service(behind), Some(UNIT));
    assert_eq!(s.service(ahead), Some(15 * UNIT));
}

#[test]
fn unregister_settles_outstanding_grant_as_zero_and_invalidates_handles() {
    let mut s = Scheduler::new();
    let a = s.register(1).expect("A");
    let task = s.admit(a).expect("task");
    assert_eq!(s.wake(task), Wake::Queued);
    let grant = next_for(&mut s, a, task);
    assert_eq!(s.service(a), Some(UNIT));

    assert!(s.unregister(a));
    assert_eq!(s.service(a), None);
    assert_eq!(s.wake(task), Wake::Inert);

    // Reuse the slot with a new generation; the stale grant settles nothing.
    let new_a = s.register(1).expect("new A");
    assert_eq!(new_a.slot, a.slot);
    assert_ne!(new_a.generation, a.generation);
    s.settle(grant, 9);
    assert_eq!(s.service(new_a), Some(0));
    assert!(s.next_grant().is_none());
}

#[test]
fn overflow_rebase_keeps_a_live_account_selectable() {
    let mut s = Scheduler::new();
    let a = s.register(1).expect("A");
    let task = s.admit(a).expect("task");
    assert_eq!(s.wake(task), Wake::Queued);
    let grant = next_for(&mut s, a, task);

    // One weight-1 poll of u64::MAX ticks advances by (2^64 - 1) * 2^64
    // fixed units, which is exactly u64::MAX * 2^64 and still fits u128.
    s.settle(grant, u64::MAX);
    let high = u64::MAX as u128 * UNIT;
    assert_eq!(s.service(a), Some(high));

    // A second maximum poll first reserves one tick, which would overflow.
    // The core rebases the only live account by its full service, so the
    // reservation lands at 1 unit and settlement returns the service to high.
    assert_eq!(s.wake(task), Wake::Queued);
    let grant = next_for(&mut s, a, task);
    assert_eq!(s.service(a), Some(UNIT));
    assert_eq!(s.wake(task), Wake::Deferred);
    s.settle(grant, u64::MAX);
    assert_eq!(s.service(a), Some(high));
    assert_eq!(s.wake(task), Wake::AlreadyQueued);

    // The account is still live and selectable, not permanently disabled.
    let grant = s
        .next_grant()
        .expect("the live account is still selectable");
    assert_eq!(grant.account, a);
    s.settle(grant, 0);
}

/// Deterministic regressions of the production gate adapter
/// (`budget::work::runtime`): owned grants, wake kinds, slots, cancellation
/// races and retirement. Every expectation below is hand-derived from the
/// state machine in `runtime.rs`; no executor or clock participates beyond
/// the guard's monotonic measurement.
mod gate {
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::task::{Poll, Waker};
    use std::time::Duration;

    use super::super::super::{TaskHandle, WorkRoute, now, set_test_clock};
    use super::UNIT;
    use super::runtime::ActivationCell;
    use crate::startup::facade::budget::WorkLane;

    fn one() -> NonZeroU32 {
        NonZeroU32::new(1).expect("one")
    }

    /// One weight-1 Server route with its boot committed.
    fn route(cell: &Arc<ActivationCell>, instance: u64) -> WorkRoute {
        let route = cell
            .stage_server(instance, one())
            .expect("below the account cap");
        cell.commit(route.owner);
        route
    }

    /// Registers one task and acquires it through the one free Worker slot.
    macro_rules! granted {
        ($cell:expr, $route:expr) => {{
            let handle = $cell
                .register($route, WorkLane::Worker)
                .expect("registered");
            let guard = match $cell.acquire(&handle, WorkLane::Worker, &Waker::noop()) {
                Poll::Ready(guard) => guard,
                Poll::Pending => panic!("the single-slot lane selected the only task"),
            };
            (handle, guard)
        }};
    }

    /// Registers `route`'s task and parks it pending behind the held slot.
    fn queued(cell: &Arc<ActivationCell>, route: &WorkRoute) -> TaskHandle {
        let handle = cell.register(route, WorkLane::Worker).expect("registered");
        assert!(matches!(
            cell.acquire(&handle, WorkLane::Worker, &Waker::noop()),
            Poll::Pending
        ));
        handle
    }

    #[test]
    fn owned_grant_settles_once() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 1);
        let (_handle, guard) = granted!(&cell, &route);
        guard.start().finish_ready();
        // Exactly one grant was issued; a stale duplicate settlement is
        // inert, so the grant counter is the deterministic core oracle.
        assert_eq!(cell.counters().grants, 1, "no second grant");
        // The reservation was replaced by the measured cost once. The guard
        // clamps elapsed time, so the settled service is at least one unit
        // (a zero-cost or refunded settlement would leave it below).
        assert!(
            cell.service_of(route.owner).expect("live account") >= UNIT,
            "settled at least the reserved unit"
        );
    }

    #[test]
    fn self_wake_then_ready_is_terminal_before_dispatch() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 2);
        let (handle, guard) = granted!(&cell, &route);
        // A self-wake while Selected is remembered, but the terminal
        // settlement of the Ready poll clears it before the release and
        // redispatch: the task can never requeue itself.
        guard.gate_waker().wake_by_ref();
        guard.start().finish_ready();
        assert_eq!(cell.counters().grants, 1, "no second grant");
        // The task is terminal: the next turn of its handle is inert.
        let inert = match cell.acquire(&handle, WorkLane::Worker, &Waker::noop()) {
            Poll::Ready(guard) => guard,
            Poll::Pending => panic!("a terminal task cannot be requeued"),
        };
        assert!(!inert.start().won(), "terminal wakes are inert");
    }

    #[test]
    fn self_wake_then_panic_is_terminal_before_dispatch() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 3);
        let (_handle, guard) = granted!(&cell, &route);
        guard.gate_waker().wake_by_ref();
        // An unfinished started guard drops exactly as an unwind would:
        // terminal settles once, the pending wake cannot requeue it.
        drop(guard.start());
        assert_eq!(cell.counters().grants, 1, "no second grant");
        // The weight-one account kept at least its reserved unit: the
        // unwind settlement replaced the reservation with the minimum one
        // tick of measured cost, so a zero-cost unwind would have left
        // `Some(0)`. The grant counter proves no requeue happened.
        assert_eq!(cell.counters().grants, 1, "stale settlement is inert");
        assert!(
            cell.service_of(route.owner).expect("live account") >= UNIT,
            "settled at least the reserved unit"
        );
    }

    #[test]
    fn selected_cancel_refunds_and_next_wake_is_single() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 4);
        let (_handle, guard) = granted!(&cell, &route);
        // Cancellation of the unstarted selected grant refunds the reserved
        // tick exactly once (service back to zero, not below).
        drop(guard);
        assert_eq!(cell.service_of(route.owner), Some(0));
        // A later wake of the cancelled task is inert and grants nothing.
        let (_handle, guard) = granted!(&cell, &route);
        drop(guard);
        assert_eq!(cell.counters().grants, 2, "the refund granted once");
        assert_eq!(cell.service_of(route.owner), Some(0));
    }

    #[test]
    fn idle_drop_and_queued_loser_use_no_slot() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 5);
        let idle = cell.register(&route, WorkLane::Worker).expect("registered");
        // An idle task holds no slot and charges nothing on cancellation.
        assert_eq!(cell.service_of(route.owner), Some(0));
        drop(idle);
        assert_eq!(cell.service_of(route.owner), Some(0));
        let (_winner, guard) = granted!(&cell, &route);
        // The queued loser stays pending without a slot of its own.
        let loser = cell.register(&route, WorkLane::Worker).expect("registered");
        assert!(matches!(
            cell.acquire(&loser, WorkLane::Worker, &Waker::noop()),
            Poll::Pending
        ));
        assert_eq!(cell.counters().grants, 1, "the loser was not granted");
        drop(loser);
        drop(guard);
    }

    #[test]
    fn selected_cancel_dispatches_next_worker() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 6);
        let (_winner, guard) = granted!(&cell, &route);
        let loser = queued(&cell, &route);
        // Cancelling the selected winner releases its slot and dispatches
        // the queued loser directly in the release path.
        drop(guard);
        assert!(matches!(
            cell.acquire(&loser, WorkLane::Worker, &Waker::noop()),
            Poll::Ready(_)
        ));
    }

    #[test]
    fn panic_releases_slot_and_dispatches_next() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 7);
        let (_winner, guard) = granted!(&cell, &route);
        let loser = queued(&cell, &route);
        // The unwind simulation: the unfinished polling guard drops, which
        // settles terminal, releases the slot and dispatches the loser.
        drop(guard.start());
        assert!(matches!(
            cell.acquire(&loser, WorkLane::Worker, &Waker::noop()),
            Poll::Ready(_)
        ));
    }

    #[test]
    fn cancel_after_enqueue_cannot_leave_a_stranded_task() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 8);
        let (_winner, guard) = granted!(&cell, &route);
        let loser = queued(&cell, &route);
        // The queued task is cancelled while parked: no entry and no slot
        // remain, so the later release dispatches nothing.
        drop(loser);
        drop(guard);
        assert_eq!(cell.counters().grants, 1, "no stranded selection");
    }

    #[test]
    fn cancel_racing_selection_has_one_owner() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 9);
        let (handle, guard) = granted!(&cell, &route);
        // Handle drop first, then the guard's own refund attempt: exactly
        // one owner refunds; the other transition is inert.
        drop(handle);
        drop(guard);
        assert_eq!(cell.service_of(route.owner), Some(0), "one refund");
        // And the reverse order: the guard refunds, the handle is inert.
        let (handle, guard) = granted!(&cell, &route);
        drop(guard);
        drop(handle);
        assert_eq!(cell.service_of(route.owner), Some(0), "still one refund");
    }

    #[test]
    fn wake_before_selected_poll_is_consumed_once() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 10);
        let (_winner, guard) = granted!(&cell, &route);
        let loser = queued(&cell, &route);
        // A wake while Selected is consumed by the imminent poll: it is not
        // an extra eligibility, so finishing ready dispatches the loser
        // exactly once.
        guard.gate_waker().wake_by_ref();
        guard.start().finish_ready();
        assert_eq!(cell.counters().grants, 2, "the loser, once");
        let _ = cell.acquire(&loser, WorkLane::Worker, &Waker::noop());
    }

    #[test]
    fn wake_during_polling_requeues_once() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 11);
        let (handle, guard) = granted!(&cell, &route);
        let gate_waker = guard.gate_waker();
        // ONE wake BEFORE `start()`: consumed by the imminent poll, never
        // a second eligibility. ONE wake DURING the poll: exactly one
        // pending bit, so `finish_pending` requeues exactly once.
        gate_waker.wake_by_ref();
        let polling = guard.start();
        gate_waker.wake_by_ref();
        polling.finish_pending();
        // The core granted the initial selection AND the one requeued
        // selection dispatched by the release, so the settled total is
        // exactly 2 (one original + exactly one in-poll-wake requeue).
        assert_eq!(
            cell.counters().grants,
            2,
            "one original plus exactly one requeue grant"
        );
        // The requeued selection is already granted: `acquire` claims it,
        // never adding a third grant.
        let again = match cell.acquire(&handle, WorkLane::Worker, &Waker::noop()) {
            Poll::Ready(guard) => guard,
            Poll::Pending => panic!("the requeued task is selected at once"),
        };
        again.start().finish_ready();
        assert_eq!(cell.counters().grants, 2, "no grant beyond the one requeue");
    }

    #[test]
    fn retirement_waits_for_last_grant_and_handle() {
        let cell = Arc::new(ActivationCell::new(1));
        let route = route(&cell, 12);
        let (_handle, guard) = granted!(&cell, &route);
        let polling = guard.start();
        cell.retire(route.owner);
        // The started poll settles against its retiring account: the
        // physical record stays until the grant settles.
        assert!(cell.service_of(route.owner).is_some(), "not yet freed");
        polling.finish_ready();
        assert!(
            cell.service_of(route.owner).is_some(),
            "the handle still pins the account"
        );
        drop(_handle);
        // The last grant settled and the last handle dropped: the account
        // frees and stale owner lookups answer nothing.
        assert_eq!(cell.service_of(route.owner), None, "freed");
    }

    /// DECISION E: two Worker tasks with DETERMINISTIC unequal measured
    /// costs through the ONE `#[cfg(test)]` clock seam: two pinned ticks on
    /// one weight-1 account settle exactly 2 * UNIT, five ticks on the
    /// other exactly 5 * UNIT — the reservation replacement, not a sum.
    #[test]
    fn unequal_worker_costs_settle_exact_measured_ticks() {
        let cell = Arc::new(ActivationCell::new(2));
        let heavy = route(&cell, 13);
        let light = route(&cell, 14);
        let heavy_handle = cell.register(&heavy, WorkLane::Worker).expect("registered");
        let light_handle = cell.register(&light, WorkLane::Worker).expect("registered");
        let first = match cell.acquire(&heavy_handle, WorkLane::Worker, &Waker::noop()) {
            Poll::Ready(guard) => guard,
            Poll::Pending => panic!("two free slots select both tasks"),
        };
        let second = match cell.acquire(&light_handle, WorkLane::Worker, &Waker::noop()) {
            Poll::Ready(guard) => guard,
            Poll::Pending => panic!("two free slots select both tasks"),
        };
        set_test_clock(Some(now()));
        let two = now()
            .checked_add(Duration::from_nanos(2))
            .expect("the test clock advances");
        let polling = first.start();
        set_test_clock(Some(two));
        polling.finish_ready();
        assert_eq!(cell.service_of(heavy.owner), Some(2 * UNIT));
        let five = two
            .checked_add(Duration::from_nanos(5))
            .expect("the test clock advances");
        let seven = five
            .checked_add(Duration::from_nanos(5))
            .expect("the clock advances");
        set_test_clock(Some(five));
        let polling = second.start();
        set_test_clock(Some(seven));
        polling.finish_ready();
        set_test_clock(None);
        assert_eq!(cell.service_of(heavy.owner), Some(2 * UNIT), "unchanged");
        assert_eq!(cell.service_of(light.owner), Some(5 * UNIT));
        drop(heavy_handle);
        drop(light_handle);
    }
}
