//! Deterministic oracle tests for the synchronous scheduler core.
//!
//! Every expected number below is derived by hand from `service = cost / weight`
//! in fixed-point units of `2^64`; costs are explicit, so no clock or runtime
//! participates. The production-adapter fixtures live in [`adapter_tests`]
//! alongside this module.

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
    // light accounts recur exactly once, three times over. The oracle counts
    // exactly 3,079 SETTLED polls; an extra issuance beyond them, or any
    // poll-count bound instead of the service invariant, fails below.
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
