//! Deterministic regressions of the production gate adapter
//! (`budget::work::runtime`): owned grants, wake kinds, slots, cancellation
//! races and retirement, plus the DECISION D fairness and remainder
//! fixtures over the SAME real adapter. Every expectation below is
//! hand-derived from the state machine in `runtime.rs` and the core
//! rotation bound in `mod.rs`; no executor participates, and the ONE
//! `#[cfg(test)]` clock seam pins every measured cost. These fixtures own
//! their LOCAL cells, so no process-global generation state participates;
//! the `spawn_with_role`-level receipts live in
//! `runtime::tests::work::poll_gate_production`.

use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use super::super::{OwnedPollGuard, TaskHandle, WorkRoute, now, set_test_clock};
use super::UNIT;
use super::runtime::ActivationCell;
use crate::network::observe::SinkContext;
use crate::startup::facade::budget::{Owner, WorkLane};

use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Context;

// Keep the real wrapper alive across calls and observe both ends of its Arc.
fn probe(route: WorkRoute) -> impl FnMut(&Waker, Owner) -> (Arc<Waker>, Waker) {
    let cell = Arc::clone(&route.cell);
    let inner = std::rc::Rc::new(RefCell::new(None));
    let captured = inner.clone();
    let pending = std::future::poll_fn(move |cx| {
        captured.replace(Some(cx.waker().clone()));
        Poll::<()>::Pending
    });
    let mut future = Box::pin(
        SinkContext::from_sink_option(None)
            .for_work(Some(route))
            .wrap_gated(pending, WorkLane::Worker),
    );
    move |outer, expected| {
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(outer))
                .is_pending()
        );
        let gate = inner.take().expect("inner was polled this turn");
        assert!(!gate.will_wake(outer));
        let (task, cached) = future.gated_task();
        let (owner, stored) = cell.task_snapshot(task);
        assert_eq!(owner, expected);
        assert!(Arc::ptr_eq(cached, &stored));
        (stored, gate)
    }
}

/// A real executor: `will_wake` of two no-op wakers is not reliable across codegen units.
#[derive(Default)]
struct Flag(AtomicUsize);
impl std::task::Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn repeated_live_polls_use_indexed_first_last_and_unmatched_routes() {
    let outer = Waker::from(Arc::new(Flag::default()));
    let cell = Arc::new(ActivationCell::new(1));
    let servers: Vec<_> = (1..=64u8)
        .map(|n| {
            let server = cell
                .stage_server_keyed(Some([n; 32]), u64::from(n), one())
                .unwrap();
            cell.commit(server.owner);
            server
        })
        .collect();
    for server in [&servers[0], &servers[63]] {
        let mut poll = probe(server.clone());
        let (cached, _) = poll(&outer, server.owner);
        let (owners, keys) = cell.reads();
        for _ in 0..4 {
            assert!(Arc::ptr_eq(&cached, &poll(&outer, server.owner).0));
        }
        assert_eq!(cell.reads(), (owners + 4, keys));
    }
    for (key, owner) in [
        (1, servers[0].owner),
        (64, servers[63].owner),
        (0, Owner::Client),
    ] {
        let client = cell.stage_client(Some([key; 32]));
        cell.commit(Owner::Client);
        let mut poll = probe(client);
        let (cached, _) = poll(&outer, owner);
        let before = cell.counters();
        let (owners, keys) = cell.reads();
        for _ in 0..4 {
            assert!(Arc::ptr_eq(&cached, &poll(&outer, owner).0));
        }
        // Routability and post-Pending refresh each resolve both indexes.
        assert_eq!(cell.reads(), (owners + 8, keys + 8));
        assert_eq!(cell.counters().registrations, before.registrations);
        assert_eq!(cell.counters().grants, before.grants + 4);
    }
}

#[test]
fn captured_gate_waker_notifies_only_the_replacement_executor() {
    let cell = Arc::new(ActivationCell::new(1));
    let mut poll = probe(route(&cell, 103, one()));
    let old = Arc::new(Flag::default());
    let new = Arc::new(Flag::default());
    let (first, gate) = poll(&Waker::from(old.clone()), Owner::Server(103));
    let (second, _) = poll(&Waker::from(new.clone()), Owner::Server(103));
    assert!(!Arc::ptr_eq(&first, &second));
    gate.wake();
    assert_eq!(old.0.load(Ordering::SeqCst), 0);
    assert_eq!(new.0.load(Ordering::SeqCst), 1);
}

#[test]
fn live_client_migrates_home_before_server_slot_reuse() {
    let outer = Waker::from(Arc::new(Flag::default()));
    let cell = Arc::new(ActivationCell::new(1));
    let key = Some([9; 32]);
    let client = cell.stage_client(key);
    cell.commit(Owner::Client);
    let server = cell.stage_server_keyed(key, 102, one()).unwrap();
    let slot = cell.indexed_slot(server.owner).unwrap();
    assert_eq!(cell.key_slot([9; 32]), None);
    let mut poll = probe(client);
    let (cached, _) = poll(&outer, Owner::Client);
    cell.commit(server.owner);
    poll(&outer, server.owner);
    assert_eq!(cell.key_slot([9; 32]), Some(slot));
    drop(server);
    assert_eq!(cell.key_slot([9; 32]), None);
    assert_eq!(cell.indexed_slot(Owner::Server(102)), None);
    poll(&outer, Owner::Client);
    let replacement = cell.stage_server_keyed(Some([8; 32]), 104, one()).unwrap();
    cell.commit(replacement.owner);
    assert_eq!(cell.indexed_slot(replacement.owner), Some(slot));
    assert_eq!(cell.indexed_slot(Owner::Server(102)), None);
    assert!(Arc::ptr_eq(&cached, &poll(&outer, Owner::Client).0));
    assert_eq!(cell.counters().registrations, 1);
}

fn one() -> NonZeroU32 {
    NonZeroU32::new(1).expect("one")
}

fn weight(weight: u32) -> NonZeroU32 {
    NonZeroU32::new(weight).expect("a positive test weight")
}

/// One Server route with its boot committed, at the given weight.
fn route(cell: &Arc<ActivationCell>, instance: u64, weight: NonZeroU32) -> WorkRoute {
    let route = cell
        .stage_server(instance, weight)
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
        let guard = match $cell.acquire(&handle, WorkLane::Worker, Waker::noop()) {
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
        cell.acquire(&handle, WorkLane::Worker, Waker::noop()),
        Poll::Pending
    ));
    handle
}

#[test]
fn owned_grant_settles_once() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 1, one());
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
    let route = route(&cell, 2, one());
    let (handle, guard) = granted!(&cell, &route);
    // A self-wake while Selected is remembered, but the terminal
    // settlement of the Ready poll clears it before the release and
    // redispatch: the task can never requeue itself.
    guard.gate_waker().wake_by_ref();
    guard.start().finish_ready();
    assert_eq!(cell.counters().grants, 1, "no second grant");
    // The task is terminal: the next turn of its handle is inert.
    let inert = match cell.acquire(&handle, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("a terminal task cannot be requeued"),
    };
    assert!(!inert.start().won(), "terminal wakes are inert");
}

#[test]
fn self_wake_then_panic_is_terminal_before_dispatch() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 3, one());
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
    let route = route(&cell, 4, one());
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
    let route = route(&cell, 5, one());
    let idle = cell.register(&route, WorkLane::Worker).expect("registered");
    // An idle task holds no slot and charges nothing on cancellation.
    assert_eq!(cell.service_of(route.owner), Some(0));
    drop(idle);
    assert_eq!(cell.service_of(route.owner), Some(0));
    let (_winner, guard) = granted!(&cell, &route);
    // The queued loser stays pending without a slot of its own.
    let loser = cell.register(&route, WorkLane::Worker).expect("registered");
    assert!(matches!(
        cell.acquire(&loser, WorkLane::Worker, Waker::noop()),
        Poll::Pending
    ));
    assert_eq!(cell.counters().grants, 1, "the loser was not granted");
    drop(loser);
    drop(guard);
}

#[test]
fn selected_cancel_dispatches_next_worker() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 6, one());
    let (_winner, guard) = granted!(&cell, &route);
    let loser = queued(&cell, &route);
    // Cancelling the selected winner releases its slot and dispatches
    // the queued loser directly in the release path.
    drop(guard);
    assert!(matches!(
        cell.acquire(&loser, WorkLane::Worker, Waker::noop()),
        Poll::Ready(_)
    ));
}

#[test]
fn panic_releases_slot_and_dispatches_next() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 7, one());
    let (_winner, guard) = granted!(&cell, &route);
    let loser = queued(&cell, &route);
    // The unwind simulation: the unfinished polling guard drops, which
    // settles terminal, releases the slot and dispatches the loser.
    drop(guard.start());
    assert!(matches!(
        cell.acquire(&loser, WorkLane::Worker, Waker::noop()),
        Poll::Ready(_)
    ));
}

#[test]
fn cancel_after_enqueue_cannot_leave_a_stranded_task() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 8, one());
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
    let route = route(&cell, 9, one());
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

/// Separate oracle points for the two wake kinds: ONE wake BEFORE
/// `start()` is consumed by the imminent poll (no extra grant at that
/// point), and ONE wake DURING the poll requeues exactly once (exactly
/// one extra grant after the settle). A driver that granted on the
/// pre-start wake, or requeued twice on the in-poll wake, fails.
#[test]
fn wake_before_selected_poll_is_consumed_once() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 10, one());
    let (_winner, guard) = granted!(&cell, &route);
    let loser = queued(&cell, &route);
    // A wake while Selected is consumed by the imminent poll: it is not
    // an extra eligibility, so finishing ready dispatches the loser
    // exactly once.
    guard.gate_waker().wake_by_ref();
    guard.start().finish_ready();
    assert_eq!(cell.counters().grants, 2, "the loser, once");
    let _ = cell.acquire(&loser, WorkLane::Worker, Waker::noop());
}

#[test]
fn wake_during_polling_requeues_once() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 11, one());
    let (handle, guard) = granted!(&cell, &route);
    let gate_waker = guard.gate_waker();
    // ONE wake BEFORE `start()`: consumed by the imminent poll, never
    // a second eligibility. ONE wake DURING the poll: exactly one
    // pending bit, so `finish_pending` requeues exactly once.
    gate_waker.wake_by_ref();
    let polling = guard.start();
    // ORACLE POINT 1: the pre-start wake granted nothing extra — the
    // poll consumed it, so the counter still shows only the selection.
    assert_eq!(
        cell.counters().grants,
        1,
        "the pre-start wake is not an extra grant"
    );
    gate_waker.wake_by_ref();
    polling.finish_pending();
    // ORACLE POINT 2: the in-poll wake requeued exactly once, so the
    // release dispatched exactly ONE extra grant (one original + one).
    assert_eq!(
        cell.counters().grants,
        2,
        "one original plus exactly one requeue grant"
    );
    // The requeued selection is already granted: `acquire` claims it,
    // never adding a third grant.
    let again = match cell.acquire(&handle, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the requeued task is selected at once"),
    };
    again.start().finish_ready();
    assert_eq!(cell.counters().grants, 2, "no grant beyond the one requeue");
}

#[test]
fn retirement_waits_for_last_grant_and_handle() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 12, one());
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
    let heavy = route(&cell, 13, one());
    let light = route(&cell, 14, one());
    let heavy_handle = cell.register(&heavy, WorkLane::Worker).expect("registered");
    let light_handle = cell.register(&light, WorkLane::Worker).expect("registered");
    let first = match cell.acquire(&heavy_handle, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("two free slots select both tasks"),
    };
    let second = match cell.acquire(&light_handle, WorkLane::Worker, Waker::noop()) {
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

/// Pins the test clock and drives `polls` unit-cost covered polls through
/// the REAL adapter and core, following the HAND-DERIVED weighted
/// sequence: the caller hands over the already-selected opening grant
/// (index 0), and each later index must acquire the exact handle the
/// weighted dispatcher selected at the previous release (`Ready`, never a
/// retry). Every turn except the LAST wakes its own gate waker DURING
/// `Polling` exactly once and finishes pending, exercising both the
/// wake-pending requeue and the weighted dispatch; the LAST turn settles
/// `Ready` with NO wake, so the release dispatches nothing beyond the
/// counted oracle and all `polls` grants are SETTLED (none outstanding).
fn drive_weighted_polls(
    cell: &Arc<ActivationCell>,
    first_grant: Option<OwnedPollGuard>,
    handles: &[TaskHandle],
    expected: &dyn Fn(usize) -> usize,
    polls: usize,
) {
    let last = polls - 1;
    let mut carried = first_grant;
    for index in 0..polls {
        let guard = match carried.take() {
            Some(guard) => guard, // the pre-selected opening grant
            None => {
                match cell.acquire(&handles[expected(index)], WorkLane::Worker, Waker::noop()) {
                    Poll::Ready(guard) => guard,
                    Poll::Pending => panic!("grant {index}: wrong handle selected"),
                }
            }
        };
        let gate_waker = guard.gate_waker();
        set_test_clock(Some(Instant::now()));
        let polling = guard.start();
        let ticked = now()
            .checked_add(Duration::from_nanos(1))
            .expect("the test clock advances");
        set_test_clock(Some(ticked));
        if index == last {
            // The final turn settles Ready: no wake, so the release
            // never dispatches a grant beyond the hand-derived oracle.
            polling.finish_ready();
        } else {
            // The ONE wake DURING Polling: exactly one pending bit, so
            // the settle requeues once and the release dispatches the
            // next weighted-eligible grant.
            gate_waker.wake_by_ref();
            polling.finish_pending();
        }
    }
    set_test_clock(None);
}

/// DECISION D: the production-adapter fairness fixture over the SAME core.
/// Three accounts of weights 1024, 1, 1 and unit-cost Worker polls: the
/// hand-derived oracle for 3,079 SETTLED polls (the opening heavy tie win
/// plus three full rotations of 1,026) is exactly 3,073/3/3 settled
/// service; round-robin, a poll-count scheduler, an extra final issuance,
/// or truncation without the remainder carry, all fail.
#[test]
fn adapter_fairness_rotation_matches_the_core_oracle() {
    let cell = Arc::new(ActivationCell::new(1));
    let heavy = route(&cell, 21, weight(1024));
    let light_b = route(&cell, 22, one());
    let light_c = route(&cell, 23, one());
    let heavy_handle = cell.register(&heavy, WorkLane::Worker).expect("registered");
    let b_handle = cell
        .register(&light_b, WorkLane::Worker)
        .expect("registered");
    let c_handle = cell
        .register(&light_c, WorkLane::Worker)
        .expect("registered");
    // Opening heavy grant selected first; B and C queue once while heavy
    // holds the single slot (never by acquiring all before selection).
    let first_grant = match cell.acquire(&heavy_handle, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the free slot selected the weight-1024 account at once"),
    };
    assert!(
        matches!(
            cell.acquire(&b_handle, WorkLane::Worker, Waker::noop()),
            Poll::Pending
        ),
        "B queues behind the heavy grant"
    );
    assert!(
        matches!(
            cell.acquire(&c_handle, WorkLane::Worker, Waker::noop()),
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
    // 3,079 polls SETTLED (the driver ran exactly that many); the release
    // after the last settle selected the next waiter once, so the ISSUED
    // count is one more: a selected-unstarted reservation, not a settled poll.
    assert_eq!(
        cell.counters().grants,
        3080,
        "3,079 settled plus one selected"
    );
    // Dropping the handles cancels that selected task and refunds its
    // reservation: only settled service remains in the oracle below.
    drop(handles);
    assert_eq!(cell.service_of(heavy.owner), Some(3073 * (UNIT / 1024)));
    assert_eq!(cell.service_of(light_b.owner), Some(3 * UNIT));
    assert_eq!(cell.service_of(light_c.owner), Some(3 * UNIT));
    cell.retire(heavy.owner);
    cell.retire(light_b.owner);
    cell.retire(light_c.owner);
    assert_eq!(
        cell.service_of(heavy.owner),
        None,
        "the heavy account freed"
    );
    assert_eq!(cell.service_of(light_b.owner), None, "B freed");
    assert_eq!(cell.service_of(light_c.owner), None, "C freed");
}

/// DECISION D (remainder): three SETTLED one-tick polls at weight 3
/// accumulate EXACTLY one UNIT through the production adapter, via the
/// SAME driver (opening grant selected; earlier turns requeue via the
/// during-poll wake; the final turn settles Ready with no wake). A driver
/// that dispatches a fourth grant after the third poll fails the exact
/// counters; losing the fractional carry fails the UNIT equality.
#[test]
fn adapter_weight_three_remainder_accumulates_exactly_unit() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 24, weight(3));
    let handle = cell.register(&route, WorkLane::Worker).expect("registered");
    let first_grant = match cell.acquire(&handle, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the free slot selected the only task at once"),
    };
    drive_weighted_polls(
        &cell,
        Some(first_grant),
        std::slice::from_ref(&handle),
        &|_| 0,
        3,
    );
    assert_eq!(cell.counters().grants, 3, "exactly three settled grants");
    assert_eq!(
        cell.service_of(route.owner),
        Some(UNIT),
        "the remainder carry makes three weight-3 ticks exactly one UNIT"
    );
    // Retire the account explicitly BEFORE checking its disappearance:
    // retirement waits for the last handle, and a stale lookup that still
    // answered would hide a leaked core account.
    cell.retire(route.owner);
    drop(handle);
    assert_eq!(cell.service_of(route.owner), None, "the account freed");
}

/// A handle dropped while its poll runs leaves nobody to poll the task
/// again: the Pending settlement is terminal and frees the only slot, so a
/// woken, abandoned task can never be granted it again.
#[test]
fn a_handle_dropped_while_polling_frees_the_slot_at_a_pending_settlement() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 30, one());
    let (handle, guard) = granted!(&cell, &route);
    let waker = guard.gate_waker();
    let polling = guard.start();
    // A wake during the poll would requeue the task at a Pending settlement.
    waker.wake_by_ref();
    drop(handle);
    polling.finish_pending();
    // Panics inside the macro when the abandoned task still holds the slot.
    let (next, next_guard) = granted!(&cell, &route);
    drop(next_guard);
    drop(next);
    assert_eq!(cell.active_roots(), 0, "the abandoned record was reclaimed");
}

/// A Host record whose account unregistered while its poll ran (retired,
/// handle dropped) is reclaimed by the settlement; nothing else could.
#[test]
fn a_host_record_of_an_unregistered_account_is_reclaimed_at_its_settlement() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 31, one());
    let handle = cell.register(&route, WorkLane::Host).expect("registered");
    let guard = match cell.acquire(&handle, WorkLane::Host, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the Host lane is never queued"),
    };
    let polling = guard.start();
    assert!(polling.won(), "the Host poll started");
    cell.retire(route.owner);
    drop(handle);
    polling.finish_pending();
    assert_eq!(cell.active_roots(), 0, "the Host record was reclaimed");
}

/// A gate waker an application keeps holds its cell weakly: it never pins
/// a reset generation, and waking it after the cell is gone is inert.
#[test]
fn a_retained_gate_waker_does_not_pin_the_cell() {
    let cell = Arc::new(ActivationCell::new(1));
    let route = route(&cell, 32, one());
    let (handle, guard) = granted!(&cell, &route);
    let retained = guard.gate_waker();
    drop(guard);
    drop(handle);
    drop(route);
    let weak = Arc::downgrade(&cell);
    drop(cell);
    assert!(weak.upgrade().is_none(), "no waker keeps the cell alive");
    retained.wake_by_ref();
}
