//! The queued-start migration regression, extracted into a nested module.

use super::*;

/// ORACLE (case 7b), hand-derived: the queued-task migration-on-Server-start
/// regression. D activates and commits the gate; the keyed Client K stages
/// BEFORE any K Server, so both Worker tasks join the shared Client class
/// (weight 1: a 3-tick settle is EXACTLY 3*floor(UNIT/1) = 3*UNIT; on K,
/// weight 3, EXACTLY floor(3*UNIT/3) = UNIT). Task1 takes the sole Worker
/// slot, polls in flight, and takes ONE gate wake mid-poll (pending bit +
/// core wake). Task2 acquires Pending: queued
/// behind the held slot. Committing keyed Server K (weight 3) runs
/// `migrate_clients_locked`: task2 (Queued) moves to K with its queued
/// eligibility preserved (cancel + re-admit + wake, still ONE outstanding
/// grant), while task1 (Polling) keeps its ORIGINAL class grant; the
/// post-commit dispatch cannot grant (the slot is held). Task1's poll
/// settles EXACTLY 3 ticks after K's activation (one pinned instant; the
/// commit reads no clock) on the ORIGINAL class account — 3*UNIT there —
/// and the pending wake keeps the settlement nonterminal (`settle_locked`
/// mirrors Queued, then `refresh_keyed_route_locked` migrates task1 onto K
/// under the same lock). The release dispatch grants EXACTLY once more,
/// selecting task2 first (its eligibility moved to K before task1's
/// migration, so it is the earlier core task on the account).
/// Task2 then task1 settle 3 ticks each on K: K = 2*UNIT, the class stays
/// readable at exactly 3*UNIT, grants = initial + one dispatch per settle
/// round, registrations still 2 — no wake loss, no double grant, no double
/// settle.
#[test]
fn committed_key_server_migrates_queued_task_without_wake_loss_or_double_grant() {
    let key = [0xB9u8; 32];
    let cell = Arc::new(ActivationCell::new(1));
    let unrelated =
        cell.stage_server(90, weight(1)).expect("the unrelated Server D activates the gate");
    cell.commit(unrelated.owner);
    let client = cell.stage_client(Some(key));
    cell.commit(Owner::Client);
    let task1 = cell.register(&client, WorkLane::Worker).expect("task1 registers on the class");
    let task2 = cell.register(&client, WorkLane::Worker).expect("task2 registers on the class");
    let guard1 = match cell.acquire(&task1, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the sole Worker slot granted task1 at once"),
    };
    assert!(
        matches!(cell.acquire(&task2, WorkLane::Worker, Waker::noop()), Poll::Pending),
        "task2 queued behind the held slot"
    );
    // Task1 polls in flight; ONE gate wake lands mid-poll (pending wake).
    let waker = guard1.gate_waker();
    let start = Instant::now();
    set_test_clock(Some(start));
    let polling = guard1.start();
    waker.wake_by_ref();
    let server_k = cell
        .stage_server_keyed(Some(key), 91, weight(3))
        .expect("the keyed Server K stages");
    cell.commit(server_k.owner);
    let before = cell.counters();
    assert_eq!(before.grants, 1, "the commit granted nothing: the only slot is held");
    assert_eq!(before.registrations, 2, "migration never re-registers a record");
    assert_eq!(cell.service_of(Owner::Client), Some(UNIT), "the reserved one-tick grant is visible before settlement");
    assert_eq!(cell.service_of(server_k.owner), Some(0), "K was charged nothing yet");
    // Settle EXACTLY 3 ticks after K's activation (the commit reads no
    // clock): the charge lands on the ORIGINAL class account, the pending
    // wake keeps the settlement nonterminal, and the refresh moves task1
    // onto K under this same lock.
    let ticked = start.checked_add(Duration::from_nanos(3)).expect("the test clock advances");
    set_test_clock(Some(ticked));
    polling.finish_pending();
    set_test_clock(None);
    let after = cell.counters();
    assert_eq!(after.grants, 2, "the release dispatch granted exactly once more");
    assert_eq!(after.registrations, 2, "migration never re-registers the records");
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(3 * UNIT),
        "task1's three weight-1 ticks settled exactly on the ORIGINAL class account"
    );
    assert_eq!(cell.service_of(server_k.owner), Some(0), "task1's settle never charged K");
    // The dispatch selected task2 first: its queued eligibility migrated to
    // K before task1's in-flight migration.
    let guard2 = match cell.acquire(&task2, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the migrated queued task2 was granted first on K"),
    };
    settle_exactly(guard2, 3, false);
    let guard1 = match cell.acquire(&task1, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the migrated in-flight task1 was granted next on K"),
    };
    settle_exactly(guard1, 3, false);
    let counters = cell.counters();
    assert_eq!(counters.grants, 3, "initial grant + one dispatch per settle round, no extra");
    assert_eq!(counters.registrations, 2, "exactly two registrations, never re-registered");
    assert_eq!(
        cell.service_of(server_k.owner),
        Some(2 * UNIT),
        "both weight-3 three-tick settles charged K exactly one UNIT each"
    );
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(3 * UNIT),
        "the old class account stays readable and exact after both migrations"
    );
    drop(task1);
    drop(task2);
}
