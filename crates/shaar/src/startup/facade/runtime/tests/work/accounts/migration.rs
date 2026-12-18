//! The queued-start migration regression, extracted into a nested module.

use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;

use crate::startup::facade::budget::work::runtime::arm_cell_rebuild_hold;

/// A counting executor waker backed DIRECTLY by an `Arc<AtomicUsize>` (the
/// requested shape). The migration dispatches forward the stored outer
/// waker of a queued task, so the exact number of forwarded wakes is
/// observable — `Waker::noop` would silently swallow them.
struct CountingWaker(Arc<AtomicUsize>);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Returns the shared wake counter and the waker backed by it.
fn counting_waker() -> (Arc<AtomicUsize>, Waker) {
    let counter = Arc::new(AtomicUsize::new(0));
    let waker = Waker::from(Arc::new(CountingWaker(Arc::clone(&counter))));
    (counter, waker)
}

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
/// grant; the eligibility is proven by the dispatch selecting task2 first
/// and forwarding its stored executor waker EXACTLY once), while task1
/// (Polling) keeps its ORIGINAL class grant; the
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
    let unrelated = cell
        .stage_server(90, weight(1))
        .expect("the unrelated Server D activates the gate");
    cell.commit(unrelated.owner);
    let client = cell.stage_client(Some(key));
    cell.commit(Owner::Client);
    let task1 = cell
        .register(&client, WorkLane::Worker)
        .expect("task1 registers on the class");
    let task2 = cell
        .register(&client, WorkLane::Worker)
        .expect("task2 registers on the class");
    let guard1 = match cell.acquire(&task1, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the sole Worker slot granted task1 at once"),
    };
    let (wakes, executor) = counting_waker();
    let queued = matches!(
        cell.acquire(&task2, WorkLane::Worker, &executor),
        Poll::Pending
    );
    assert!(queued, "task2 queued behind the held slot");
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
    assert_eq!(
        before.grants, 1,
        "the commit granted nothing: the only slot is held"
    );
    assert_eq!(
        before.registrations, 2,
        "migration never re-registers a record"
    );
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(UNIT),
        "the reserved one-tick grant is visible before settlement"
    );
    assert_eq!(
        cell.service_of(server_k.owner),
        Some(0),
        "K was charged nothing yet"
    );
    // Settle EXACTLY 3 ticks after K's activation (the commit reads no
    // clock): the charge lands on the ORIGINAL class account, the pending
    // wake keeps the settlement nonterminal, and the refresh moves task1
    // onto K under this same lock. The release dispatch then grants task2
    // (the least-service account is K at zero, FIFO task2 first) and
    // forwards task2's stored executor waker EXACTLY once.
    let ticked = start
        .checked_add(Duration::from_nanos(3))
        .expect("the test clock advances");
    set_test_clock(Some(ticked));
    polling.finish_pending();
    set_test_clock(None);
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        1,
        "the migration dispatch woke the migrated queued task's executor exactly once"
    );
    let after = cell.counters();
    assert_eq!(
        after.grants, 2,
        "the release dispatch granted exactly once more"
    );
    assert_eq!(
        after.registrations, 2,
        "migration never re-registers the records"
    );
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(3 * UNIT),
        "task1's three weight-1 ticks settled exactly on the ORIGINAL class account"
    );
    // ORACLE: the dispatch's one grant on K (weight 3) reserves exactly one
    // tick of fixed-point virtual service: floor(UNIT/3) with carry 1
    // (`Account::advance(1)` on the fresh weight-3 account), visible until
    // task2's settlement replaces the reservation.
    assert_eq!(
        cell.service_of(server_k.owner),
        Some(UNIT / 3),
        "the dispatch reservation of one grant at weight 3 is exactly floor(UNIT/3)"
    );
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
    assert_eq!(
        counters.grants, 3,
        "initial grant + one dispatch per settle round, no extra"
    );
    assert_eq!(
        counters.registrations, 2,
        "exactly two registrations, never re-registered"
    );
    assert_eq!(
        cell.service_of(server_k.owner),
        Some(2 * UNIT),
        "both weight-3 three-tick settles charged K exactly one UNIT each"
    );
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        1,
        "no further executor wake: the later grants were taken explicitly"
    );
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(3 * UNIT),
        "the old class account stays readable and exact after both migrations"
    );
    drop(task1);
    drop(task2);
}

// --- Reset/install interleaving over the production generation API (the
// same parent file owns the remaining keyed-account regressions; this test
// lives here to keep both files under the per-file line cap).

/// Builds the fully qualified name of this module's `*_child` test. The
/// glob-imported `child_name` from the parent `accounts` module composes
/// `...::accounts::{test}_child`, which does not match the nested child
/// tests declared in this module.
fn migration_child_name(test: &str) -> String {
    format!("startup::facade::runtime::tests::work::accounts::migration::{test}_child")
}

/// ORACLE (reset/install interleaving, child, DETERMINISTIC overlap):
/// `reset_activation` replaces the generation cell with a FRESH INACTIVE one
/// while the installed thread total survives; a CONCURRENT equal-total
/// Client-weight install WAITS BEHIND the reset's held `CONFIGURED_TOTAL`+
/// `WORK` locks (the test-only cell-rebuild hold parks the reset strictly
/// INSIDE its critical section, proven by the entered receipt, so the
/// installer spawned afterwards can only run after the reset's locks
/// release — it can never observe a half-reset cell). After both complete,
/// the installer's weight 2 applies to the SURVIVING fresh cell before any
/// Client account exists, and a Client account created then settles a
/// two-tick poll at EXACTLY one UNIT (2 ticks at weight 2), proving no
/// stale weight and no stale cell survived the overlap.
#[test]
fn reset_then_equal_reinstall_runs_on_a_fresh_generation_cell() {
    run_child(
        &migration_child_name("reset_then_equal_reinstall_runs_on_a_fresh_generation_cell"),
        "accounts-reset-install",
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn reset_then_equal_reinstall_runs_on_a_fresh_generation_cell_child() {
    marker("accounts-reset-install");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the totals install succeeds");
    let server = work::admit_role(Some(WorkRole::ServerKeyed {
        key: PeerKey::of(&Identity::from_seed([0xCBu8; 32])),
        explicit_weight: Some(weight(1)),
    }))
    .expect("the keyed Server admits")
    .expect("the explicit-weight Server routes");
    work::commit(Some(&server));
    let cell = Arc::clone(&server.cell);
    let task = cell
        .register(&server, WorkLane::Worker)
        .expect("registered");
    let guard = match cell.acquire(&task, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the sole Worker slot granted at once"),
    };
    settle_exactly(guard, 1, false);
    assert_eq!(work::counters().allocations, 1, "one activation");
    assert_eq!(work::service_total(), UNIT, "one weight-1 tick settled");
    // Arm the test-only cell-rebuild hold: the reset's cell rebuild runs
    // through `ActivationCell::with_client_weight` STRICTLY INSIDE the
    // reset's `CONFIGURED_TOTAL`+`WORK` critical section.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    arm_cell_rebuild_hold(Some((entered_tx, release_rx)));
    // The reset runs on its own thread and parks inside its critical
    // section; the entered receipt proves it holds BOTH locks.
    let reset = std::thread::spawn(work::reset_activation);
    entered_rx
        .recv()
        .expect("the reset entered its cell rebuild inside its locks");
    // The reset provably holds `CONFIGURED_TOTAL`+`WORK`; arm the
    // install-attempt receipt seam, then spawn the concurrent equal-total
    // install. Its `install_total_checked` `try_lock`s the `CONFIGURED_TOTAL`
    // the reset still holds, observes `TryLockError::WouldBlock` and sends
    // the receipt BEFORE parking on the blocking lock.
    let (attempt_tx, attempt_rx) = std::sync::mpsc::channel();
    work::arm_install_attempt_receipt(Some(attempt_tx));
    let install = std::thread::spawn(|| {
        ProgramBudget::install_with_client_weight(totals(None, Some(4)), weight(2))
            .expect("the equal-total Client-weight install shares")
    });
    // The receipt proves the installer actually reached the contended lock
    // (not merely that it was spawned); it is now deterministically parked
    // waiting behind the reset's held `CONFIGURED_TOTAL`+`WORK` locks and can
    // never observe any intermediate state — the lock order serializes them.
    attempt_rx
        .recv()
        .expect("the installer observed the reset's held CONFIGURED_TOTAL lock");
    work::arm_install_attempt_receipt(None);
    // Open the hold: the reset finishes its rebuild FIRST (it reads the
    // installed weight as it stands — no weight yet, so the fresh cell
    // keeps the stored default), THEN the installer proceeds on the SAME
    // fresh cell and applies weight 2 before any Client account exists.
    // Neither side may observe a half state — the shared lock order
    // serializes them behind the reset's critical section.
    release_tx.send(()).expect("the reset hold opens");
    reset.join().expect("the reset thread joins cleanly");
    install.join().expect("the install thread joins cleanly");
    assert_eq!(
        work::counters(),
        GateCounters::default(),
        "the reset replaced the cell and the install activated nothing"
    );
    assert_eq!(work::service_total(), 0, "no service survives the reset");
    assert_eq!(
        installed_client_weight(),
        Some(weight(2)),
        "the concurrent install published exactly the Client-class weight 2"
    );
    // The next role runs on the RESET generation's cell.
    let next = work::admit_role(Some(WorkRole::ServerKeyed {
        key: PeerKey::of(&Identity::from_seed([0xCBu8; 32])),
        explicit_weight: Some(weight(1)),
    }))
    .expect("the keyed Server admits")
    .expect("the explicit-weight Server routes");
    work::commit(Some(&next));
    let next_cell = Arc::clone(&next.cell);
    assert!(
        !Arc::ptr_eq(&cell, &next_cell),
        "the reset replaced the generation cell"
    );
    // A Client account created AFTER the overlap inherits the weight 2 the
    // waiting installer applied to the SURVIVING fresh cell (never to a
    // half-reset one).
    let client = work::admit_role(Some(WorkRole::ClientKeyed {
        key: PeerKey::of(&Identity::from_seed([0xC9u8; 32])),
    }))
    .expect("the unmatched keyed Client admits")
    .expect("the unmatched keyed Client routes");
    assert_eq!(client.owner, Owner::Client, "the Client resolves the class");
    work::commit(Some(&client));
    let client_task = next_cell
        .register(&client, WorkLane::Worker)
        .expect("registered on the reset cell");
    let client_guard = match next_cell.acquire(&client_task, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the fresh cell's slot was free"),
    };
    // A two-tick settle at weight 2 charges EXACTLY one UNIT
    // (2 * floor(UNIT/2) == UNIT): a stale weight-1 cell (or a stale
    // weight-1 Client account) would charge 2*UNIT and fail.
    settle_exactly(client_guard, 2, false);
    assert_eq!(
        next_cell.counters().allocations,
        1,
        "the fresh cell activated exactly once"
    );
    assert_eq!(
        work::service_total(),
        UNIT,
        "the fresh cell's Client settled two ticks at weight 2: exactly UNIT"
    );
    drop(task);
    drop(client_task);
}

/// ORACLE (M2, keyed-Client charging), in-process like the migration
/// regression above, hand-derived: (a) a keyed Client K staged AFTER its
/// same-key Server K (weight 1) committed resolves the SERVER account at
/// stage (`committed_server_owner_of_key`) and again at registration
/// (`route_owner_of`), and its one measured Worker tick settles EXACTLY
/// UNIT on K's account while the shared Client class stays uncreated —
/// the charging proof. (b) a keyed Client whose key names no live Server
/// resolves `Owner::Client`, and its one tick settles on the late-created
/// shared class at the floor (K's UNIT) plus UNIT = 2*UNIT. (c) after K retires — its terminal task's handle dropped
/// first, so the account unregisters and `service_of(K)` reads `None` —
/// a NEW keyed Client with the SAME key K resolves the class, registers
/// and settles EXACTLY UNIT there: the retired key no longer routes to a
/// Server account. Exactly three registrations, three grants, ONE
/// activation; the single Worker slot serializes every acquire.
#[test]
fn keyed_client_settles_on_the_server_account_then_the_class() {
    let key = [0xBBu8; 32];
    let other = [0xBCu8; 32];
    let cell = Arc::new(ActivationCell::new(1));
    let server = cell
        .stage_server_keyed(Some(key), 92, weight(1))
        .expect("the keyed Server stages");
    cell.commit(server.owner);
    let matched = cell.stage_client(Some(key));
    assert_eq!(
        matched.owner, server.owner,
        "the post-commit keyed Client resolves K's Server account"
    );
    let task_k = cell
        .register(&matched, WorkLane::Worker)
        .expect("the keyed Client registers onto K");
    let guard_k = match cell.acquire(&task_k, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the sole Worker slot granted the keyed Client at once"),
    };
    settle_exactly(guard_k, 1, false);
    assert_eq!(
        cell.service_of(server.owner),
        Some(UNIT),
        "the keyed Client's tick charged K's Server account exactly"
    );
    assert_eq!(
        cell.service_of(Owner::Client),
        None,
        "no Client class exists while the same-key Server is committed"
    );
    // (b) unmatched key: the shared Client class.
    let unmatched = cell.stage_client(Some(other));
    assert_eq!(
        unmatched.owner,
        Owner::Client,
        "the key matching no Server resolves the shared class"
    );
    cell.commit(Owner::Client);
    let task_c = cell
        .register(&unmatched, WorkLane::Worker)
        .expect("the class Client registers");
    let guard_c = match cell.acquire(&task_c, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the freed slot granted the class Client"),
    };
    settle_exactly(guard_c, 1, false);
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(2 * UNIT),
        "a late class account enters at the floor (K's UNIT) plus its own exact UNIT"
    );
    assert_eq!(
        cell.service_of(server.owner),
        Some(UNIT),
        "K stayed at its own single UNIT"
    );
    // (c) retire K; a new keyed Client with the SAME key lands on the class.
    drop(task_k);
    cell.retire(server.owner);
    assert_eq!(
        cell.service_of(server.owner),
        None,
        "K unregistered once its terminal task's handle dropped"
    );
    let after = cell.stage_client(Some(key));
    assert_eq!(
        after.owner,
        Owner::Client,
        "the retired key resolves only the shared Client class"
    );
    let task_r = cell
        .register(&after, WorkLane::Worker)
        .expect("the post-retire Client registers on the class");
    let guard_r = match cell.acquire(&task_r, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the freed slot granted the post-retire Client"),
    };
    settle_exactly(guard_r, 1, false);
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(3 * UNIT),
        "the post-retire Client's tick charged the shared class exactly one more UNIT"
    );
    let counters = cell.counters();
    assert_eq!(counters.registrations, 3, "one registration per task");
    assert_eq!(counters.grants, 3, "one grant per settle round");
    assert_eq!(counters.allocations, 1, "exactly one activation");
    drop(task_c);
    drop(task_r);
}
