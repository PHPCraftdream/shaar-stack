//! The deterministic keyed-account regressions (slice B1b-A): same-key
//! merge, own-key routing, the Client-class weight, and route migration,
//! all over LOCAL activation cells and the ONE `#[cfg(test)]` clock seam
//! (never wall time). Every expectation is hand-derived from the core
//! formulas: a grant reserves one tick (`UNIT / weight` at grant time) and
//! settlement replaces the reservation with the measured cost
//! (`Account::advance`: `floor(cost * UNIT / weight)` with carry), so
//! `weight * ticks == UNIT` charges exactly one UNIT per settled UNIT of
//! weighted work. The process-global receipts — the `ProgramBudget`
//! install/refusal atomicity and the zero-counter receipt of a
//! Clients-only generation — run in ISOLATED child processes through the
//! parent harness (`super::super::run_child`).

use std::num::NonZeroU32;
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use super::super::{WAIT, marker, pin_layout, run_child};
use super::super::super::generation_tests::totals;
use super::super::super::{Ready, Running, Stop, spawn_with_role};
use crate::startup::facade::WorkLane;
use crate::startup::facade::budget::installed_client_weight;
use crate::startup::facade::budget::{ActivationCell, GateCounters, Owner, now, set_test_clock};
use crate::startup::facade::runtime::generation::work;
use crate::identity::{Identity, PeerKey};
use crate::startup::facade::{BudgetError, ProgramBudget, WorkRole};

const UNIT: u128 = 1u128 << 64;

fn weight(weight: u32) -> NonZeroU32 {
    NonZeroU32::new(weight).expect("a positive test weight")
}

/// Pins the clock and settles one started guard at EXACTLY `ticks` of
/// measured cost (deterministic, never wall time).
fn settle_exactly(guard: crate::startup::facade::budget::OwnedPollGuard, ticks: u64, wake: bool) {
    let waker = guard.gate_waker();
    set_test_clock(Some(Instant::now()));
    let polling = guard.start();
    let ticked = now()
        .checked_add(Duration::from_nanos(ticks))
        .expect("the test clock advances");
    set_test_clock(Some(ticked));
    if wake {
        waker.wake_by_ref();
        polling.finish_pending();
    } else {
        polling.finish_ready();
    }
    set_test_clock(None);
}

/// ORACLE (case 1): two weight-3 three-tick settlements. A weight-3 grant
/// reserves `floor(UNIT/3)` with carry 1 (`2^64 = 3q + 1`); the settle of
/// cost 3 advances two more ticks: `floor((2*UNIT + 1)/3) = 2q + 1`, so one
/// task settles EXACTLY `q + 2q + 1 = UNIT`. Two tasks on the SAME account
/// settle `2 * UNIT`; the Client class must never be created or charged.
#[test]
fn same_key_client_and_server_merge_into_one_weight_three_account() {
    let key = [0xB1u8; 32];
    let cell = Arc::new(ActivationCell::new(2));
    let server = cell
        .stage_server_keyed(Some(key), 40, weight(3))
        .expect("a keyed Server stages");
    cell.commit(server.owner);
    let client = cell.stage_client(Some(key));
    let server_task = cell
        .register(&server, WorkLane::Worker)
        .expect("the Server-owned Worker registers");
    let client_task = cell
        .register(&client, WorkLane::Worker)
        .expect("the own-key Client Worker shares the Server account");
    let server_guard = match cell.acquire(&server_task, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("slot one was free"),
    };
    let client_guard = match cell.acquire(&client_task, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("slot two was free"),
    };
    settle_exactly(server_guard, 3, false);
    settle_exactly(client_guard, 3, false);
    let counters = cell.counters();
    assert_eq!(counters.registrations, 2, "one registration per task");
    assert_eq!(counters.grants, 2, "one grant per task, never duplicated");
    assert_eq!(
        cell.service_of(server.owner),
        Some(2 * UNIT),
        "both keyed tasks settled on K's single account: exactly two UNIT"
    );
    assert_eq!(
        cell.service_of(Owner::Client),
        None,
        "the Client class was never created for a merged keyed Client"
    );
    drop(server_task);
    drop(client_task);
}

/// ORACLE (case 2): the keyed Client routes by its OWN key K (the only key
/// the seam carries — there is no destination parameter here; D exists as a
/// separate Server account that must stay untouched). Three measured ticks
/// at weight 3 settle EXACTLY UNIT (see case 1's derivation); the
/// destination-D account stays at exactly zero and the Client class stays
/// uncreated. Routing by destination or dumping onto the Client class fails.
#[test]
fn own_key_client_charges_the_key_account_never_the_destination() {
    let key = [0xB2u8; 32];
    let cell = Arc::new(ActivationCell::new(1));
    let server_k = cell
        .stage_server_keyed(Some(key), 41, weight(3))
        .expect("the keyed Server stages");
    cell.commit(server_k.owner);
    let server_d = cell
        .stage_server(42, weight(1))
        .expect("the destination Server stages");
    cell.commit(server_d.owner);
    let client = cell.stage_client(Some(key));
    assert!(
        client.routable(),
        "the own-key Client resolves the committed same-key Server"
    );
    let task = cell
        .register(&client, WorkLane::Worker)
        .expect("the keyed Client registers onto K's account");
    let guard = match cell.acquire(&task, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the only queued task is selected immediately"),
    };
    settle_exactly(guard, 3, false);
    assert_eq!(
        cell.service_of(server_k.owner),
        Some(UNIT),
        "the poll charged K, the Client's OWN key"
    );
    assert_eq!(
        cell.service_of(server_d.owner),
        Some(0),
        "the unrelated destination D was never charged"
    );
    assert_eq!(
        cell.service_of(Owner::Client),
        None,
        "no Client-class account exists for a matched keyed Client"
    );
    drop(task);
}

mod migration;
mod weighted;

/// ORACLE (case 4): a Client whose OWN key names no live Server joins the
/// shared Client class. The gate activates through an unrelated Server (a
/// Client alone never activates the gate); the keyed Client still resolves
/// the class; one measured tick of its Worker poll settles EXACTLY UNIT
/// there (weight 1), and the unrelated Server stays at zero.
#[test]
fn unmatched_keyed_client_joins_the_shared_client_class() {
    let key = [0xB4u8; 32];
    let cell = Arc::new(ActivationCell::new(1));
    let client = cell.stage_client(Some(key));
    let other = cell
        .stage_server(60, weight(1))
        .expect("the unrelated Server activates the gate");
    cell.commit(Owner::Client);
    assert!(
        client.routable(),
        "the unmatched keyed Client joined the shared Client class"
    );
    let task = cell
        .register(&client, WorkLane::Worker)
        .expect("registered onto the Client class");
    let guard = match cell.acquire(&task, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the only queued task is selected immediately"),
    };
    settle_exactly(guard, 1, false);
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(UNIT),
        "the poll charged the shared Client class"
    );
    assert_eq!(
        cell.service_of(other.owner),
        Some(0),
        "the unrelated Server was never charged"
    );
    drop(task);
}

/// ORACLE (case 5): two Clients carrying the SAME own key K share K's ONE
/// account: two Worker polls settle 2*UNIT on the single keyed account,
/// with exactly two registrations and grants, and no Client-class account
/// is ever created (a duplicate per-Client account would show one).
#[test]
fn two_clients_with_the_same_own_key_share_one_account() {
    let key = [0xB5u8; 32];
    let cell = Arc::new(ActivationCell::new(2));
    let server = cell
        .stage_server_keyed(Some(key), 50, weight(1))
        .expect("the keyed Server stages");
    cell.commit(server.owner);
    let one = cell.stage_client(Some(key));
    let two = cell.stage_client(Some(key));
    let task_one = cell.register(&one, WorkLane::Worker).expect("registered");
    let task_two = cell.register(&two, WorkLane::Worker).expect("registered");
    let guard_one = match cell.acquire(&task_one, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("slot one was free"),
    };
    let guard_two = match cell.acquire(&task_two, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("slot two was free"),
    };
    settle_exactly(guard_one, 1, false);
    settle_exactly(guard_two, 1, false);
    assert_eq!(cell.counters().registrations, 2, "one per Client task");
    assert_eq!(cell.counters().grants, 2, "one per Client task");
    assert_eq!(
        cell.service_of(server.owner),
        Some(2 * UNIT),
        "both same-key Clients charged K's single account"
    );
    assert_eq!(
        cell.service_of(Owner::Client),
        None,
        "no duplicate Client-class account was created"
    );
    drop(task_one);
    drop(task_two);
}

/// ORACLE (case 7), gate-level controlled interleaving, no wall time: a
/// same-key Client task polls on K while K retires mid-poll. (1) The
/// in-flight grant keeps the retired K account alive (its service stays
/// readable). (2) The wake DURING the poll is preserved: the settlement of
/// exactly 3 ticks lands on the ORIGINAL account (the Client class later
/// shows only the NEXT poll's UNIT — a settle misrouted to the class would
/// leave 4*UNIT), the record migrates to the class as QUEUED, and the
/// release dispatch re-grants it EXACTLY once (lost wake => no grant;
/// double grant => counter +2). (3) The next poll charges the class, and
/// the old account tombstones only after its last grant settled and the
/// record migrated.
#[test]
fn mid_poll_server_retirement_settles_old_and_routes_new_exactly_once() {
    let key = [0xB7u8; 32];
    let cell = Arc::new(ActivationCell::new(1));
    let client = cell.stage_client(Some(key));
    let server = cell
        .stage_server_keyed(Some(key), 70, weight(1))
        .expect("the keyed Server stages");
    cell.commit(Owner::Client);
    cell.commit(server.owner);
    let task = cell
        .register(&client, WorkLane::Worker)
        .expect("the keyed Client registered onto K");
    let guard = match cell.acquire(&task, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("K's free slot selected the queued task at once"),
    };
    let before = cell.counters();
    // The poll goes in flight on K; ONE wake during the poll is remembered.
    let waker = guard.gate_waker();
    set_test_clock(Some(Instant::now()));
    let polling = guard.start();
    waker.wake_by_ref();
    // K retires while the poll runs: the old account must stay alive while
    // its grant is outstanding (never unregister under a live grant).
    cell.retire(server.owner);
    assert!(
        cell.service_of(server.owner).is_some(),
        "the retired K account outlives its in-flight grant"
    );
    // Settle EXACTLY 3 measured ticks (the clock advances 3ns past the
    // pinned start) as Pending: the charge lands on the ORIGINAL account,
    // then the keyed route refresh migrates the record.
    let ticked = now()
        .checked_add(Duration::from_nanos(3))
        .expect("the test clock advances");
    set_test_clock(Some(ticked));
    polling.finish_pending();
    set_test_clock(None);
    assert_eq!(
        cell.counters().grants,
        before.grants + 2,
        "the release dispatch re-granted the migrated queued task exactly once"
    );
    assert_eq!(
        cell.counters().registrations,
        before.registrations,
        "migration never re-registers the record"
    );
    // The next poll routes the NEW account (the shared Client class).
    let guard = match cell.acquire(&task, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the migrated task was re-granted on the class"),
    };
    settle_exactly(guard, 1, false);
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(UNIT),
        "only the post-migration poll charged the class (no double settle)"
    );
    assert_eq!(
        cell.service_of(server.owner),
        None,
        "the old account tombstoned only after its grant settled and the record moved"
    );
    drop(task);
}

// --- Isolated child-process receipts over the process-global installer.

fn child_name(test: &str) -> String {
    format!("startup::facade::runtime::tests::work::accounts::{test}_child")
}

/// ORACLE (cases 3b + 6, parent): the `ProgramBudget` install receipts run
/// in an isolated child (the singleton budget state and the installed
/// Client-class weight are process globals).
#[test]
fn program_budget_client_weight_install_receipts() {
    run_child(
        &child_name("program_budget_client_weight_install_receipts"),
        "accounts-budget-equal",
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn program_budget_client_weight_install_receipts_child() {
    marker("accounts-budget-equal");
    // First install pins totals (T=4) and Client-class weight 2 atomically.
    ProgramBudget::install_with_client_weight(totals(None, Some(4)), weight(2))
        .expect("the first install succeeds");
    assert_eq!(
        installed_client_weight(),
        Some(weight(2)),
        "the installed Client-class weight is observable"
    );
    // An EQUAL re-install shares: no refusal, weight unchanged.
    ProgramBudget::install_with_client_weight(totals(None, Some(4)), weight(2))
        .expect("an equal re-install shares the installed budget");
    assert_eq!(
        installed_client_weight(),
        Some(weight(2)),
        "the equal re-install left the weight unchanged"
    );
}

/// ORACLE (case 6, child body continues): a CONFLICTING re-install is
/// refused typed and mutates nothing — proven by the still-installed
/// weight, an ordinary `ProgramBudget::install` under the conflicting
/// totals still surfacing `ConflictingProgramThreads` (the installed total
/// remains 4), and a subsequent EQUAL install succeeding (a clobbered
/// totals/weight state would refuse).
#[test]
fn conflicting_client_weight_refused_and_leaves_install_intact() {
    run_child(
        &child_name("conflicting_client_weight_refused_and_leaves_install_intact"),
        "accounts-budget-conflict",
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn conflicting_client_weight_refused_and_leaves_install_intact_child() {
    marker("accounts-budget-conflict");
    ProgramBudget::install_with_client_weight(totals(None, Some(4)), weight(2))
        .expect("the first install succeeds");
    let error = ProgramBudget::install_with_client_weight(totals(None, Some(6)), weight(3))
        .expect_err("a conflicting weight is refused");
    assert!(
        matches!(error, BudgetError::ConflictingClientWeight),
        "the typed refusal surfaces: {error:?}"
    );
    // The installed total remains 4: an ordinary install under the
    // conflicting totals is refused with the totals-specific receipt.
    let error = ProgramBudget::install(totals(None, Some(6)))
        .expect_err("the conflicting totals stay refused");
    assert!(
        matches!(error, BudgetError::ConflictingProgramThreads),
        "the installed total is still 4: {error:?}"
    );
    assert_eq!(
        installed_client_weight(),
        Some(weight(2)),
        "the refused installs left the installed weight unchanged"
    );
    // The subsequent EQUAL install succeeds: neither the totals nor the
    // weight were mutated by the refusal (accessible observations only).
    ProgramBudget::install_with_client_weight(totals(None, Some(4)), weight(2))
        .expect("the totals and weight survived the refusal intact");
}

/// ORACLE (case 8, parent): a Clients-only generation touches nothing.
#[test]
fn clients_only_generation_keeps_gate_counters_exactly_zero() {
    run_child(
        &child_name("clients_only_generation_keeps_gate_counters_exactly_zero"),
        "accounts-clients-only",
    );
}

/// Child: the installed Client-class weight (2) never activates the gate by
/// itself, and a running Client root — admitted with no explicit Server —
/// stages a count, not an account: every gate counter stays EXACTLY zero
/// while the role is ALIVE (post-join samples would read a replaced cell).
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn clients_only_generation_keeps_gate_counters_exactly_zero_child() {
    marker("accounts-clients-only");
    pin_layout();
    ProgramBudget::install_with_client_weight(totals(None, Some(4)), weight(2))
        .expect("the totals and Client-class weight install");
    assert_eq!(
        work::counters(),
        GateCounters::default(),
        "the weight install alone gates nothing"
    );
    let running: Running<()> = spawn_with_role(
        "accounts-clients-only-role",
        None,
        WorkRole::ClientKeyed {
            key: PeerKey::of(&Identity::from_seed([0xC6; 32])),
        },
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("the Client role starts");
    assert_eq!(
        work::counters(),
        GateCounters::default(),
        "zero allocation, registration, grant and fail-open while alive"
    );
    running.request_stop();
    assert!(
        tokio::time::timeout(WAIT, running.wait())
            .await
            .expect("the role joins in time")
            .is_ok(),
        "the running role ended cleanly"
    );
}
