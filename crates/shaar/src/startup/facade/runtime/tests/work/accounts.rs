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
use crate::startup::facade::{BudgetError, Client, ProgramBudget, WorkRole};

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

/// ORACLE (case 1): two weight-3 three-tick settlements on the PRODUCTION
/// installed cell (totals T=4 — `sized_to_total` reserves supervisor+host
/// and gives workers = min(parallelism, ceil((T-2)/2)) = 1, exactly ONE
/// Worker slot — so the two same-key tasks serialize deterministically).
/// A weight-3 grant reserves `floor(UNIT/3)` with carry 1 (`2^64 = 3q + 1`);
/// the settle of cost 3 advances two more ticks: `floor((2*UNIT + 1)/3) =
/// 2q + 1`, so one task settles EXACTLY `q + 2q + 1 = UNIT`. Two tasks on
/// the SAME account settle `2 * UNIT`; the Client class must never be
/// created or charged, and a destination-keyed or per-Client duplicate
/// account fails the exact counters.
#[test]
fn same_key_client_and_server_merge_into_one_weight_three_account() {
    run_child(
        &child_name("same_key_client_and_server_merge_into_one_weight_three_account"),
        "accounts-same-key-merge",
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn same_key_client_and_server_merge_into_one_weight_three_account_child() {
    marker("accounts-same-key-merge");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4)))
        .expect("the totals install succeeds");
    let key = [0xB1u8; 32];
    let server = work::admit_role(Some(WorkRole::ServerKeyed {
        key: PeerKey::of(&Identity::from_seed(key)),
        explicit_weight: Some(weight(3)),
    }))
    .expect("the keyed Server admits")
    .expect("the explicit-weight Server routes");
    work::commit(Some(&server));
    let client = work::admit_role(Some(WorkRole::ClientKeyed {
        key: PeerKey::of(&Identity::from_seed(key)),
    }))
    .expect("the keyed Client admits")
    .expect("the own-key Client routes");
    assert_eq!(
        client.owner, server.owner,
        "the own-key Client merges into K's single Server account"
    );
    work::commit(Some(&client));
    let cell = Arc::clone(&server.cell);
    let server_task = cell
        .register(&server, WorkLane::Worker)
        .expect("the Server-owned Worker registers");
    let client_task = cell
        .register(&client, WorkLane::Worker)
        .expect("the own-key Client Worker shares the Server account");
    assert_eq!(cell.counters().allocations, 1, "one activation");
    let server_guard = match cell.acquire(&server_task, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the sole Worker slot granted the Server at once"),
    };
    assert!(
        matches!(cell.acquire(&client_task, WorkLane::Worker, Waker::noop()), Poll::Pending),
        "the Client task queues behind the held slot"
    );
    settle_exactly(server_guard, 3, false);
    let client_guard = match cell.acquire(&client_task, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the released slot re-granted the queued Client at once"),
    };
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

/// ORACLE (case 2): the own-key acceptance goes through the EXACT production
/// registration seam `Client::start` uses. A REAL Client is built by
/// `Client::builder` — destination key D, address loopback:9 (never dialed;
/// the role is never started) — and its crate-private `Client::work_role()`
/// descriptor — the SAME descriptor `Client::start` stages — is admitted as
/// `WorkRole::ClientKeyed` through the production
/// `work::{admit_role, commit}` API on the installed T=4 cell (one Worker
/// slot). The own key K names a live
/// keyed Server; three measured ticks at weight 3 settle EXACTLY UNIT (see
/// case 1's derivation); the destination-D account stays at exactly zero
/// and the Client class stays uncreated. A routing that used the
/// DESTINATION key would charge D and fail the zero oracle.
#[test]
fn own_key_client_charges_the_key_account_never_the_destination() {
    run_child(
        &child_name("own_key_client_charges_the_key_account_never_the_destination"),
        "accounts-own-key-seam",
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn own_key_client_charges_the_key_account_never_the_destination_child() {
    marker("accounts-own-key-seam");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4)))
        .expect("the totals install succeeds");
    let own = Identity::from_seed([0xB2u8; 32]);
    let destination = Identity::from_seed([0xD2u8; 32]);
    let client = Client::builder(own, PeerKey::of(&destination))
        .server_address("127.0.0.1:9".parse().expect("a literal socket address"))
        .build()
        .expect("the Client builds without binding or dialing");
    // The EXACT role descriptor `Client::start` stages — the Client's OWN
    // key, never the destination key D the configuration carries.
    let own_key = client.key();
    let client_role = client.work_role();
    assert!(
        matches!(&client_role, WorkRole::ClientKeyed { key } if *key == own_key),
        "the work_role descriptor carries the Client's own key"
    );
    let server_k = work::admit_role(Some(WorkRole::ServerKeyed {
        key: own_key,
        explicit_weight: Some(weight(3)),
    }))
    .expect("the own-key Server admits")
    .expect("the explicit-weight Server routes");
    work::commit(Some(&server_k));
    let server_d = work::admit_role(Some(WorkRole::ServerKeyed {
        key: PeerKey::of(&destination),
        explicit_weight: Some(weight(1)),
    }))
    .expect("the destination Server admits")
    .expect("the explicit-weight Server routes");
    work::commit(Some(&server_d));
    let route = work::admit_role(Some(client_role))
        .expect("the keyed Client admits")
        .expect("the own-key Client routes");
    assert_eq!(
        route.owner, server_k.owner,
        "the own-key Client resolves K, never the destination D"
    );
    work::commit(Some(&route));
    let cell = Arc::clone(&server_k.cell);
    let task = cell
        .register(&route, WorkLane::Worker)
        .expect("the keyed Client registers onto K's account");
    assert_eq!(cell.counters().allocations, 1, "one activation");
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

/// The production `spawn_with_role` keyed-Server RouteLease lifecycle: the
/// automatic retirement strictly follows the joined drain of every wrapped
/// descendant, in an isolated child process.
mod lifecycle;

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
/// exactly 3 ticks lands on the ORIGINAL account (exactly 3*UNIT at weight
/// 1), the record migrates to the class, and the release dispatch
/// re-grants it EXACTLY once (lost wake => no grant; double grant =>
/// counter +2). ORACLE for the replacement grant: the class account had
/// been idle at service 0, but K's settle left K at 3*UNIT and K's cancel
/// raised the core virtual time to that least-contending value
/// (`note_vtime`), so the class's first wake inherits the virtual-time
/// floor 3*UNIT (`wake`: `floor = max(service, vtime)`); the replacement
/// grant adds its own one-tick charge (4*UNIT at weight 1) and the
/// replacement dispatch increments the grant count by EXACTLY one (not
/// two). (3) The next poll settles at cost 1 (no further advance) and the
/// old account tombstones only after its grant settled and the record
/// migrated.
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
        before.grants + 1,
        "the replacement dispatch re-granted the migrated queued task exactly once"
    );
    assert_eq!(
        cell.counters().registrations,
        before.registrations,
        "migration never re-registers the record"
    );
    // ORACLE: the class inherited K's virtual-time floor 3*UNIT (see the
    // header derivation) and the replacement grant added its own one-tick
    // reservation at weight 1.
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(4 * UNIT),
        "the replacement grant charged floor 3*UNIT plus its own one tick"
    );
    // The next poll routes the NEW account (the shared Client class).
    let guard = match cell.acquire(&task, WorkLane::Worker, Waker::noop()) {
        Poll::Ready(guard) => guard,
        Poll::Pending => panic!("the migrated task was re-granted on the class"),
    };
    settle_exactly(guard, 1, false);
    assert_eq!(
        cell.service_of(Owner::Client),
        Some(4 * UNIT),
        "a cost-1 settle replaces the reservation one-for-one: no double settle"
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

// --- Install atomicity, keyed lifecycle.

/// ORACLE (equal-total weight install after Client account creation,
/// child): the shared Client class is created at the default weight 1; a
/// later conflicting weight cannot be applied because the core scheduler
/// has NO reweight — the live weight-1 Client account is a hard conflict,
/// refused TYPED `ConflictingClientWeight` at the exact validation seam
/// the equal-total install path calls (`set_client_weight` under the
/// `WORK` lock), and the typed error propagates untranslated through the
/// full `ProgramBudget::install_with_client_weight`, which
/// fails atomically: no weight installs, the refused totals/weight state
/// is unchanged, and the equal-weight install still succeeds afterwards.
#[test]
fn conflicting_weight_install_after_client_account_creation_is_atomic() {
    run_child(
        &child_name("conflicting_weight_install_after_client_account_creation_is_atomic"),
        "accounts-weight-after-client",
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn conflicting_weight_install_after_client_account_creation_is_atomic_child() {
    marker("accounts-weight-after-client");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4)))
        .expect("the totals-only install succeeds");
    let server = work::admit_role(Some(WorkRole::ServerKeyed {
        key: PeerKey::of(&Identity::from_seed([0xCCu8; 32])),
        explicit_weight: Some(weight(1)),
    }))
    .expect("the keyed Server admits")
    .expect("the explicit-weight Server routes");
    work::commit(Some(&server));
    let client_route = work::admit_role(Some(WorkRole::ClientKeyed {
        key: PeerKey::of(&Identity::from_seed([0xCDu8; 32])),
    }))
    .expect("the unmatched keyed Client admits")
    .expect("the unmatched keyed Client routes");
    assert_eq!(
        client_route.owner,
        Owner::Client,
        "the unmatched keyed Client resolves the shared class"
    );
    work::commit(Some(&client_route));
    let cell = Arc::clone(&server.cell);
    assert_eq!(cell.counters().allocations, 1, "one activation");
    // The typed refusal at the reconfiguration seam: a created Client-class
    // account at weight 1 conflicts with weight 2 (no core reweight).
    let error = cell
        .set_client_weight(weight(2))
        .expect_err("a created Client account cannot be reweighted");
    assert!(
        matches!(error, BudgetError::ConflictingClientWeight),
        "the typed refusal surfaces at the seam: {error:?}"
    );
    // The full program-level install is refused TYPED and atomic: neither
    // the totals nor any weight installs — the runtime refusal propagates
    // through the transaction untranslated.
    let error = ProgramBudget::install_with_client_weight(totals(None, Some(4)), weight(2))
        .expect_err("the conflicting weight install is refused");
    assert!(
        matches!(error, BudgetError::ConflictingClientWeight),
        "the typed refusal surfaces through the install: {error:?}"
    );
    assert_eq!(
        installed_client_weight(),
        None,
        "the refused install left no weight installed"
    );
    // The equal-weight install still succeeds afterwards: nothing was
    // mutated by the refusal.
    ProgramBudget::install_with_client_weight(totals(None, Some(4)), weight(1))
        .expect("the equal-weight install shares after the refusal");
    assert_eq!(
        installed_client_weight(),
        Some(weight(1)),
        "the weight installed only through the equal install"
    );
}

/// ORACLE (failed-totals atomicity with a FRESH candidate weight, child):
/// the previous conflicting-install regression only exercised failures
/// against an ALREADY-INSTALLED Client weight or a CREATED Client account.
/// Here the FIRST install is totals-only (no weight installed yet, no Client
/// account created), and the CONFLICT is invalid totals T=6 carrying a fresh
/// weight 2. The refusal must be TYPED `ConflictingProgramThreads` and
/// ATOMIC: `installed_client_weight` stays None (the fresh candidate weight
/// never published) and the totals stay T=4, proven by an equal-total
/// T=4 weight-2 install succeeding afterwards (static reads Some(2)) and a
/// T=6 totals-only install still refusing typed.
#[test]
fn failed_totals_install_with_fresh_weight_publishes_nothing() {
    run_child(
        &child_name("failed_totals_install_with_fresh_weight_publishes_nothing"),
        "accounts-fresh-weight-totals-conflict",
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn failed_totals_install_with_fresh_weight_publishes_nothing_child() {
    marker("accounts-fresh-weight-totals-conflict");
    pin_layout();
    // Totals-only install: no Client weight installed, no Client account.
    ProgramBudget::install(totals(None, Some(4)))
        .expect("the totals-only install succeeds");
    assert_eq!(
        installed_client_weight(),
        None,
        "the totals-only install published no Client weight"
    );
    // The conflicting-totals install carries a FRESH candidate weight: the
    // refusal is typed on the totals and the weight must not publish.
    let error =
        ProgramBudget::install_with_client_weight(totals(None, Some(6)), weight(2))
            .expect_err("the conflicting totals are refused");
    assert!(
        matches!(error, BudgetError::ConflictingProgramThreads),
        "the typed totals refusal surfaces: {error:?}"
    );
    assert_eq!(
        installed_client_weight(),
        None,
        "the failed install published neither the candidate weight nor totals"
    );
    // The equal-total T=4 install with the same weight succeeds: the failed
    // attempt mutated nothing, and the weight installs only now.
    ProgramBudget::install_with_client_weight(totals(None, Some(4)), weight(2))
        .expect("the equal-total install succeeds after the refusal");
    assert_eq!(
        installed_client_weight(),
        Some(weight(2)),
        "the weight installed only through the equal-total install"
    );
    // The totals stayed T=4 throughout: the T=6 install is still refused.
    let error = ProgramBudget::install(totals(None, Some(6)))
        .expect_err("the totals remain 4 after the failed attempt");
    assert!(
        matches!(error, BudgetError::ConflictingProgramThreads),
        "the totals were never clobbered by the failed install: {error:?}"
    );
}

