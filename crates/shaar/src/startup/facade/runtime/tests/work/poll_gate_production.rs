//! Spawn-level (`spawn_with_role`) work-gate receipts over the REAL
//! generation wiring, each scenario running in an ISOLATED child process
//! through the parent harness (`super::super::run_child`): the process
//! globals — the installed thread total, the shared activation cell and
//! its cumulative counters — are fresh in every child, so the counters are
//! asserted EXACTLY, never as deltas. The local-cell counterparts stay in
//! [`poll_gate`](super::poll_gate); the adapter-level fairness/remainder
//! fixtures live in `budget::work::adapter_tests`.

use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use super::super::super::generation_tests::{sized, totals};
use super::super::super::probe;
use super::super::super::{Ready, Running, Stop, spawn_with_role};
use super::super::{WAIT, marker, pin_layout, run_child};
use super::wait_active_roots;
use crate::network::observe::SinkContext;
use crate::startup::facade::budget::GateCounters;
use crate::startup::facade::budget::Owner;
use crate::startup::facade::budget::now;
use crate::startup::facade::budget::set_test_clock;
use crate::startup::facade::runtime::generation::work;
use crate::startup::facade::{BudgetError, ProgramBudget, SdkError, WorkLane, WorkRole};
use tokio::sync::oneshot;

/// One fixed-point service tick: the exact unit the cell ledger settles.
const UNIT: u128 = 1u128 << 64;

fn weight(weight: u32) -> NonZeroU32 {
    NonZeroU32::new(weight).expect("a positive test weight")
}

fn cell_counters() -> GateCounters {
    work::counters()
}

/// A role that announces its boot and runs until it is stopped.
async fn start_running(role: WorkRole) -> Running<()> {
    spawn_with_role(
        "gate-prod-role",
        None,
        role,
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            // A periodic tick polls the root AFTER its boot commit, so it
            // registers with the gate (an idle root would never re-poll).
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            let stopped = stop.wait();
            tokio::pin!(stopped);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    _ = tick.tick() => {}
                }
            }
            Ok(())
        },
    )
    .await
    .expect("the role starts and runs")
}

async fn joins(mut running: Running<()>) {
    running.request_stop();
    assert!(
        tokio::time::timeout(WAIT, running.wait())
            .await
            .expect("the role joins in time")
            .is_ok(),
        "the running role ended cleanly"
    );
}

fn child_name(test: &str) -> String {
    format!("startup::facade::runtime::tests::work::poll_gate_production::{test}_child")
}

/// Disabled path A: a thread total IS installed but the role carries no
/// explicit weight. Oracle: the gate counters stay EXACTLY all-zero — zero
/// allocations, registrations and grants — sampled while the role is
/// ALIVE (counter values after role termination are meaningless: the last
/// join of a generation replaces the cell). A spawn path that staged or
/// sized a default-weight Server would move them.
#[test]
fn disabled_path_a_install_total_allocates_nothing() {
    let name = child_name("disabled_path_a_install_total_allocates_nothing");
    run_child(&name, "disabled-a");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn disabled_path_a_install_total_allocates_nothing_child() {
    marker("disabled-a");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    assert_eq!(
        cell_counters(),
        GateCounters::default(),
        "the child starts ungated"
    );
    let running = start_running(WorkRole::Server {
        explicit_weight: None,
    })
    .await;
    assert_eq!(
        cell_counters(),
        GateCounters::default(),
        "zero allocation, registration and grant while the role is alive"
    );
    joins(running).await;
}

/// Disabled path B: an EXPLICIT weight but NO thread total. Oracle: the
/// counters stay EXACTLY all-zero, sampled while the role is ALIVE (a
/// post-join sample would read the replaced cell) — with no installed
/// total there is no activation cell, so even a weighted Server gates
/// nothing.
#[test]
fn disabled_path_b_explicit_weight_without_total_allocates_nothing() {
    let name = child_name("disabled_path_b_explicit_weight_without_total_allocates_nothing");
    run_child(&name, "disabled-b");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn disabled_path_b_explicit_weight_without_total_allocates_nothing_child() {
    marker("disabled-b");
    pin_layout();
    assert_eq!(
        cell_counters(),
        GateCounters::default(),
        "no total: ungated"
    );
    let running = start_running(WorkRole::Server {
        explicit_weight: Some(weight(1)),
    })
    .await;
    assert_eq!(
        cell_counters(),
        GateCounters::default(),
        "no installed total: the explicit weight stages nothing while alive"
    );
    joins(running).await;
}

/// Late activation enrolls the SAME running Client root. Oracle: after the
/// weighted Server boots, exactly ONE activation allocation and, once both
/// roots ticked (bounded wait on the live-root count), exactly TWO
/// registrations: the Client root's first gated poll and the Server root's.
/// The Client's stop poll then adds no registration and, on the HOST lane,
/// no grant (grants count Worker dispatches only), and the Client account
/// holds positive measured service. A design that re-staged or re-created
/// the running root fails the exact counts.
#[test]
fn late_activation_gates_the_same_running_client_root() {
    let name = child_name("late_activation_gates_the_same_running_client_root");
    run_child(&name, "late-activation");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn late_activation_gates_the_same_running_client_root_child() {
    marker("late-activation");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    assert_eq!(
        cell_counters(),
        GateCounters::default(),
        "the child starts ungated"
    );
    let client = start_running(WorkRole::Client).await;
    // The Client booted while the gate was inactive: nothing gated yet.
    assert_eq!(cell_counters(), GateCounters::default(), "no gate yet");
    let server = start_running(WorkRole::Server {
        explicit_weight: Some(weight(1)),
    })
    .await;
    // The stage activated the gate EXACTLY once and created the shared
    // Client account, inheriting the committed Client boot acceptance.
    assert_eq!(cell_counters().allocations, 1, "one activation, never two");
    // Both roots tick every 10 ms and register on their first gated poll:
    // wait, bounded, for exactly two live roots (the running Client root
    // and the new Server root), so no count below depends on tick timing.
    wait_active_roots(2, "late activation enrolls the running Client root").await;
    let snapshot = cell_counters();
    assert_eq!(
        snapshot.registrations, 2,
        "one registration per root, none for a restarted Client"
    );
    // The SAME running root, no restart: its stop poll adds no registration
    // and, on the HOST lane, never a Worker grant.
    joins(client).await;
    let after = cell_counters();
    assert_eq!(
        after.registrations, 2,
        "the stop poll of the enrolled Client root registers nothing"
    );
    assert_eq!(
        after.grants, snapshot.grants,
        "the Host-lane stop poll never grants a Worker dispatch"
    );
    assert_eq!(after.allocations, 1, "no re-activation");
    // The Server is still alive here, so the generation — and its cell —
    // cannot have reset: the stop poll settled positive measured service
    // on the shared Client account.
    assert!(
        matches!(work::service_of(Owner::Client), Some(service) if service > 0),
        "the Host-lane stop poll settled positive measured service"
    );
    joins(server).await;
}

/// An inner Worker source that pins the test clock five ticks ahead of its
/// guard's start, so its covered poll settles a DETERMINISTIC measured
/// cost of exactly five ticks through the REAL generation wrapper.
struct CostProbe;

impl Future for CostProbe {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let ticked = crate::startup::facade::budget::now()
            .checked_add(Duration::from_nanos(5))
            .expect("the test clock advances");
        set_test_clock(Some(ticked));
        Poll::Pending
    }
}

/// Deterministic unequal-cost Worker poll through the REAL
/// `spawn_with_role` path. The role announces `Ready`, then AWAITS a
/// test-owned oneshot — suspending the first Host poll — so the spawn
/// returns and commits the route first. The test then sends the run
/// signal; the role body runs INSIDE the Host poll on the HOST thread,
/// takes `before = work::service_total()`, pins THIS thread's test clock,
/// drives ONE covered Worker poll of CostProbe (which advances the clock
/// exactly 5 ns), drops the wrapper, reads `after` and reports the delta
/// before the outer Host poll can settle. The delta isolates the nested
/// Worker settlement EXACTLY: 5 * UNIT, never the one-tick scheduler
/// counterfactual.
#[test]
fn unequal_worker_cost_polls_settle_through_the_real_generation() {
    let name = child_name("unequal_worker_cost_polls_settle_through_the_real_generation");
    run_child(&name, "unequal-cost");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn unequal_worker_cost_polls_settle_through_the_real_generation_child() {
    marker("unequal-cost");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    assert_eq!(
        cell_counters(),
        GateCounters::default(),
        "the child starts ungated"
    );
    // The role announces, then parks on the run signal so the spawn
    // returns (and commits the route) BEFORE any Worker poll exists. The
    // delta channel carries `after - before` out of the role body.
    let (run_tx, run_rx) = oneshot::channel::<()>();
    let (delta_tx, delta_rx) = oneshot::channel::<u128>();
    let running = spawn_with_role(
        "gate-unequal-worker",
        None,
        WorkRole::Server {
            explicit_weight: Some(weight(1)),
        },
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            run_rx.await.expect("the test sends the run signal");
            // Inside the SAME Host poll, on the HOST thread: snapshot the
            // whole-cell service, pin this thread's clock, settle one
            // covered Worker poll of exactly five ticks.
            let before = work::service_total();
            set_test_clock(Some(now()));
            let context = SinkContext::capture();
            let mut gated = Box::pin(context.wrap_gated(CostProbe, WorkLane::Worker));
            let mut executor = Context::from_waker(Waker::noop());
            assert!(
                gated.as_mut().poll(&mut executor).is_pending(),
                "the covered Worker poll stays pending"
            );
            // Dropping the wrapper settles its measured cost BEFORE the
            // outer Host poll settles.
            drop(gated);
            let after = work::service_total();
            set_test_clock(None);
            let _ = delta_tx.send(after - before);
            // A periodic tick re-polls the role after its boot commit, so its Host
            // root registers with the gate even when the run signal was polled
            // before the commit (an idle root is never re-polled otherwise).
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            let stopped = stop.wait();
            tokio::pin!(stopped);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    _ = tick.tick() => {}
                }
            }
            Ok(())
        },
    )
    .await
    .expect("the weighted Server starts");
    run_tx.send(()).expect("the role waits for the run signal");
    let delta = tokio::time::timeout(WAIT, delta_rx)
        .await
        .expect("the role reports the delta in time")
        .expect("the delta channel stays open");
    // The nested Worker settle is EXACTLY five ticks: not the one-tick
    // counterfactual of a poll-count scheduler, and not a wall-clock
    // smear (the clock was pinned on the host thread across the settle).
    assert_eq!(delta, 5 * UNIT, "exactly the measured five ticks");
    assert_ne!(delta, UNIT, "never the one-tick counterfactual");
    // The delta is sent from INSIDE the Host poll; the root registers when that poll
    // settles, which the test thread may outrun: wait, bounded, for the live root.
    wait_active_roots(1, "the Host root registers when its poll settles").await;
    // Counters read while the role is ALIVE: the Worker descendant
    // registered once and was granted once; the Host-lane boot poll
    // registered the root but NEVER grants.
    let after = cell_counters();
    assert_eq!(after.allocations, 1, "one activation");
    assert_eq!(
        after.registrations, 2,
        "the Host root and the Worker descendant each registered once"
    );
    assert_eq!(
        after.grants, 1,
        "Worker dispatches only; Host polls never grant"
    );
    joins(running).await;
}

/// The 65th explicit-weight Server is refused with the typed
/// `SdkError::Budget(BudgetError::WorkAccountCapacity)` BEFORE its build
/// closure runs. Oracle: all 64 weighted accounts stage (the retry after
/// the cancelled boot included — see
/// `a_cancelled_boot_receiver_releases_the_cap_reservation`), the witness
/// role keeps the cell alive, and the refusal attempt moves NO counter.
#[test]
fn the_account_cap_refusal_surfaces_typed_before_any_root_poll() {
    let name = child_name("the_account_cap_refusal_surfaces_typed_before_any_root_poll");
    run_child(&name, "cap-refusal");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn the_account_cap_refusal_surfaces_typed_before_any_root_poll_child() {
    marker("cap-refusal");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    let witness = start_running(WorkRole::Server {
        explicit_weight: Some(weight(1)),
    })
    .await;
    // 63 more accepted weighted Servers: all 64 accounts staged.
    let mut running = Vec::new();
    for _ in 0..63 {
        running.push(
            start_running(WorkRole::Server {
                explicit_weight: Some(weight(1)),
            })
            .await,
        );
    }
    let snapshot = cell_counters();
    assert_eq!(snapshot.allocations, 1, "one activation for all 64");
    // Grants are asserted ONLY as Worker dispatches: Host-lane boot polls
    // never grant, and no root has run a Worker poll here.
    assert_eq!(snapshot.grants, 0, "no Worker dispatch yet");
    let builds = Arc::new(AtomicUsize::new(0));
    let attempted = Arc::clone(&builds);
    let outcome = spawn_with_role(
        "gate-cap-65",
        None,
        WorkRole::Server {
            explicit_weight: Some(weight(1)),
        },
        move |_stop: Stop, mut ready: Ready<()>| {
            attempted.fetch_add(1, Ordering::SeqCst);
            async move {
                ready.announce(Ok(()));
                Ok(())
            }
        },
    )
    .await;
    assert!(
        matches!(
            outcome,
            Err(SdkError::Budget(BudgetError::WorkAccountCapacity))
        ),
        "the typed account-cap refusal surfaces: {outcome:?}"
    );
    assert_eq!(
        builds.load(Ordering::SeqCst),
        0,
        "the refusal never ran the build closure"
    );
    let after = cell_counters();
    assert_eq!(after.allocations, snapshot.allocations, "no new allocation");
    assert_eq!(after.grants, snapshot.grants, "the refusal never granted");
    for role in running {
        joins(role).await;
    }
    joins(witness).await;
}

/// A boot cancelled at the REAL boot receiver: the role DROPS its `Ready`
/// sender without ever announcing, so the parent observes
/// `Err(SdkError::Closed)` and the staged 64th cap reservation is released
/// by the cancellation guard. Oracle: a live witness role plus 62 more
/// accepted Servers hold the generation (the cell is never reset while
/// counters are inspected); the freed slot admits a retry as the 64th,
/// the 65th is refused with the typed `WorkAccountCapacity` BEFORE its
/// build closure runs, and no refusal moves an activation. Grants are not
/// asserted per-root: Host-lane boot polls never grant Worker dispatches,
/// and the accounts stage 64 without any root holding a Worker grant.
#[test]
fn a_cancelled_boot_receiver_releases_the_cap_reservation() {
    let name = child_name("a_cancelled_boot_receiver_releases_the_cap_reservation");
    run_child(&name, "boot-cancel");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn a_cancelled_boot_receiver_releases_the_cap_reservation_child() {
    marker("boot-cancel");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    assert_eq!(
        cell_counters(),
        GateCounters::default(),
        "the child starts ungated"
    );
    // The witness stays alive the WHOLE test: with the witness running,
    // `finalize_drain` can never reset the activation cell before the
    // counters are inspected.
    let witness = start_running(WorkRole::Server {
        explicit_weight: Some(weight(1)),
    })
    .await;
    // 62 more accepted weighted Servers: with the witness, 63 running.
    let mut running = Vec::new();
    for _ in 0..62 {
        running.push(
            start_running(WorkRole::Server {
                explicit_weight: Some(weight(1)),
            })
            .await,
        );
    }
    let before = cell_counters();
    assert_eq!(before.allocations, 1, "one activation for all 63");
    assert_eq!(
        before.grants, 0,
        "no Worker dispatch: Host polls never grant"
    );
    // The 64th reservation: the role drops its Ready sender without any
    // announcement — the boot is cancelled at the REAL boot receiver.
    let outcome = spawn_with_role(
        "gate-boot-cancel",
        None,
        WorkRole::Server {
            explicit_weight: Some(weight(1)),
        },
        move |_stop: Stop, ready: Ready<()>| async move {
            // Dropping the UNANNOUNCED Ready sender (explicit here) closes
            // the boot channel: the parent observes `Closed`.
            drop(ready);
            Ok(())
        },
    )
    .await;
    assert!(
        matches!(&outcome, Err(SdkError::Closed)),
        "the cancelled boot surfaces Closed through the real receiver: {outcome:?}"
    );
    let cancelled = cell_counters();
    assert_eq!(
        cancelled.allocations, before.allocations,
        "the cancelled boot moved no activation"
    );
    assert_eq!(cancelled.grants, before.grants, "no Worker grant moved");
    // The cap slot was released: a new weighted Server succeeds as 64th.
    let retry = start_running(WorkRole::Server {
        explicit_weight: Some(weight(1)),
    })
    .await;
    assert_eq!(
        cell_counters().allocations,
        before.allocations,
        "the active gate never re-allocates"
    );
    // The 65th is refused, typed, BEFORE its build closure ever runs.
    let builds = Arc::new(AtomicUsize::new(0));
    let attempted = Arc::clone(&builds);
    let refusal = spawn_with_role(
        "gate-cap-65",
        None,
        WorkRole::Server {
            explicit_weight: Some(weight(1)),
        },
        move |_stop: Stop, mut ready: Ready<()>| {
            attempted.fetch_add(1, Ordering::SeqCst);
            async move {
                ready.announce(Ok(()));
                Ok(())
            }
        },
    )
    .await;
    assert!(
        matches!(
            refusal,
            Err(SdkError::Budget(BudgetError::WorkAccountCapacity))
        ),
        "the typed account-cap refusal surfaces: {refusal:?}"
    );
    assert_eq!(
        builds.load(Ordering::SeqCst),
        0,
        "the refusal never ran the build closure"
    );
    assert_eq!(
        cell_counters().allocations,
        before.allocations,
        "the refusal moved no activation"
    );
    assert_eq!(
        cell_counters().grants,
        before.grants,
        "the refusal never granted"
    );
    for role in running {
        joins(role).await;
    }
    joins(retry).await;
    joins(witness).await;
}

/// Stop/join/restart at T=4 WITHOUT the pinned (1, 2) layout, so the
/// ACTUALLY configured T=4 sizing is exercised. Oracle: the generation
/// build sized to the installed total (`sized(4)`), exactly ONE activation
/// across the restart, and ZERO Worker grants — grants count Worker
/// dispatches only, and the Host-lane boot/stop polls never grant. An
/// INDEPENDENT witness role stays alive until last, so the cell is never
/// reset while counters are inspected (the last join of a generation
/// replaces the cell and zeroes its counters); no stale-registration
/// claim is grounded in counter values here — the EXACT active-root
/// oracle (`work::active_roots()`, live `WorkGate.tasks` records) proves
/// it: witness only after the first stop/join, witness + target after the
/// restart, witness only after the second stop/join.
#[test]
fn stop_join_restart_at_total_four_sizes_to_the_configured_total() {
    let name = child_name("stop_join_restart_at_total_four_sizes_to_the_configured_total");
    run_child(&name, "restart-t4");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn stop_join_restart_at_total_four_sizes_to_the_configured_total_child() {
    marker("restart-t4");
    // NO pin_layout() here: the scenario exercises the ACTUAL configured
    // T=4 sizing, not the pinned (1, 2) private test layout.
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    assert_eq!(
        cell_counters(),
        GateCounters::default(),
        "the child starts ungated"
    );
    let witness = start_running(WorkRole::Server {
        explicit_weight: Some(weight(1)),
    })
    .await;
    let first = start_running(WorkRole::Server {
        explicit_weight: Some(weight(1)),
    })
    .await;
    let booted = cell_counters();
    // The T=4 receipt: the first generation build sized to the installed
    // split, never the uncapped default.
    assert_eq!(
        probe::sizing_receipt(),
        Some(sized(4)),
        "the installed T=4 sized the generation"
    );
    assert_eq!(booted.allocations, 1, "one activation");
    assert_eq!(
        booted.grants, 0,
        "no Worker dispatch: Host polls never grant"
    );
    wait_active_roots(2, "witness + target: exactly two live roots").await;
    joins(first).await;
    let stopped = cell_counters();
    assert_eq!(stopped.allocations, 1, "the join did not re-activate");
    assert_eq!(stopped.grants, 0, "the Host-lane stop poll never granted");
    wait_active_roots(1, "only the witness root stays live").await;
    let second = start_running(WorkRole::Server {
        explicit_weight: Some(weight(1)),
    })
    .await;
    let restarted = cell_counters();
    assert_eq!(
        restarted.allocations, 1,
        "the active gate never re-allocates"
    );
    assert_eq!(
        restarted.grants, 0,
        "still zero Worker grants after the restart"
    );
    wait_active_roots(
        2,
        "witness + restarted target: no stale record, no missing registration",
    )
    .await;
    joins(second).await;
    wait_active_roots(
        1,
        "the joined target left no stale registration: only the witness",
    )
    .await;
    // The witness joins LAST: only now is the generation fully drained and
    // the cell replaced — no counter is asserted after this point.
    joins(witness).await;
}
