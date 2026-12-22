//! Generation stage/reset determinism over the REAL `spawn` path: the ONE
//! register gate proves a role parked BEFORE its admission, a witness join
//! then drains and resets the generation (replacing the activation cell),
//! and the released role must stage, commit and settle its Worker polls on
//! the CURRENT cell — never the pre-reset one. The child-process harness
//! isolates the process-global generation, exactly like
//! [`poll_gate_production`](super::poll_gate_production).

use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::task::LocalSet;

use super::super::super::generation_tests::totals;
use super::super::super::probe;
use super::super::super::{Ready, Running, Stop, spawn_with_role};
use super::super::{WAIT, marker, pin_layout, run_child};
use super::wait_active_roots;
use crate::network::observe::SinkContext;
use crate::startup::facade::budget::{GateCounters, Owner, set_test_clock};
use crate::startup::facade::runtime::generation::work;
use crate::startup::facade::{ProgramBudget, SdkError, WorkLane, WorkRole};

/// One fixed-point service tick: the exact unit the cell ledger settles.
const UNIT: u128 = 1u128 << 64;

fn weight(weight: u32) -> NonZeroU32 {
    NonZeroU32::new(weight).expect("a positive test weight")
}

/// The role body's inner Worker source: pins the test clock ONE tick ahead
/// of its guard's start on the HOST thread, so the covered poll settles a
/// DETERMINISTIC measured cost of exactly one tick through the REAL
/// generation wrapper of the CURRENT cell.
struct CostProbe {
    polls: Arc<AtomicUsize>,
}

impl Future for CostProbe {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let probe = self.get_mut();
        probe.polls.fetch_add(1, Ordering::SeqCst);
        let ticked = crate::startup::facade::budget::now()
            .checked_add(Duration::from_nanos(1))
            .expect("the test clock advances");
        set_test_clock(Some(ticked));
        Poll::Pending
    }
}

/// RAII release side of the register gate: dropping it opens the gate, so a
/// panicking test can never leave a spawn parked before its admission.
struct RegisterGateRelease(Option<oneshot::Sender<()>>);

impl Drop for RegisterGateRelease {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

fn child_name(test: &str) -> String {
    format!("startup::facade::runtime::tests::work::poll_gate_generation::{test}_child")
}

/// Runs until the stop, polled by a periodic tick: a root registers with the
/// gate on its first poll AFTER its boot commit, and an idle one is never
/// polled again.
async fn tick_until_stopped(stop: Stop) {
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
}

/// A weighted Server that announces and runs until it is stopped: the
/// old-generation witness (its live root keeps the first cell pinned).
async fn start_witness() -> Running<()> {
    spawn_with_role(
        "gate-gen-witness",
        None,
        WorkRole::Server {
            explicit_weight: Some(weight(1)),
        },
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            tick_until_stopped(stop).await;
            Ok(())
        },
    )
    .await
    .expect("the witness starts and activates the gate")
}

/// The gate-parked role must land on the generation that admits it AFTER a
/// full drain/reset, and its Worker polls must settle on the CURRENT cell.
#[test]
fn gate_parked_role_stages_and_settles_on_the_reset_generation() {
    let name = child_name("gate_parked_role_stages_and_settles_on_the_reset_generation");
    run_child(&name, "gen-reset");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn gate_parked_role_stages_and_settles_on_the_reset_generation_child() {
    marker("gen-reset");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    assert_eq!(
        work::counters(),
        GateCounters::default(),
        "the child starts ungated"
    );
    // The OLD-generation witness keeps the first cell alive until its join
    // drains the generation and replaces the cell (finalize_drain): it runs
    // until the test asks it to stop.
    let witness = start_witness().await;
    assert_eq!(
        work::counters().allocations,
        1,
        "the witness activated the gate"
    );
    // Arm the register gate BEFORE the target spawn: the target parks
    // BEFORE its admission (nothing staged yet).
    let (release_tx, gate_rx) = oneshot::channel::<()>();
    let _gate = RegisterGateRelease(Some(release_tx));
    probe::hold_register_gate(gate_rx);
    // The target spawn is pinned on a private LocalSet task so the test
    // drives it only while waiting on the entry receipt — never past it.
    let (spawned_tx, spawned_rx) = oneshot::channel::<Result<Running<()>, SdkError>>();
    let (run_tx, run_rx) = oneshot::channel::<()>();
    let (delta_tx, delta_rx) = oneshot::channel::<u128>();
    let polls = Arc::new(AtomicUsize::new(0));
    let role_polls = Arc::clone(&polls);
    let local = LocalSet::new();
    local.spawn_local(async move {
        let started = spawn_with_role(
            "gate-gen-target",
            None,
            WorkRole::Server {
                explicit_weight: Some(weight(1)),
            },
            move |stop: Stop, mut ready: Ready<()>| async move {
                ready.announce(Ok(()));
                run_rx.await.expect("the test sends the run signal");
                // Inside the SAME Host poll, on the HOST thread: snapshot
                // the CURRENT cell, settle ONE covered Worker poll of
                // exactly one tick through the captured route's context.
                let before = work::service_total();
                set_test_clock(Some(crate::startup::facade::budget::now()));
                let context = SinkContext::capture();
                let mut gated =
                    Box::pin(context.wrap_gated(CostProbe { polls: role_polls }, WorkLane::Worker));
                let mut executor = Context::from_waker(Waker::noop());
                assert!(
                    gated.as_mut().poll(&mut executor).is_pending(),
                    "the covered Worker poll stays pending"
                );
                // Dropping the wrapper settles its measured cost BEFORE the
                // outer Host poll can settle its own turn.
                drop(gated);
                let after = work::service_total();
                set_test_clock(None);
                let _ = delta_tx.send(after - before);
                // The run signal may be read by the poll that began before
                // the boot commit, so the root needs a later one.
                tick_until_stopped(stop).await;
                Ok(())
            },
        )
        .await;
        let _ = spawned_tx.send(started);
    });
    local
        .run_until(async {
            tokio::time::timeout(WAIT, async {
                while probe::register_gate_entries() < 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the target parks at the armed register gate in time");
        })
        .await;
    // EXACT entry receipt: the target provably entered the armed gate (and
    // so parked before any staging or admission) exactly once.
    assert_eq!(
        probe::register_gate_entries(),
        1,
        "the target entered the armed register gate exactly once"
    );
    wait_active_roots(
        1,
        "the witness is the only live root: the parked target registered nothing",
    )
    .await;
    // The witness join drains the whole generation and replaces the cell.
    let mut witness = witness;
    witness.request_stop();
    assert!(
        tokio::time::timeout(WAIT, witness.wait())
            .await
            .expect("the witness joins in time")
            .is_ok(),
        "the witness ended cleanly"
    );
    // The reset happened: a FRESH, INACTIVE cell replaced the old one.
    assert_eq!(
        work::counters(),
        GateCounters::default(),
        "the drain reset the generation to a fresh inactive cell"
    );
    // Release the gate (RAII guard drop); the target must now stage on the
    // NEW cell, be admitted by the NEW generation, and boot.
    drop(_gate);
    // Drive the LocalSet until the spawn completes: the new role boots on
    // the reset generation.
    let started = local
        .run_until(async {
            tokio::time::timeout(WAIT, spawned_rx)
                .await
                .expect("the target starts in time after the gate opens")
                .expect("the target spawn slot stays open")
        })
        .await;
    let mut target = started.expect("the target starts on the reset generation");
    // The CURRENT cell is active with exactly the target's root staged on
    // it; the pre-reset cell is gone, so any stale route would charge
    // nothing visible here.
    assert_eq!(
        work::counters().allocations,
        1,
        "the NEW cell activated once"
    );
    // The child pins the private layout, which wins over the total (the
    // total-driven split is proven by the install fixtures): the reset
    // generation reports the pinned layout, not an unsized host.
    assert_eq!(
        probe::sizing_receipt(),
        Some((1, 2)),
        "the reset generation sized its host again (pinned layout)"
    );
    // Trigger the Worker poll and observe the exact one-tick settlement on
    // the CURRENT cell (the old pre-staging behavior would have charged the
    // dropped pre-reset cell and left `service_total()` at zero).
    run_tx
        .send(())
        .expect("the target waits for the run signal");
    let delta = tokio::time::timeout(WAIT, delta_rx)
        .await
        .expect("the target reports the delta in time")
        .expect("the delta channel stays open");
    assert_eq!(
        delta, UNIT,
        "exactly one Worker poll cost settled on the CURRENT cell"
    );
    assert_eq!(
        polls.load(Ordering::SeqCst),
        1,
        "the covered Worker source polled exactly once"
    );
    // The target's Host root polled AFTER its commit (the run signal), so it
    // is registered on the reset generation's cell now.
    wait_active_roots(
        1,
        "exactly the target root registered on the reset generation",
    )
    .await;
    target.request_stop();
    assert!(
        tokio::time::timeout(WAIT, target.wait())
            .await
            .expect("the target joins in time")
            .is_ok(),
        "the target ended cleanly"
    );
}

/// A Server that ends on its own frees its work account when `wait`
/// reports the end: no stop request and no handle drop are involved, so
/// finished Servers can never fill the 64-account cap.
#[test]
fn a_server_that_ends_on_its_own_frees_its_account_at_wait() {
    let name = child_name("a_server_that_ends_on_its_own_frees_its_account_at_wait");
    run_child(&name, "self-end");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn a_server_that_ends_on_its_own_frees_its_account_at_wait_child() {
    marker("self-end");
    pin_layout();
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    // The witness keeps the generation and its cell alive; it is instance 1.
    let mut witness = start_witness().await;
    let mut ending = spawn_with_role(
        "gate-self-end",
        None,
        WorkRole::Server {
            explicit_weight: Some(weight(1)),
        },
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            Ok(())
        },
    )
    .await
    .expect("the self-ending Server starts");
    assert!(
        tokio::time::timeout(WAIT, ending.wait())
            .await
            .expect("the role ends in time")
            .is_ok(),
        "the role ended cleanly"
    );
    assert!(
        work::service_of(Owner::Server(1)).is_some(),
        "the witness account is live"
    );
    assert!(
        work::service_of(Owner::Server(2)).is_none(),
        "the Server that ended on its own freed its account at wait"
    );
    witness.request_stop();
    assert!(
        tokio::time::timeout(WAIT, witness.wait())
            .await
            .expect("the witness joins in time")
            .is_ok(),
        "the witness ended cleanly"
    );
}
