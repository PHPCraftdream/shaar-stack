//! Generation lifecycle: the restart-admission drain interleave.

use std::sync::atomic::Ordering;

use tokio::sync::oneshot;

use super::super::Running;
use super::{await_receipt, bounded, counters, marker, run_child, spawn, waiter_ready};
use crate::startup::facade::runtime::probe;

const LIFECYCLE_CHILD: &str =
    "startup::facade::runtime::generation_tests::lifecycle::lifecycle_restart_never_overlaps_child";

/// The lifecycle roles' fixed names.
fn name_of(index: usize) -> &'static str {
    ["gen-lifecycle-a", "gen-lifecycle-b"][index]
}

/// The last lifecycle role: a synthetic waiter that additionally parks one
/// RAW blocking closure — test-only and INTENTIONALLY unwrapped, so it
/// carries no per-role activity lease — inside the shared runtime's blocking
/// pool, so the host teardown's runtime drop cannot finish until the gate
/// opens: a real hold, not a yield-count or a sleep.
fn gated_teardown_hold(
    gate: std::sync::mpsc::Receiver<()>,
    entered: oneshot::Sender<()>,
) -> super::WaiterBuild {
    Box::new(move |stop: super::Stop, mut ready: super::Ready<()>| {
        Box::pin(async move {
            let stop = stop.wait();
            ready.announce(Ok(()));
            let job = tokio::task::spawn_blocking(move || {
                let _ = entered.send(());
                let _ = gate.recv();
            });
            drop(job); // detached on purpose: raw app work is outside SDK ownership
            stop.await;
            Ok(())
        })
    })
}

#[test]
fn lifecycle_restart_never_overlaps() {
    run_child(LIFECYCLE_CHILD, "lifecycle");
}

/// The lifecycle receipts run idle -> starting -> running with no draining
/// while any role is live; the restart starts the next role WHILE the old
/// generation drains — the admission waits the drain out, the drain-trigger
/// role's acknowledgement follows the host teardown, and only then does the
/// next role start a fresh generation (a second host, never a role OS thread).
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn lifecycle_restart_never_overlaps_child() {
    marker("lifecycle");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    let mut running = Vec::<Running<()>>::new();
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let (closure_entered_tx, closure_entered_rx) = oneshot::channel::<()>();
    running.push(
        spawn(name_of(0), None, waiter_ready())
            .await
            .expect("the role starts"),
    );
    // The second (last-ending) role holds the gated raw blocking closure
    // that parks the HOST teardown while the restart admission runs.
    running.push(
        spawn(
            name_of(1),
            None,
            gated_teardown_hold(gate_rx, closure_entered_tx),
        )
        .await
        .expect("the role starts"),
    );
    let phases = probe::phases();
    let first_running = phases
        .iter()
        .position(|phase| *phase == "running")
        .expect("the generation reached running");
    assert!(
        !phases[..first_running].contains(&"draining"),
        "nothing drained while roles were live: {phases:?}"
    );
    let (_, hosts_before, _, _, _) = counters();
    // The teardown hold is armed only once the raw closure really entered
    // its blocking slot: an entry receipt, not a sleep.
    bounded(
        "the raw blocking closure entered in time",
        closure_entered_rx,
    )
    .await
    .expect("the entry receipt arrives");
    // Stop both old roles. Once BOTH raw join receipts resolved, the leases
    // dropped, so the generation is provably draining (host teardown pending)
    // and the restart's admission is issued deterministically in that window.
    // The hold is REAL, not a timing bet: B's raw blocking closure parks
    // inside the shared runtime's blocking pool until the gate opens.
    running[0].request_stop();
    running[1].request_stop();
    let mut join_receipts: Vec<_> = running
        .iter_mut()
        .map(|r| r.joining.take().expect("the join receipt is pending"))
        .collect();
    for receipt in join_receipts.drain(..) {
        let _ = bounded("the raw join receipt resolves in time", receipt).await;
    }
    assert!(
        probe::phases().contains(&"draining"),
        "both leases dropped: the generation is draining while the raw closure holds the teardown"
    );
    // The next role starts while the old generation drains: the admission
    // observes `draining` and waits the teardown out. Its POLLED receipt (a
    // probe hook inside the draining branch) arrives before the hold opens.
    // The admission future is a caller-thread fixture and `tokio::spawn`
    // would demand `Send`, so it is driven as a LOCAL task on this thread.
    let local = tokio::task::LocalSet::new();
    let restarted = local
        .run_until(async {
            let restart = tokio::task::spawn_local(spawn("gen-lifecycle-c", None, waiter_ready()));
            bounded(
                "the restart admission is polled while the old generation drains",
                async {
                    await_receipt(|| probe::ADMISSION_DRAIN_POLLS.load(Ordering::SeqCst) >= 1).await
                },
            )
            .await;
            // The deterministic teardown hold releases only now, after the
            // restart admission was PROVEN polled inside the draining window.
            let _ = gate_tx.send(());
            for role in running.iter_mut() {
                bounded("the joined stop resolves", role.wait())
                    .await
                    .expect("the old role ends");
            }
            assert!(
                probe::phases().contains(&"draining"),
                "the old generation drained between the roles: {:?}",
                probe::phases()
            );
            bounded("the restart admission resolves in time", restart)
                .await
                .expect("the restarted role starts after the drain")
        })
        .await;
    let mut restarted = restarted.expect("the restarted role starts after the drain");
    // A restart runs on a fresh generation: a second host thread, after the
    // first generation fully drained, and never a role OS thread. The
    // runtime-thread starts only grow: task workers and blocking-pool
    // threads share one class, so the receipt is a floor, not a fixed count.
    let (_, hosts_after, workers_after, roles, _) = counters();
    assert_eq!(hosts_after, hosts_before + 1, "a fresh generation host");
    assert!(workers_after >= 1, "the fresh generation runs a worker");
    assert_eq!(roles, 0, "roles never own OS threads");
    // The restarted role stops and joins; the synthetic future ends on stop.
    restarted.request_stop();
    bounded("the restarted role joins", restarted.wait())
        .await
        .expect("the restarted role ends");
    assert_eq!(
        probe::phases().last().copied(),
        Some("idle"),
        "the generation returned to idle: {:?}",
        probe::phases()
    );
}
