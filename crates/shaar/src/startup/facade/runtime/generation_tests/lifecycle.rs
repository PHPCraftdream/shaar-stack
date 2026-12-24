//! Generation lifecycle: the restart-admission drain interleave.

use std::sync::atomic::Ordering;

use tokio::sync::oneshot;
use tokio::task::yield_now;

use super::super::Running;
use super::*;
use crate::startup::facade::runtime::probe;

const LIFECYCLE_CHILD: &str =
    "startup::facade::runtime::generation_tests::lifecycle::lifecycle_restart_never_overlaps_child";
const DISTINCT_CHILD: &str = "startup::facade::runtime::generation_tests::lifecycle::distinct_roles_exchange_and_stop_independently_child";
const DRAIN_ONCE_CHILD: &str =
    "startup::facade::runtime::generation_tests::lifecycle::only_the_last_role_drains_child";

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

#[test]
fn distinct_roles_exchange_and_stop_independently() {
    run_child(DISTINCT_CHILD, "distinct");
}

/// Bounded wait for a runtime-thread live receipt; the timeout only guards a
/// hang, never a timing oracle.
async fn await_class_live(expected: usize) {
    while probe::class_receipt("runtime-thread").0 != expected {
        yield_now().await;
    }
}

/// One forwarding Server role with an allowlist naming exactly ONE client key.
async fn allowed_server(target: std::net::SocketAddr, seed: u8, client_seed: u8) -> RunningServer {
    Server::builder(Identity::from_seed([seed; 32]))
        .bind(loopback())
        .forward_to(target)
        .allow(AllowList::new([peer_key(client_seed)]).expect("the allowlist builds"))
        .build()
        .expect("the Server builds")
        .start()
        .await
        .expect("the Server starts")
}

/// A synthetic role that parks TWO gated raw blocking closures — one per
/// blocking slot of the pinned private layout — inside the shared runtime's
/// blocking pool, then submits TWO excess closures on the SAME shared runtime.
/// Each gated closure sends an entry receipt through its own oneshot before
/// parking on its gate; only after BOTH entry receipts does the role submit
/// the excess closures (so B=2 backpressure is proven on the shared runtime,
/// not the caller's) and return an `excess_submitted` receipt: a real slot
/// hold, not a yield count or a sleep. The excess join handles stay inside
/// the role and are awaited after the gates open.
fn two_gated_slots(
    entered_a: oneshot::Sender<()>,
    entered_b: oneshot::Sender<()>,
    gate_a: std::sync::mpsc::Receiver<()>,
    gate_b: std::sync::mpsc::Receiver<()>,
    excess_submitted: oneshot::Sender<()>,
) -> WaiterBuild {
    Box::new(move |stop: super::Stop, mut ready: super::Ready<()>| {
        Box::pin(async move {
            ready.announce(Ok(()));
            let (role_entered_a, role_entered_rx_a) = oneshot::channel::<()>();
            let (role_entered_b, role_entered_rx_b) = oneshot::channel::<()>();
            let first = tokio::task::spawn_blocking(move || {
                let _exit = probe::note_blocking_enter();
                let _ = entered_a.send(());
                let _ = role_entered_a.send(());
                let _ = gate_a.recv();
            });
            let second = tokio::task::spawn_blocking(move || {
                let _exit = probe::note_blocking_enter();
                let _ = entered_b.send(());
                let _ = role_entered_b.send(());
                let _ = gate_b.recv();
            });
            // Both gated slots hold their entry receipts BEFORE the excess
            // submissions: B is provably full, so the excess closures queue
            // unstarted on this shared runtime.
            let _ = role_entered_rx_a.await;
            let _ = role_entered_rx_b.await;
            let excess_first = tokio::task::spawn_blocking(|| {
                let _exit = probe::note_blocking_enter();
            });
            let excess_second = tokio::task::spawn_blocking(|| {
                let _exit = probe::note_blocking_enter();
            });
            let _ = excess_submitted.send(());
            stop.wait().await;
            let _ = first.await;
            let _ = second.await;
            // The gates opened before the stop, so the excess closures ran;
            // keep the join handles owned to the end (never dropped detached).
            let _ = excess_first.await;
            let _ = excess_second.await;
            Ok(())
        })
    })
}

/// The restored MK-F3 acceptance: several DISTINCT Servers and Clients exchange
/// the EXACT payload, one role stops without interrupting the others, the
/// post-handshake allowlist denial stays typed at its honest boundary, and the
/// pinned private layout (supervisor=1, host=1, W=1, B=2) holds a proven
/// thread peak: two gated blocking jobs hold both slots, excess submissions
/// queue unstarted, and the supervisor + host + worker/blocking peak stays <=5.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn distinct_roles_exchange_and_stop_independently_child() {
    marker("distinct");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    // The counted echo target receipts every ACCEPTED connection: the exact
    // per-target witness behind the crossed-denial assertion.
    let (target, accepted) = counted_echo_target();
    // --- Several distinct Server+Client rounds, exact payload exchange. ---
    let server_a = allowed_server(target, 0xA1, 0xA2).await;
    let server_b = allowed_server(target, 0xB1, 0xB2).await;
    let client_a = client_of(&server_a, 0xA2).await;
    let client_b = client_of(&server_b, 0xB2).await;
    assert_eq!(exchange(&client_a).await, PAYLOAD, "round A echoes exactly");
    assert_eq!(exchange(&client_b).await, PAYLOAD, "round B echoes exactly");
    // --- The honest post-handshake denial boundary (crossed start). ---
    // Boundary scope: this direct-shape test denies at ENDPOINT TRANSPORT
    // admission (`Endpoint::finish_inbound`, `network/admission/mod.rs`), not
    // at the Dispatcher, so it does NOT catch removal of only dispatch's
    // duplicate allowlist check while transport admission still holds.
    let allowed = accepted.load(Ordering::SeqCst);
    let crossed = Client::builder(Identity::from_seed([0xF5; 32]), server_a.address())
        .server_address(server_a.local_addr().expect("the Server A bound loopback"))
        .build()
        .expect("the crossed Client builds")
        .start();
    crossed_start_is_refused(crossed, "the crossed client", &accepted, allowed).await;
    // --- One role stops WITHOUT interrupting the others. ---
    client_a.shutdown().await.expect("the Client A stops");
    assert_eq!(
        exchange(&client_b).await,
        PAYLOAD,
        "round B survives round A's stop"
    );
    let client_a2 = client_of(&server_a, 0xA2).await;
    assert_eq!(
        exchange(&client_a2).await,
        PAYLOAD,
        "the Server A still serves after its own client stopped"
    );
    // --- The gated blocking ceiling: B=2 slots, excess queues, peak <=5. ---
    let ((slot_a_tx, slot_a_rx), (slot_a_open, slot_a_gate)) =
        (oneshot::channel::<()>(), std::sync::mpsc::channel::<()>());
    let ((slot_b_tx, slot_b_rx), (slot_b_open, slot_b_gate)) =
        (oneshot::channel::<()>(), std::sync::mpsc::channel::<()>());
    let (excess_submitted_tx, excess_submitted_rx) = oneshot::channel::<()>();
    let mut holder = spawn(
        "gen-distinct-holder",
        None,
        two_gated_slots(
            slot_a_tx,
            slot_b_tx,
            slot_a_gate,
            slot_b_gate,
            excess_submitted_tx,
        ),
    )
    .await
    .expect("the slot-holding role starts");
    bounded("the first slot's entry receipt arrives", slot_a_rx)
        .await
        .expect("the first closure entered its slot");
    bounded("the second slot's entry receipt arrives", slot_b_rx)
        .await
        .expect("the second closure entered its slot");
    // The role itself submitted the excess closures on the SHARED runtime,
    // after both gated entries: the receipt proves the submissions happened
    // while both B slots remain gated, so both queue unstarted.
    bounded(
        "the excess submissions receipt arrives",
        excess_submitted_rx,
    )
    .await
    .expect("the role submitted the excess closures");
    // Deterministic quiet point: both slot entries and both excess
    // submissions receipted, so a queued entry cannot arrive late.
    bounded("the runtime-thread live receipt settles in time", async {
        await_class_live(3).await
    })
    .await;
    // --- The thread-peak proof. ---
    let (runtime_live, runtime_peak, _) = probe::class_receipt("runtime-thread");
    assert_eq!(
        (runtime_live, runtime_peak),
        (3, 3),
        "one worker plus the B=2 blocking threads, never more"
    );
    let (blocking_live, blocking_peak, blocking_starts) = probe::class_receipt("blocking");
    assert_eq!(
        (blocking_live, blocking_peak),
        (2, 2),
        "submissions exceed B while closure entries stay at B"
    );
    assert_eq!(blocking_starts, 2, "only the two slot closures ran so far");
    bounded(
        "the supervisor start receipt settles in time",
        probe::await_supervisor_start(),
    )
    .await;
    let (_, supervisor_peak, _) = probe::class_receipt("supervisor");
    let (_, host_peak, _) = probe::class_receipt("host");
    assert_eq!(
        (supervisor_peak, host_peak),
        (1, 1),
        "the host and supervisor stay single-threaded"
    );
    let (supervisors, hosts, _, roles, runtimes) = counters();
    assert_eq!(
        (supervisors, hosts, roles, runtimes),
        (1, 1, 0, 1),
        "one shared generation: every role runs on the shared runtime"
    );
    assert!(
        supervisor_peak + host_peak + runtime_peak <= 5,
        "the supervisor + host + worker/blocking peak stays within the five-thread ceiling"
    );
    // --- Release: the gates open, the excess closures finally run; the role
    // owns their join handles and joins them after its stop. ---
    let _ = slot_a_open.send(());
    let _ = slot_b_open.send(());
    holder.request_stop();
    bounded("the slot-holding role joins", holder.wait())
        .await
        .expect("the slot-holding role ends");
    assert_eq!(
        probe::class_receipt("blocking"),
        (0, 2, 4),
        "all four closures entered and exited the blocking class"
    );
    // D.1 final witness: after all four closure handles are joined, re-read
    // the OS runtime-thread receipt. The single worker (W=1) stays alive
    // until generation teardown, so the live count settles back to 1; if a
    // third blocking thread had been spawned late for the excess closures,
    // the peak would read 4. Mutation oracle: raising the blocking ceiling
    // (or dropping the B=2 backpressure) makes a third blocking thread spawn
    // immediately at submission, so this post-join peak assertion fails.
    bounded(
        "the runtime-thread live count settles after the joins",
        async { await_class_live(1).await },
    )
    .await;
    // `runtime-thread` starts count OS thread starts, not blocking closure
    // admissions: one worker plus at most the two blocking OS threads, so no
    // exact starts equality is asserted — only the peak ceiling above.
    let (_, post_join_peak, post_join_starts) = probe::class_receipt("runtime-thread");
    assert!(
        post_join_peak <= 3,
        "no late third blocking thread after the excess jobs finish: peak {post_join_peak} exceeds W=1+B=2"
    );
    assert!(
        post_join_starts <= 3,
        "OS thread starts stay within one worker plus the B=2 blocking threads: got {post_join_starts}"
    );
    // --- Teardown: every role stops and joins cleanly. ---
    client_b.shutdown().await.expect("the Client B stops");
    client_a2
        .shutdown()
        .await
        .expect("the second Client A stops");
    server_a.shutdown().await.expect("the Server A stops");
    server_b.shutdown().await.expect("the Server B stops");
}

#[test]
fn only_the_last_role_drains() {
    run_child(DRAIN_ONCE_CHILD, "drain-once");
}

/// Of two finishing roles only the last one drains the bootstrap DNS writer.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn only_the_last_role_drains_child() {
    marker("drain-once");
    let mut first = spawn(name_of(0), None, waiter_ready())
        .await
        .expect("the role starts");
    let mut second = spawn(name_of(1), None, waiter_ready())
        .await
        .expect("the role starts");
    bounded("the first role stops", first.shutdown())
        .await
        .expect("a clean stop");
    assert_eq!(probe::LAST_ROLE_DRAINS.load(Ordering::SeqCst), 0);
    bounded("the last role stops", second.shutdown())
        .await
        .expect("a clean stop");
    assert_eq!(probe::LAST_ROLE_DRAINS.load(Ordering::SeqCst), 1);
}
