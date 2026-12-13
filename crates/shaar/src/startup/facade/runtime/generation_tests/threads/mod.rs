//! MK-F5A acceptance: the `program_threads` field of [`ProgramTotals`] and
//! the sink-free `Server::run` boundary.
//!
//! The budget install is a process-global singleton, so every scenario runs
//! in its own child process (marker + `run_child`, the exact existing
//! harness). No layout is pinned anywhere in this file: the thread total is
//! observed through the real sizing receipts of the unpinned shared runtime.
//! `Server::run` is always awaited directly: it may be `!Send`, so it is
//! never `tokio::spawn`ed.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{bounded, client_of, closed_port, echo_target, exchange, marker, peer_key, run_child};
use super::{server_of, sized, totals, uncap_sized};
use crate::identity::Identity;
use crate::network::NetworkError;
use crate::startup::facade::runtime::probe;
use crate::startup::facade::{
    AllowList, BudgetError, Client, PeerKey, ProgramBudget, RunningServer, SdkError, Server,
    ServiceStream,
};

const NEITHER_CHILD: &str =
    "startup::facade::runtime::generation_tests::threads::no_declaration_is_uncapped_child";
const THREADS_ONLY_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::",
    "threads_only_sizes_and_stays_uncapped_child",
);
const REFUSAL_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::",
    "capped_sinkless_run_refuses_without_sdk_threads_child",
);
const SLOT_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::",
    "caller_runtime_run_claims_the_startup_slot_child",
);
const BUILDER_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::",
    "builder_program_totals_installs_and_sizes_child",
);
const LATE_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::",
    "late_thread_total_after_start_fails_typed_child",
);
const CEILING_CHILD: &str =
    "startup::facade::runtime::generation_tests::threads::four_thread_ceiling_child";
const CLAIM_CAP_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::",
    "installed_total_sizes_gated_client_start_child",
);
const MERGE_BUILD_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::",
    "streams_merge_into_threads_only_builds_gated_child",
);
const MERGE_EXPLICIT_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::",
    "explicit_handle_observes_proposed_stream_merge_child",
);

#[test]
fn no_declaration_is_uncapped() {
    run_child(NEITHER_CHILD, "neither");
}

/// With neither an install nor a declaration there is no program-wide cap:
/// no stream account and the default runtime sizing.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn no_declaration_is_uncapped_child() {
    marker("neither");
    let server = server_of(echo_target(), 0xD4);
    assert!(
        !server.has_stream_budget(),
        "with neither install nor declaration no stream gate exists"
    );
    let server = server.start().await.expect("the Server starts");
    let client = client_of(&server, 0xD5).await;
    assert_eq!(exchange(&client).await, super::PAYLOAD);
    client.shutdown().await.expect("the Client stops");
    server.shutdown().await.expect("the Server stops");
    assert_eq!(
        probe::sizing_receipt(),
        Some(uncap_sized()),
        "the thread total stays the uncapped default"
    );
}

#[test]
fn threads_only_sizes_and_stays_uncapped() {
    run_child(THREADS_ONLY_CHILD, "threads-size");
}

/// A threads-only total sizes the shared runtime (`W`, `B` from `T`) but
/// builds NO stream account: the Server stays uncapped and a live round works.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn threads_only_sizes_and_stays_uncapped_child() {
    marker("threads-size");
    ProgramBudget::install(totals(None, Some(6))).expect("the threads-only total installs");
    let server = server_of(echo_target(), 0xD4);
    assert!(
        !server.has_stream_budget(),
        "a threads-only total never gates streams"
    );
    let server = server.start().await.expect("the Server starts");
    let client = client_of(&server, 0xD5).await;
    assert_eq!(exchange(&client).await, super::PAYLOAD);
    client.shutdown().await.expect("the Client stops");
    server.shutdown().await.expect("the Server stops");
    assert_eq!(probe::sizing_receipt(), Some(sized(6)));
}

#[test]
fn capped_sinkless_run_refuses_typed() {
    run_child(REFUSAL_CHILD, "run-refusal");
}

/// A declared `program_threads` total refuses a sink-free `Server::run` with
/// a typed budget error naming the field, BEFORE any SDK runtime, host or
/// thread starts.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn capped_sinkless_run_refuses_without_sdk_threads_child() {
    marker("run-refusal");
    ProgramBudget::install(totals(None, Some(4))).expect("the thread total installs");
    let server = server_of(echo_target(), 0xD4);
    // Awaited directly: `Server::run` may be `!Send`, never spawned.
    let outcome = bounded("the refusal resolves", server.run(async {})).await;
    let error = outcome.expect_err("a declared program_threads refuses the sink-free run");
    assert!(
        matches!(
            &error,
            SdkError::Budget(BudgetError::SinkFreeRunThreadsInstalled)
        ),
        "{error:?}"
    );
    assert!(error.to_string().contains("program_threads"), "{error}");
    assert_eq!(
        probe::RUNTIME_STARTS.load(Ordering::SeqCst),
        0,
        "no SDK runtime started"
    );
    assert_eq!(
        probe::HOST_THREAD_STARTS.load(Ordering::SeqCst),
        0,
        "no SDK host started"
    );
    assert_eq!(
        probe::WORKER_THREAD_STARTS.load(Ordering::SeqCst),
        0,
        "no shared-runtime thread started"
    );
}

#[test]
fn caller_runtime_run_claims_the_startup_slot() {
    run_child(SLOT_CHILD, "slot");
}

/// A no-cap caller-runtime sink-free run claims the startup slot: a thread
/// total attempted afterwards is refused `ProgramThreadsAfterStart`, and the
/// immediate-shutdown run still joins cleanly with no SDK runtime started.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn caller_runtime_run_claims_the_startup_slot_child() {
    marker("slot");
    let uncapped = server_of(echo_target(), 0xD4);
    assert!(
        !uncapped.has_stream_budget(),
        "no stream cap is installed before the run"
    );
    bounded("the immediate-shutdown run joins", uncapped.run(async {}))
        .await
        .expect("the caller-runtime run ends cleanly on shutdown");
    assert_eq!(
        ProgramBudget::install(totals(None, Some(6))).unwrap_err(),
        BudgetError::ProgramThreadsAfterStart,
        "the caller-runtime run claimed the startup slot"
    );
    assert_eq!(
        probe::RUNTIME_STARTS.load(Ordering::SeqCst),
        0,
        "no SDK runtime"
    );
    assert_eq!(
        probe::HOST_THREAD_STARTS.load(Ordering::SeqCst),
        0,
        "no SDK host"
    );
}

#[test]
fn builder_program_totals_installs_and_sizes() {
    run_child(BUILDER_CHILD, "builder");
}

/// `ServerBuilder::program_totals` installs through the same process
/// installer: the built Server joins the stream account and its start really
/// uses the declared thread split.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn builder_program_totals_installs_and_sizes_child() {
    marker("builder");
    let server = Server::builder(Identity::from_seed([0xD4; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(super::loopback())
        .forward_to(echo_target())
        .program_totals(totals(Some(2), Some(6)))
        .build()
        .expect("the Server builds with its program totals");
    assert!(
        server.has_stream_budget(),
        "the built Server joined the installed stream account"
    );
    let server = server.start().await.expect("the Server starts");
    let client = client_of(&server, 0xD5).await;
    assert_eq!(exchange(&client).await, super::PAYLOAD);
    client.shutdown().await.expect("the Client stops");
    server.shutdown().await.expect("the Server stops");
    assert_eq!(probe::sizing_receipt(), Some(sized(6)));
}

#[test]
fn late_thread_total_after_start_fails_typed() {
    run_child(LATE_CHILD, "late-start");
}

/// The thread-total installation is serialized against the first generation
/// start: after a Server started, a NEW thread total fails typed and names
/// `program_threads`, while an equal stream declaration still shares.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn late_thread_total_after_start_fails_typed_child() {
    marker("late-start");
    ProgramBudget::install(totals(Some(2), None)).expect("the stream total installs first");
    let server = server_of(echo_target(), 0xD4)
        .start()
        .await
        .expect("the Server starts");
    let late = ProgramBudget::install(totals(None, Some(6)))
        .expect_err("a new thread total after the first start is refused");
    assert_eq!(late, BudgetError::ProgramThreadsAfterStart);
    assert!(late.to_string().contains("program_threads"), "{late}");
    assert!(
        ProgramBudget::install(totals(Some(2), None)).is_ok(),
        "an equal stream declaration still shares after the start"
    );
    server.shutdown().await.expect("the Server stops");
}

#[test]
fn four_thread_ceiling() {
    run_child(CEILING_CHILD, "ceiling");
}

/// The `T=4` ceiling, WITHOUT the pinned test layout: one supervisor, one
/// host, one worker and one blocking slot while a REAL round serves: the
/// handler reads the request before the blocking saturation and echoes the
/// exact payload after the closures finish (asserted by the test). The
/// single blocking slot is deterministically occupied by a channel-gated
/// closure driven from the Server's own handler (so it runs on the shared
/// generation's blocking pool), excess closures queue unstarted, and every
/// queued closure completes after the gate opens. BOTH generations run the
/// SAME saturation round ([`drive_saturation_round`]), so the blocking-slot
/// saturation repeats across the restart. Between the generations the join
/// helper is deterministically HELD at the test-only helper-exit gate
/// immediately before its final `HelperDone`: idle is not published, no
/// second host starts, and a second host start parks at the drain while the
/// helper is held; releasing the gate then flips the teardown to idle. The
/// aggregate simultaneous-SDK-thread peak is read only after the joined
/// teardown and covers the generation boundary.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn four_thread_ceiling_child() {
    marker("ceiling");
    ProgramBudget::install(totals(Some(2), Some(4))).expect("the ceiling total installs");
    // Generation one: the full saturation round; its Client is already
    // stopped inside the round, and its Server is returned still running.
    let mut server = drive_saturation_round(0xD4).await;
    // ---- deterministic helper-exit gate (test-only seam) ----
    // Hold the Server role's join helper immediately before its final
    // `HelperDone` send: the supervisor cannot run the flip (no idle, no
    // restartable generation) while the helper is held.
    let gate = probe::arm_helper_exit_gate();
    let mut shutdown = std::pin::pin!(server.shutdown());
    let waker = std::task::Waker::noop();
    let polled = shutdown
        .as_mut()
        .poll(&mut std::task::Context::from_waker(waker));
    assert!(
        polled.is_pending(),
        "the teardown completed while its helper was still held"
    );
    bounded(
        "the helper parks at the helper-exit gate",
        super::await_receipt(|| probe::HELPER_EXIT_GATE_ENTRIES.load(Ordering::SeqCst) == 1),
    )
    .await;
    // While held: the helper is live, idle is NOT published, and no second
    // host has started.
    assert_eq!(
        probe::class_receipt("join-helper").0,
        1,
        "the held helper is still live"
    );
    assert_ne!(
        probe::phases().last().copied(),
        Some("idle"),
        "idle is published while the helper is held"
    );
    assert_eq!(
        probe::host_events(),
        ["start", "end"],
        "no second host started while the helper is held"
    );
    assert_eq!(
        probe::HOST_THREAD_STARTS.load(Ordering::SeqCst),
        1,
        "only the first generation's host exists while held"
    );
    // And a second host genuinely cannot start while held: one noop-waker
    // poll drives the admission to its drain wait (Pending) without any
    // host start; dropping it cancels a pre-admission wait, so nothing was
    // reserved.
    let mut early = std::pin::pin!(server_of(echo_target(), 0xD6).start());
    let polled = early
        .as_mut()
        .poll(&mut std::task::Context::from_waker(waker));
    assert!(
        polled.is_pending(),
        "the early second start bypassed the held teardown"
    );
    assert_eq!(
        probe::HOST_THREAD_STARTS.load(Ordering::SeqCst),
        1,
        "no host started while the helper held the generation"
    );
    drop(early);
    // Release: the helper sends `HelperDone`, the supervisor joins the
    // helper's ACTUAL OS exit and ONLY THEN runs the flip — idle publishes
    // strictly after the helper is gone.
    drop(gate);
    bounded("the teardown resolves after the release", shutdown.as_mut())
        .await
        .expect("the Server stops");
    assert_eq!(
        probe::phases().last().copied(),
        Some("idle"),
        "idle publishes only after the released helper is joined"
    );
    assert_eq!(
        probe::class_receipt("join-helper").0,
        0,
        "no helper is live once idle is published"
    );
    // Generation two REPEATS the blocking-slot saturation on the restarted
    // generation, then joins its full teardown.
    let mut server = drive_saturation_round(0xD8).await;
    server.shutdown().await.expect("the second Server stops");
    // Joined teardown receipts of BOTH generations precede every read below.
    let (_, blocking_peak, blocking_starts) = probe::class_receipt("blocking");
    assert_eq!(
        blocking_peak, 1,
        "never more than one concurrent blocking closure"
    );
    assert_eq!(
        blocking_starts, 6,
        "three closures per saturation round, both generations saturated"
    );
    assert_eq!(
        probe::sizing_receipt(),
        Some((1, 1)),
        "one worker, one blocking slot"
    );
    assert_eq!(
        probe::SUPERVISOR_STARTS.load(Ordering::SeqCst),
        1,
        "one supervisor"
    );
    assert_eq!(
        probe::HOST_THREAD_STARTS.load(Ordering::SeqCst),
        2,
        "two hosts started"
    );
    // Both generations size (1, 1) and BOTH runtime-thread classes fire
    // tokio's shared `on_thread_start`: one task worker plus one
    // blocking-pool thread (started by the saturation round's closures)
    // per generation.
    assert_eq!(probe::WORKER_THREAD_STARTS.load(Ordering::SeqCst), 4);
    assert!(probe::class_receipt("supervisor").1 <= 1, "supervisor peak");
    assert!(probe::class_receipt("host").1 <= 1, "host peak");
    assert!(
        probe::class_receipt("runtime-thread").1 <= 2,
        "worker + blocking slot"
    );
    assert!(
        probe::class_receipt("join-helper").1 <= 1,
        "one transient helper"
    );
    assert_eq!(
        probe::host_events(),
        ["start", "end", "start", "end"],
        "two hosts, each fully joined before the next starts"
    );
    // One host-join helper per generation: the fixture really observed
    // helper lifetimes, not just a vacuously-true helper peak upper bound.
    assert_eq!(
        probe::ROLE_JOINER_THREAD_STARTS.load(Ordering::SeqCst),
        2,
        "one host-join helper per generation"
    );
    assert_eq!(
        probe::class_receipt("join-helper").0,
        0,
        "no helper live after the restart"
    );
    assert_eq!(
        probe::SUPERVISOR_STARTS.load(Ordering::SeqCst),
        1,
        "one supervisor overall"
    );
    assert!(
        probe::sdk_thread_peak() <= 4,
        "the T=4 ceiling across the restart"
    );
}

/// Builds one saturation-round Server plus its observation channels: the
/// gated closure occupies the generation's ONE blocking slot, two excess
/// closures queue unstarted, and the entry counter of the queued closures
/// proves they cannot run while the slot is owned.
fn saturating_server(
    seed: u8,
) -> (
    Server,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
    Arc<AtomicUsize>,
) {
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (submitted_tx, submitted_rx) = tokio::sync::mpsc::channel(1);
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    // The oneshot entered sender and the non-Clone std gate receiver are
    // parked in slots and taken exactly once, on the first handler
    // invocation, then moved owned into the blocking closure.
    let entered_slot = Arc::new(Mutex::new(Some(entered_tx)));
    let gate_slot = Arc::new(Mutex::new(Some(gate_rx)));
    let excess_entered = Arc::new(AtomicUsize::new(0));
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handler_armed = Arc::clone(&armed);
    let handler_entered = Arc::clone(&entered_slot);
    let handler_gate = Arc::clone(&gate_slot);
    let handler_excess = Arc::clone(&excess_entered);
    let server = Server::builder(Identity::from_seed([seed; 32]))
        .allow(AllowList::new([peer_key(seed.wrapping_add(1))]).expect("the allowlist builds"))
        .bind(super::loopback())
        .handler(move |_peer: PeerKey, mut stream: ServiceStream| {
            let armed = Arc::clone(&handler_armed);
            let entered_slot = Arc::clone(&handler_entered);
            let submitted = submitted_tx.clone();
            let gate_slot = Arc::clone(&handler_gate);
            let excess_entered = Arc::clone(&handler_excess);
            async move {
                // The REAL round: read the request bytes before the blocking
                // saturation starts, so the echo is this stream's own payload.
                let mut request = Vec::new();
                let _ = stream.read_to_end(&mut request).await;
                // Only the FIRST stream drives the blocking saturation.
                if !armed.swap(true, Ordering::SeqCst) {
                    let entered = entered_slot
                        .lock()
                        .expect("the entered slot is not poisoned")
                        .take()
                        .expect("the entered sender is armed exactly once");
                    let gate = gate_slot
                        .lock()
                        .expect("the gate slot is not poisoned")
                        .take()
                        .expect("the gate receiver is armed exactly once");
                    let gated = tokio::task::spawn_blocking(move || {
                        let _exit = probe::note_blocking_enter();
                        // A oneshot send is synchronous: no dropped future.
                        let _ = entered.send(());
                        // Hold the ONE blocking slot until the gate opens.
                        let _ = gate.recv();
                    });
                    // These two queue unstarted: the blocking pool has one
                    // slot. Their bodies increment the entry counter the
                    // moment they actually run.
                    let excess_counter = Arc::clone(&excess_entered);
                    let excess_a = tokio::task::spawn_blocking(move || {
                        excess_counter.fetch_add(1, Ordering::SeqCst);
                        let _exit = probe::note_blocking_enter();
                    });
                    let excess_counter = Arc::clone(&excess_entered);
                    let excess_b = tokio::task::spawn_blocking(move || {
                        excess_counter.fetch_add(1, Ordering::SeqCst);
                        let _exit = probe::note_blocking_enter();
                    });
                    let _ = submitted.send(()).await;
                    let _ = gated.await;
                    let _ = excess_a.await;
                    let _ = excess_b.await;
                }
                // Echo the exact request only after the gated and queued
                // closures finished; shutdown then ends the reply side.
                let _ = stream.write_all(&request).await;
                let _ = stream.shutdown().await;
            }
        })
        .build()
        .expect("the Server builds");
    (server, entered_rx, submitted_rx, gate_tx, excess_entered)
}

/// Drives one full blocking-slot saturation round on a freshly built
/// saturating Server: starts it, runs the real gated round (asserting the
/// single blocking slot at the gated boundary and that the queued closures
/// only entered after the gate opened), stops the Client, and returns the
/// still-running Server for the caller's joined shutdown.
async fn drive_saturation_round(seed: u8) -> RunningServer {
    let (server, mut entered, mut submitted, gate_tx, excess) = saturating_server(seed);
    let server_key = server.address();
    let server = server.start().await.expect("the Server starts");
    let client = Client::builder(Identity::from_seed([seed.wrapping_add(1); 32]), server_key)
        .server_address(server.local_addr().expect("the Server bound loopback"))
        .build()
        .expect("the Client builds")
        .start()
        .await
        .expect("the Client starts");
    let mut stream = bounded("connect resolves in time", client.connect())
        .await
        .expect("connect succeeds");
    stream
        .write_all(super::PAYLOAD)
        .await
        .expect("the payload is sent");
    stream.shutdown().await.expect("the write side closes");
    // The gated closure holds the slot; the excess closures are submitted.
    bounded("the gated closure enters", entered)
        .await
        .expect("the gated closure entered");
    bounded("the excess is submitted", submitted.recv())
        .await
        .expect("the excess closures were submitted");
    let blocking_before = probe::class_receipt("blocking").2;
    let (live, peak, _) = probe::class_receipt("blocking");
    assert_eq!((live, peak), (1, 1), "at most one closure runs; two queue");
    assert_eq!(
        excess.load(Ordering::SeqCst),
        0,
        "a queued closure entered while the gate owned the only slot",
    );
    let _ = gate_tx.send(());
    bounded(
        "the queued closures complete after the gate opens",
        super::await_receipt(|| probe::class_receipt("blocking").2 - blocking_before == 3),
    )
    .await;
    assert_eq!(
        excess.load(Ordering::SeqCst),
        2,
        "both queued closures entered only after the gate opened",
    );
    // The round is real: the handler echoed this stream's exact payload
    // after the blocking closures finished; the bounded await is only a
    // hang watchdog, the reply content is the oracle.
    let mut reply = Vec::new();
    bounded("the echo arrives in time", stream.read_to_end(&mut reply))
        .await
        .expect("the echo reads");
    assert_eq!(reply, super::PAYLOAD, "the round echoed the exact payload");
    client.shutdown().await.expect("the Client stops");
    server
}

#[test]
fn installed_total_sizes_gated_client_start() {
    run_child(CLAIM_CAP_CHILD, "claim-cap");
}

/// The complementary order to the install race: the thread total installs
/// FIRST, the Client start is gated at the SAME admission point, and before
/// the release NOTHING is sized and no generation exists; after the release
/// the start is sized to the installed `sized(6)` split (never the ignored
/// default) and resolves with the typed connect error of its closed
/// destination port. An equal total then shares.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn installed_total_sizes_gated_client_start_child() {
    marker("claim-cap");
    ProgramBudget::install(totals(None, Some(6))).expect("the thread total installs first");
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel();
    probe::hold_register_gate(gate_rx);
    let mut start = std::pin::pin!(
        Client::builder(Identity::from_seed([0xD5; 32]), peer_key(0xD4))
            .server_address(closed_port())
            .build()
            .expect("the Client builds")
            .start()
    );
    // One noop-waker poll drives the start synchronously to its FIRST await
    // point — the admission gate the spawn parks at — so a `Pending` result
    // deterministically proves the start reached the gate. The claim itself
    // refuses silently under an installed total (`claim_generation_start`
    // returns `false`), so there is no claim receipt to await here.
    let waker = std::task::Waker::noop();
    let polled = start
        .as_mut()
        .poll(&mut std::task::Context::from_waker(waker));
    assert!(
        polled.is_pending(),
        "the start ended before its admission gate"
    );
    // Before the gate opens: no generation sized, nothing started, no cap
    // ignored — the start cannot even bind while parked at admission.
    assert_eq!(
        probe::sizing_receipt(),
        None,
        "no generation is sized before the gate opens",
    );
    assert_eq!(
        probe::RUNTIME_STARTS.load(Ordering::SeqCst),
        0,
        "nothing started while gated"
    );
    let _ = gate_tx.send(());
    // The capped start dials the CLOSED probe port on the shared, sized
    // generation: the typed outcome is the direct connect error.
    let outcome = bounded("the gated start resolves", start.as_mut()).await;
    assert!(
        matches!(
            &outcome,
            Err(SdkError::Network(NetworkError::Connect { .. }))
        ),
        "the start dials a closed port, so it fails typed Connect: {outcome:?}"
    );
    assert_eq!(
        probe::sizing_receipt(),
        Some(sized(6)),
        "the installed total sized the generation, never the default split",
    );
    assert_eq!(
        probe::RUNTIME_STARTS.load(Ordering::SeqCst),
        1,
        "exactly one generation"
    );
    // The installed total shares: an equal declaration succeeds.
    assert!(
        ProgramBudget::install(totals(None, Some(6))).is_ok(),
        "the equal thread total shares",
    );
}

#[test]
fn streams_merge_into_threads_only_builds_gated() {
    run_child(MERGE_BUILD_CHILD, "merge-build");
}

/// A streams declaration that merges into an EXISTING threads-only installed
/// budget within the SAME builder commit must yield a gated build: the
/// registration resolves its cap from the transaction's planned totals, not
/// the stale (still stream-less) totals cell. This child pins the INHERITED
/// path; `explicit_handle_observes_proposed_stream_merge_child` pins the
/// explicit-process-handle path.
#[test]
#[ignore = "runs only as a spawned child process"]
fn streams_merge_into_threads_only_builds_gated_child() {
    marker("merge-build");
    ProgramBudget::install(totals(None, Some(6))).expect("the threads-only total installs");
    let inherited = Server::builder(Identity::from_seed([0xD4; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(super::loopback())
        .forward_to(echo_target())
        .program_totals(totals(Some(4), None))
        .build()
        .expect("the merging build succeeds");
    assert!(
        inherited.has_stream_budget(),
        "the inherited build joins the merged stream cap",
    );
    // The merge pinned the stream field at four.
    assert_eq!(
        ProgramBudget::install(totals(Some(5), None)).unwrap_err(),
        BudgetError::ConflictingProgramStreams,
    );
}

#[test]
fn explicit_handle_observes_proposed_stream_merge() {
    run_child(MERGE_EXPLICIT_CHILD, "merge-explicit");
}

/// The explicit PROCESS-handle path of the same merge: the handle was
/// created while the budget was threads-only, and the SAME build proposes
/// the stream total — the build must be gated through the resolved planned
/// cap, never left stale-uncapped with the streams installed anyway.
#[test]
#[ignore = "runs only as a spawned child process"]
fn explicit_handle_observes_proposed_stream_merge_child() {
    marker("merge-explicit");
    let handle =
        ProgramBudget::install(totals(None, Some(6))).expect("the threads-only total installs");
    let merged = Server::builder(Identity::from_seed([0xD4; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(super::loopback())
        .forward_to(echo_target())
        .budget(handle, 1)
        .program_totals(totals(Some(2), None))
        .build()
        .expect("the merging explicit-handle build succeeds");
    assert!(
        merged.has_stream_budget(),
        "the explicit process handle observes the proposed stream merge",
    );
    // The merge really installed: an equal declaration shares.
    assert!(
        ProgramBudget::install(totals(Some(2), None)).is_ok(),
        "the merged stream field pins",
    );
}
