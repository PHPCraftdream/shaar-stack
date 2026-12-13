//! MK-F5A acceptance: the `program_threads` field of [`ProgramTotals`] and
//! the sink-free `Server::run` boundary.
//!
//! The budget install is a process-global singleton, so every scenario runs
//! in its own child process (marker + `run_child`, the exact existing
//! harness). No layout is pinned anywhere in this file: the thread total is
//! observed through the real sizing receipts of the unpinned shared runtime.
//! `Server::run` is always awaited directly: it may be `!Send`, so it is
//! never `tokio::spawn`ed.

use std::sync::{Arc, Mutex};
use std::sync::atomic::Ordering;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{bounded, client_of, echo_target, exchange, marker, peer_key, run_child, server_of};
use super::{sized, totals, uncap_sized};
use crate::identity::Identity;
use crate::startup::facade::runtime::probe;
use crate::startup::facade::{
    AllowList, BudgetError, Client, PeerKey, ProgramBudget, SdkError, Server, ServiceStream,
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
    assert!(!server.has_stream_budget(), "a threads-only total never gates streams");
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
        matches!(&error, SdkError::Budget(BudgetError::SinkFreeRunThreadsInstalled)),
        "{error:?}"
    );
    assert!(error.to_string().contains("program_threads"), "{error}");
    assert_eq!(probe::RUNTIME_STARTS.load(Ordering::SeqCst), 0, "no SDK runtime started");
    assert_eq!(probe::HOST_THREAD_STARTS.load(Ordering::SeqCst), 0, "no SDK host started");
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
    let outcome = bounded("the immediate-shutdown run joins", uncapped.run(async {}))
        .await
        .expect("the run completes in time");
    outcome.expect("the caller-runtime run ends cleanly on shutdown");
    assert_eq!(
        ProgramBudget::install(totals(None, Some(6))).unwrap_err(),
        BudgetError::ProgramThreadsAfterStart,
        "the caller-runtime run claimed the startup slot"
    );
    assert_eq!(probe::RUNTIME_STARTS.load(Ordering::SeqCst), 0, "no SDK runtime");
    assert_eq!(probe::HOST_THREAD_STARTS.load(Ordering::SeqCst), 0, "no SDK host");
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
/// queued closure completes after the gate opens. The aggregate
/// simultaneous-SDK-thread peak is read only after the joined teardown and
/// covers the generation boundary: the supervisor publishes idle only after
/// joining a helper's ACTUAL OS exit, so no restarted-generation thread can
/// overlap a helper. A SECOND deterministic generation starts after the
/// first is fully joined and its peak is re-checked, proving the T=4
/// ceiling across the restart.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn four_thread_ceiling_child() {
    marker("ceiling");
    ProgramBudget::install(totals(Some(2), Some(4))).expect("the ceiling total installs");
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (submitted_tx, mut submitted_rx) = tokio::sync::mpsc::channel(1);
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    // The oneshot entered sender and the non-Clone std gate receiver are
    // parked in slots and taken exactly once, on the first handler
    // invocation, then moved owned into the blocking closure.
    let entered_slot = Arc::new(Mutex::new(Some(entered_tx)));
    let gate_slot = Arc::new(Mutex::new(Some(gate_rx)));
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handler_armed = Arc::clone(&armed);
    let handler_entered = Arc::clone(&entered_slot);
    let handler_gate = Arc::clone(&gate_slot);
    let server = Server::builder(Identity::from_seed([0xD4; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(super::loopback())
        .handler(move |_peer: PeerKey, mut stream: ServiceStream| {
            let armed = Arc::clone(&handler_armed);
            let entered_slot = Arc::clone(&handler_entered);
            let submitted = submitted_tx.clone();
            let gate_slot = Arc::clone(&handler_gate);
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
                    // These two queue unstarted: the blocking pool has one slot.
                    let excess_a = tokio::task::spawn_blocking(|| {
                        let _exit = probe::note_blocking_enter();
                    });
                    let excess_b = tokio::task::spawn_blocking(|| {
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
    let server_key = server.address();
    let server = server.start().await.expect("the Server starts");
    let client = Client::builder(Identity::from_seed([0xD5; 32]), server_key)
        .server_address(server.local_addr().expect("the Server bound loopback"))
        .build()
        .expect("the Client builds")
        .start()
        .await
        .expect("the Client starts");
    let mut stream = bounded("connect resolves in time", client.connect())
        .await
        .expect("connect succeeds");
    stream.write_all(super::PAYLOAD).await.expect("the payload is sent");
    stream.shutdown().await.expect("the write side closes");
    // The gated closure holds the slot; the excess closures are submitted.
    bounded("the gated closure enters", entered_rx)
        .await
        .expect("the gated closure entered");
    bounded("the excess is submitted", submitted_rx.recv())
        .await
        .expect("the excess closures were submitted");
    let (live, peak, starts) = probe::class_receipt("blocking");
    assert_eq!((live, peak, starts), (1, 1, 1), "at most one closure runs; two queue");
    let _ = gate_tx.send(());
    bounded(
        "the queued closures complete after the gate opens",
        super::await_receipt(|| probe::class_receipt("blocking").2 == 3),
    )
    .await;
    // The round is real: the handler echoed this stream's exact payload
    // after the blocking closures finished; the bounded await is only a
    // hang watchdog, the reply content is the oracle.
    let mut reply = Vec::new();
    bounded("the echo arrives in time", stream.read_to_end(&mut reply))
        .await
        .expect("the echo reads");
    assert_eq!(reply, super::PAYLOAD, "the round echoed the exact payload");
    client.shutdown().await.expect("the Client stops");
    server.shutdown().await.expect("the Server stops");
    // Joined teardown receipts precede every counter read below.
    let (_, blocking_peak, blocking_starts) = probe::class_receipt("blocking");
    assert_eq!(blocking_peak, 1, "never more than one concurrent blocking closure");
    assert_eq!(blocking_starts, 3, "the gated and both queued closures ran");
    assert_eq!(probe::sizing_receipt(), Some((1, 1)), "one worker, one blocking slot");
    assert_eq!(probe::SUPERVISOR_STARTS.load(Ordering::SeqCst), 1, "one supervisor");
    assert_eq!(probe::HOST_THREAD_STARTS.load(Ordering::SeqCst), 1, "one host");
    assert_eq!(
        probe::WORKER_THREAD_STARTS.load(Ordering::SeqCst),
        2,
        "one worker and one blocking-pool thread"
    );
    assert!(probe::class_receipt("supervisor").1 <= 1, "supervisor peak");
    assert!(probe::class_receipt("host").1 <= 1, "host peak");
    assert!(probe::class_receipt("runtime-thread").1 <= 2, "worker + blocking slot");
    assert!(probe::class_receipt("join-helper").1 <= 1, "one transient helper");
    // The aggregate bound over the whole first generation, helper included.
    assert!(probe::sdk_thread_peak() <= 4, "the T=4 ceiling: {}", probe::sdk_thread_peak());
    // Restart boundary: the supervisor publishes idle only after joining the
    // helper's ACTUAL OS exit (HelperDone then JoinHandle::join), so the
    // SECOND generation below starts strictly after no helper is alive. A
    // restart that raced a live helper would overlap the new supervisor/host
    // threads here and push the aggregate peak over the ceiling.
    assert_eq!(probe::class_receipt("join-helper").0, 0, "no helper live at idle");
    assert_eq!(probe::phases().last().copied(), Some("idle"), "idle before the restart");
    let second = server_of(echo_target(), 0xD8)
        .start()
        .await
        .expect("the second generation starts");
    let second_client = client_of(&second, 0xD9).await;
    assert_eq!(exchange(&second_client).await, super::PAYLOAD);
    second_client.shutdown().await.expect("the second Client stops");
    second.shutdown().await.expect("the second Server stops");
    // Joined teardown of BOTH generations precedes these receipt reads.
    assert_eq!(probe::phases().last().copied(), Some("idle"), "idle after the restart");
    assert_eq!(
        probe::host_events(),
        ["start", "end", "start", "end"],
        "two hosts, each fully joined before the next starts"
    );
    assert_eq!(probe::HOST_THREAD_STARTS.load(Ordering::SeqCst), 2, "two hosts started");
    // One host-join helper per generation: the fixture really observed
    // helper lifetimes, not just a vacuously-true helper peak upper bound.
    assert_eq!(
        probe::ROLE_JOINER_THREAD_STARTS.load(Ordering::SeqCst),
        2,
        "one host-join helper per generation"
    );
    assert_eq!(probe::class_receipt("join-helper").0, 0, "no helper live after the restart");
    assert_eq!(probe::SUPERVISOR_STARTS.load(Ordering::SeqCst), 1, "one supervisor overall");
    assert!(probe::sdk_thread_peak() <= 4, "the T=4 ceiling across the restart");
}
