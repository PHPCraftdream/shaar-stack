//! MK-F5A acceptance: the `program_threads` field of [`ProgramTotals`] and
//! the sink-free `Server::run` boundary.
//!
//! The budget install is a process-global singleton, so every scenario runs
//! in its own child process (marker + `run_child`, the exact existing
//! harness). No layout is pinned anywhere in this file: the thread total is
//! observed through the real sizing receipts of the unpinned shared runtime.
//! `Server::run` is always awaited directly: it may be `!Send`, so it is
//! never `tokio::spawn`ed.

use std::num::{NonZeroU32, NonZeroU64};
use std::sync::atomic::Ordering;

use super::{bounded, client_of, closed_port, drive_until_sized, echo_target, exchange};
use super::{marker, peer_key, run_child};
use super::{server_of, sized, totals, uncap_sized};
use crate::identity::Identity;
use crate::startup::facade::runtime::probe;
use crate::startup::facade::{AllowList, BudgetError, Client, ProgramBudget, SdkError, Server};

mod config;
mod notify;
mod saturation;

use saturation::drive_saturation_round;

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
/// saturation repeats across the restart. Between the generations the
/// supervisor is deterministically HELD at the test-only helper-join gate
/// AFTER it joined the host-join helper's ACTUAL OS exit and BEFORE it runs
/// the flip: the helper OS thread is provably gone, idle is not published,
/// no second host starts, and a second host start parks at the drain while
/// the gate is held; releasing the gate then flips the teardown to idle. The
/// aggregate simultaneous-SDK-thread peak is read only after the joined
/// teardown and covers the generation boundary.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn four_thread_ceiling_child() {
    marker("ceiling");
    ProgramBudget::install(totals(Some(2), Some(4))).expect("the ceiling total installs");
    // Generation one: the full saturation round; its Client is already
    // stopped inside the round, and its Server is returned still running.
    let server = drive_saturation_round(0xD4).await;
    // ---- deterministic helper-join gate (test-only seam) ----
    // The supervisor parks AFTER it joined the host-join helper's ACTUAL OS
    // exit and BEFORE it runs the flip: the helper OS thread is provably
    // gone, the flip (idle publication, restartability) has not run.
    let gate = probe::arm_helper_join_gate();
    let mut shutdown = std::pin::pin!(server.shutdown());
    let waker = std::task::Waker::noop();
    let polled = shutdown
        .as_mut()
        .poll(&mut std::task::Context::from_waker(waker));
    assert!(
        polled.is_pending(),
        "the teardown completed while the supervisor was still held"
    );
    bounded(
        "the supervisor parks at the helper-join gate",
        super::await_receipt(|| probe::HELPER_JOIN_COMPLETIONS.load(Ordering::SeqCst) == 1),
    )
    .await;
    // While held: the helper's OS thread has REALLY completed (the join
    // already returned, so its live receipt retired before `HelperDone`),
    // idle is NOT published, and no second host has started.
    assert_eq!(
        probe::class_receipt("join-helper").0,
        0,
        "the joined helper's OS thread is really gone while the gate is held"
    );
    assert_ne!(
        probe::phases().last().copied(),
        Some("idle"),
        "idle is published while the supervisor is held"
    );
    assert_eq!(
        probe::host_events(),
        ["start", "end"],
        "no second host started while the supervisor is held"
    );
    assert_eq!(
        probe::HOST_THREAD_STARTS.load(Ordering::SeqCst),
        1,
        "only the first generation's host exists while held"
    );
    // And a second host genuinely cannot start while held: one noop-waker
    // poll drives the admission to its drain wait (Pending) without any
    // host start. The pinned future lives in this lexical scope only, so
    // the borrow ends here — cancelling a pre-admission wait reserves
    // nothing and no explicit `drop` of a `Pin<&mut Future>` is needed.
    {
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
            "no host started while the supervisor held the generation"
        );
    }
    // Release: the supervisor runs the flip — idle publishes strictly after
    // the helper's joined OS exit.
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
    let server = drive_saturation_round(0xD8).await;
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

#[test]
fn installed_total_sizes_gated_client_start() {
    run_child(CLAIM_CAP_CHILD, "claim-cap");
}

/// The complementary order to the install race: the thread total installs
/// FIRST, the Client start is gated at the SAME admission point, and before
/// the release NOTHING is sized and no generation exists; after the release
/// the start is sized to the installed `sized(5)` split (never the ignored
/// default) and resolves with a typed `SdkError::Network` from its closed
/// destination port (the closed TCP port is unrelated to the QUIC/UDP
/// transport, so only the `Network` family is asserted — the exact variant
/// may be `Connect` or `Deadline`). `T=5` is chosen because its capped
/// sizing differs from the uncapped default for EVERY host parallelism:
/// uncapped is `(P, min(P, 4))`, while `sized(5)` is `(min(P, 2), 3 -
/// min(P, 2))`, i.e. `(1, 2)` at `P = 1`, `(2, 1)` at `P = 2` and `(2, 1)`
/// for `P >= 3`. An equal total then shares.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn installed_total_sizes_gated_client_start_child() {
    marker("claim-cap");
    ProgramBudget::install(totals(None, Some(5))).expect("the thread total installs first");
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
    // The dial to the closed probe port is not awaited: a closed TCP port says
    // nothing about the QUIC/UDP dial time, so only the sizing is under test.
    drive_until_sized(start.as_mut()).await;
    assert_eq!(
        probe::sizing_receipt(),
        Some(sized(5)),
        "the installed total sized the generation, never the default split",
    );
    assert_eq!(
        probe::RUNTIME_STARTS.load(Ordering::SeqCst),
        1,
        "exactly one generation"
    );
    // The installed total shares: an equal declaration succeeds.
    assert!(
        ProgramBudget::install(totals(None, Some(5))).is_ok(),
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
        .slow(
            NonZeroU32::new(1).expect("a nonzero soft share"),
            NonZeroU64::new(1).expect("a nonzero byte rate"),
        )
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
