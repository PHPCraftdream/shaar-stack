//! MK-F5A installer-state acceptance: per-field reconciliation, the
//! uncapped-build marks, refused-build non-poisoning, and the serialized
//! first-start-vs-install race.
//!
//! Every scenario runs in its own child process (marker + `run_child`);
//! assertions use typed errors and sizing/count receipts, never sleeps.

use std::future::Future;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::{bounded, client_of, echo_target, exchange, loopback, marker, peer_key};
use super::{run_child, server_of, sized, totals, uncap_sized};
use crate::identity::Identity;
use crate::startup::facade::budget_test_hooks;
use crate::startup::facade::runtime::probe;
use crate::startup::facade::{AllowList, BudgetError, Client, ProgramBudget, SdkError, Server};

const DECLARATION_CHILD: &str =
    "startup::facade::runtime::generation_tests::install::totals_declaration_matrix_child";
const RECONCILE_CHILD: &str =
    "startup::facade::runtime::generation_tests::install::field_reconciliation_is_atomic_child";
const COMPANION_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "rejected_conflict_leaves_absent_companion_absent_child",
);
const TOO_SMALL_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "too_small_threads_install_neither_field_child",
);
const MARK_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "install_after_uncapped_server_refused_child",
);
const HANDLE_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "retained_handle_observes_merged_totals_child",
);
const REGISTER_MERGE_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "register_races_stream_merge_without_stale_escape_child",
);
const LATE_STREAM_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "explicit_budget_server_blocks_late_stream_child",
);
const MERGE_THREADS_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "threads_only_then_streams_merge_child",
);
const MERGE_STREAMS_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "streams_only_then_threads_merge_child",
);
const SLOW_POISON_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "builder_slowdown_refusal_does_not_poison_child",
);
const ZERO_WEIGHT_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "zero_weight_refusal_does_not_poison_child",
);
const PT_SLOW_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "program_totals_slow_refusal_installs_nothing_child",
);
const PT_ZERO_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "program_totals_zero_weight_installs_nothing_child",
);
const CLAIM_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::install::",
    "concurrent_client_start_claims_or_sizes_child",
);

#[test]
fn totals_declaration_matrix() {
    run_child(DECLARATION_CHILD, "declaration");
}

/// Declared-field installs against one install sequence: an omitted field
/// inherits, a threads-only install never creates a stream account, and the
/// installed stream field pins its value.
#[test]
#[ignore = "runs only as a spawned child process"]
fn totals_declaration_matrix_child() {
    marker("declaration");
    assert!(
        ProgramBudget::install(totals(Some(8), None)).is_ok(),
        "a streams-only install with no thread total installs"
    );
    let streams_only = server_of(echo_target(), 0xD4);
    assert!(streams_only.has_stream_budget(), "the stream declaration admits Servers");
    assert!(
        ProgramBudget::install(totals(None, None)).is_ok(),
        "an empty declaration inherits both installed fields and shares"
    );
    assert!(
        ProgramBudget::install(totals(None, Some(6))).is_ok(),
        "a threads-only install against no installed threads installs"
    );
    assert_eq!(
        ProgramBudget::install(totals(Some(9), None)).unwrap_err(),
        BudgetError::ConflictingProgramStreams
    );
}

#[test]
fn field_reconciliation_is_atomic() {
    run_child(RECONCILE_CHILD, "reconcile");
}

/// Equal and inherited declarations share; a one-field conflict names exactly
/// that field and installs NEITHER field of the rejected pair.
#[test]
#[ignore = "runs only as a spawned child process"]
fn field_reconciliation_is_atomic_child() {
    marker("reconcile");
    ProgramBudget::install(totals(Some(8), Some(6))).expect("both fields install");
    assert!(
        ProgramBudget::install(totals(Some(8), Some(6))).is_ok(),
        "an equal declaration shares"
    );
    assert!(
        ProgramBudget::install(totals(Some(8), None)).is_ok(),
        "an omitted thread field inherits the installed one"
    );
    assert!(
        ProgramBudget::install(totals(None, Some(6))).is_ok(),
        "an omitted stream field inherits the installed one"
    );
    let streams_conflict =
        ProgramBudget::install(totals(Some(9), Some(6))).expect_err("the stream field conflicts");
    assert_eq!(streams_conflict, BudgetError::ConflictingProgramStreams);
    assert!(
        streams_conflict.to_string().contains("program_streams"),
        "{streams_conflict}"
    );
    let threads_conflict = ProgramBudget::install(totals(Some(8), Some(4)))
        .expect_err("the thread field conflicts");
    assert_eq!(threads_conflict, BudgetError::ConflictingProgramThreads);
    assert!(
        threads_conflict.to_string().contains("program_threads"),
        "{threads_conflict}"
    );
    // Atomicity: the rejected pairs installed neither field, so the installed
    // pair is still (8, 6) and reinstalls cleanly as the shared declaration.
    assert!(
        ProgramBudget::install(totals(Some(8), Some(6))).is_ok(),
        "no field of a rejected pair leaked into the installed totals"
    );
}

#[test]
fn rejected_conflict_leaves_absent_companion_absent() {
    run_child(COMPANION_CHILD, "companion");
}

/// A rejected conflict carrying the ABSENT companion field must not leak it:
/// the stream field pins 4, the conflict carries threads 6, and afterwards a
/// NEW threads total still installs (proving threads was never installed).
#[test]
#[ignore = "runs only as a spawned child process"]
fn rejected_conflict_leaves_absent_companion_absent_child() {
    marker("companion");
    ProgramBudget::install(totals(Some(4), None)).expect("the streams-only total installs");
    let rejected =
        ProgramBudget::install(totals(Some(9), Some(6))).expect_err("the stream field conflicts");
    assert_eq!(rejected, BudgetError::ConflictingProgramStreams);
    assert!(rejected.to_string().contains("program_streams"), "{rejected}");
    // The absent companion thread field stayed absent: six installs freshly.
    assert!(
        ProgramBudget::install(totals(None, Some(6))).is_ok(),
        "the rejected pair leaked no companion thread total"
    );
    // The stream field stayed pinned at 4.
    assert_eq!(
        ProgramBudget::install(totals(Some(9), None)).unwrap_err(),
        BudgetError::ConflictingProgramStreams
    );
    // The installed threads field now shares.
    assert!(ProgramBudget::install(totals(None, Some(6))).is_ok());
}

#[test]
fn too_small_threads_install_neither_field() {
    run_child(TOO_SMALL_CHILD, "tiny");
}

/// `program_threads` accepts `4..=u32::MAX`; below four the typed error names
/// the field and the rejected pair installs neither field — proven by a
/// retry with a DIFFERENT stream total, which can only succeed when the
/// rejected pair leaked no stream field.
#[test]
#[ignore = "runs only as a spawned child process"]
fn too_small_threads_install_neither_field_child() {
    marker("tiny");
    let rejected = ProgramBudget::install(totals(Some(4), Some(3)))
        .expect_err("a thread total below four is refused");
    assert_eq!(rejected, BudgetError::ProgramThreadsTooSmall);
    assert!(rejected.to_string().contains("program_threads"), "{rejected}");
    assert!(
        ProgramBudget::install(totals(Some(8), Some(4))).is_ok(),
        "the rejected pair installed neither field: a different stream total installs"
    );
    assert_eq!(
        ProgramBudget::install(totals(Some(4), None)).unwrap_err(),
        BudgetError::ConflictingProgramStreams,
        "the retry's stream field pinned, not the rejected pair's four"
    );
}

#[test]
fn install_after_uncapped_server_refused() {
    run_child(MARK_CHILD, "mark");
}

/// A Server built while nothing is installed still refuses a stream ADD
/// field-specifically, but a threads-only total installs cleanly (F5A
/// serializes it against the first role START, not the Server build) and
/// applies at start; a rejected pair installs neither field.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn install_after_uncapped_server_refused_child() {
    marker("mark");
    let uncapped = server_of(echo_target(), 0xD4);
    assert!(!uncapped.has_stream_budget(), "no stream cap is installed yet");
    // A NEW thread total serializes against the first START, not the build.
    assert!(
        ProgramBudget::install(totals(None, Some(4))).is_ok(),
        "a threads-only total installs after a mere Server build"
    );
    // A rejected pair adding streams installs neither field: the threads
    // field stays 4, never the pair's leaked 6.
    let streams_add = ProgramBudget::install(totals(Some(4), Some(4)))
        .expect_err("a stream add after the built Server is refused");
    assert_eq!(streams_add, BudgetError::ProgramStreamsAfterServerBuilt);
    assert!(streams_add.to_string().contains("program_streams"), "{streams_add}");
    assert_eq!(
        ProgramBudget::install(totals(None, Some(6))).unwrap_err(),
        BudgetError::ConflictingProgramThreads
    );
    // The threads-only total applies at start: the unpinned runtime splits (1, 1).
    let server = uncapped.start().await.expect("the Server starts");
    let client = client_of(&server, 0xD5).await;
    assert_eq!(exchange(&client).await, super::PAYLOAD);
    client.shutdown().await.expect("the Client stops");
    server.shutdown().await.expect("the Server stops");
    assert_eq!(
        probe::sizing_receipt(),
        Some((1, 1)),
        "the threads-only total applied at start"
    );
}

#[test]
fn retained_handle_observes_merged_totals() {
    run_child(HANDLE_CHILD, "handle");
}

/// A handle retained from a threads-only install must observe the merged
/// stream cap: passing it to `budget(..)` yields a gated Server, not a stale
/// uncapped one.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn retained_handle_observes_merged_totals_child() {
    marker("handle");
    let threads_only =
        ProgramBudget::install(totals(None, Some(6))).expect("the threads-only total installs");
    assert!(
        ProgramBudget::install(totals(Some(2), None)).is_ok(),
        "the stream total merges into the installed budget"
    );
    let server = Server::builder(Identity::from_seed([0xD4; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(loopback())
        .budget(threads_only, 1)
        .forward_to(echo_target())
        .build()
        .expect("the Server builds with the retained handle");
    assert!(
        server.has_stream_budget(),
        "the retained handle observes the merged stream cap, not a stale copy"
    );
    let server = server.start().await.expect("the Server starts");
    let client = client_of(&server, 0xD5).await;
    assert_eq!(exchange(&client).await, super::PAYLOAD);
    client.shutdown().await.expect("the Client stops");
    server.shutdown().await.expect("the Server stops");
    assert_eq!(probe::sizing_receipt(), Some(sized(6)));
}

#[test]
fn register_races_stream_merge_without_stale_escape() {
    run_child(REGISTER_MERGE_CHILD, "reg-merge");
}

/// The forbidden outcome — a Server registered without a stream account while
/// the stream merge still succeeded — cannot happen: the attachment observes
/// the merged cap when the merge wins the mutex, and the merge is refused
/// field-specifically when the build's mark wins it.
#[test]
#[ignore = "runs only as a spawned child process"]
fn register_races_stream_merge_without_stale_escape_child() {
    marker("reg-merge");
    let threads_only =
        ProgramBudget::install(totals(None, Some(6))).expect("the threads-only total installs");
    // What one racing side observed; only `Send` facts cross the threads.
    #[derive(Debug)]
    enum Side {
        Gated,
        Ungated,
        Merged,
        MergeRefused,
    }
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let builder_barrier = Arc::clone(&barrier);
    let installer_barrier = Arc::clone(&barrier);
    let outcomes = std::thread::scope(|scope| {
        // Spawn both threads before either joins: the two-party barrier
        // would otherwise deadlock.
        let builder = scope.spawn(move || {
            builder_barrier.wait();
            let server = Server::builder(Identity::from_seed([0xD4; 32]))
                .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
                .bind(loopback())
                .budget(threads_only, 1)
                .forward_to(echo_target())
                .build()
                .expect("the Server builds with the retained handle");
            if server.has_stream_budget() {
                Side::Gated
            } else {
                Side::Ungated
            }
        });
        let installer = scope.spawn(move || {
            installer_barrier.wait();
            match ProgramBudget::install(totals(Some(2), None)) {
                Ok(_) => Side::Merged,
                Err(error) => {
                    assert!(
                        matches!(&error, BudgetError::ProgramStreamsAfterServerBuilt),
                        "{error}"
                    );
                    Side::MergeRefused
                }
            }
        });
        (
            builder.join().expect("the builder thread"),
            installer.join().expect("the installer thread"),
        )
    });
    // Only the two serialized orders are legal; the forbidden stale outcome
    // (Ungated plus Merged) fails here.
    match outcomes {
        (Side::Gated, Side::Merged) => {}
        (Side::Ungated, Side::MergeRefused) => {}
        (builder, installer) => {
            panic!("illegal interleaving: builder {builder:?}, installer {installer:?}")
        }
    }
}

#[test]
fn explicit_budget_server_blocks_late_stream() {
    run_child(LATE_STREAM_CHILD, "late-stream");
}

/// An explicit `.budget(handle, 1)` Server on a threads-only budget is marked
/// at build: adding streams afterwards is refused field-specifically, and the
/// rejected pair installs nothing (the uncapped Server still runs).
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn explicit_budget_server_blocks_late_stream_child() {
    marker("late-stream");
    let handle =
        ProgramBudget::install(totals(None, Some(6))).expect("the threads-only total installs");
    let server = Server::builder(Identity::from_seed([0xD4; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(loopback())
        .budget(handle, 1)
        .forward_to(echo_target())
        .build()
        .expect("the Server builds with the explicit handle");
    assert!(!server.has_stream_budget(), "no stream account exists yet");
    assert_eq!(
        ProgramBudget::install(totals(Some(2), None)).unwrap_err(),
        BudgetError::ProgramStreamsAfterServerBuilt
    );
    let server = server.start().await.expect("the Server starts");
    let client = client_of(&server, 0xD5).await;
    assert_eq!(exchange(&client).await, super::PAYLOAD);
    client.shutdown().await.expect("the Client stops");
    server.shutdown().await.expect("the Server stops");
    assert_eq!(probe::sizing_receipt(), Some(sized(6)));
}

#[test]
fn threads_only_then_streams_merge() {
    run_child(MERGE_THREADS_CHILD, "merge-t");
}

/// A threads-only total then a streams declaration merge into one budget
/// before role start; the merged stream field then admits Servers.
#[test]
#[ignore = "runs only as a spawned child process"]
fn threads_only_then_streams_merge_child() {
    marker("merge-t");
    ProgramBudget::install(totals(None, Some(6))).expect("the threads-only total installs");
    // No Server is built before the merge: a built one would refuse the add.
    assert!(
        ProgramBudget::install(totals(Some(4), None)).is_ok(),
        "the stream declaration merges into the threads-only budget"
    );
    let merged = server_of(echo_target(), 0xD4);
    assert!(merged.has_stream_budget(), "the merged stream total admits Servers");
    assert_eq!(
        ProgramBudget::install(totals(Some(5), None)).unwrap_err(),
        BudgetError::ConflictingProgramStreams,
        "the merged stream field pins its declared value"
    );
}

#[test]
fn streams_only_then_threads_merge() {
    run_child(MERGE_STREAMS_CHILD, "merge-s");
}

/// The reverse order merges too: a streams-only total then a threads total
/// join one budget, and the threads field sizes the shared runtime.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn streams_only_then_threads_merge_child() {
    marker("merge-s");
    ProgramBudget::install(totals(Some(4), None)).expect("the streams-only total installs");
    assert!(
        ProgramBudget::install(totals(None, Some(6))).is_ok(),
        "the thread declaration merges into the streams-only budget"
    );
    let server = server_of(echo_target(), 0xD4)
        .start()
        .await
        .expect("the Server starts");
    let client = client_of(&server, 0xD5).await;
    assert_eq!(exchange(&client).await, super::PAYLOAD);
    client.shutdown().await.expect("the Client stops");
    server.shutdown().await.expect("the Server stops");
    assert_eq!(probe::sizing_receipt(), Some(sized(6)));
}

#[test]
fn builder_slowdown_refusal_does_not_poison() {
    run_child(SLOW_POISON_CHILD, "slow-poison");
}

/// A threads-only budget, then a builder `.slow(..)` whose build is REFUSED
/// (no stream account): the refusal must mark nothing, so a later stream
/// total installs and admits a Server.
#[test]
#[ignore = "runs only as a spawned child process"]
fn builder_slowdown_refusal_does_not_poison_child() {
    marker("slow-poison");
    ProgramBudget::install(totals(None, Some(6))).expect("the threads-only total installs");
    let error = Server::builder(Identity::from_seed([0xD4; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(loopback())
        .forward_to(echo_target())
        .slow(
            NonZeroU32::new(1).expect("a nonzero soft share"),
            NonZeroU64::new(1).expect("a nonzero byte rate"),
        )
        .build()
        .expect_err("a slowdown with no stream account is refused");
    assert!(
        matches!(&error, SdkError::Budget(BudgetError::SlowPolicyNeedsBudget)),
        "{error:?}"
    );
    assert!(
        error.to_string().contains("slow_bytes_per_second"),
        "{error}"
    );
    // No poisoning: the refused build left no uncapped mark.
    assert!(
        ProgramBudget::install(totals(Some(2), None)).is_ok(),
        "the refused slowdown build did not block the stream install"
    );
    let server = server_of(echo_target(), 0xD6);
    assert!(server.has_stream_budget(), "the installed stream total admits Servers");
}

#[test]
fn zero_weight_refusal_does_not_poison() {
    run_child(ZERO_WEIGHT_CHILD, "zero-weight");
}

/// An explicit-handle builder with weight ZERO is refused before any mark:
/// a later stream install succeeds and a rebuilt Server joins the merged cap.
#[test]
#[ignore = "runs only as a spawned child process"]
fn zero_weight_refusal_does_not_poison_child() {
    marker("zero-weight");
    let handle =
        ProgramBudget::install(totals(None, Some(6))).expect("the threads-only total installs");
    let error = Server::builder(Identity::from_seed([0xD4; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(loopback())
        .budget(handle.clone(), 0)
        .forward_to(echo_target())
        .build()
        .expect_err("a zero weight is refused");
    assert!(matches!(&error, SdkError::Budget(BudgetError::ZeroWeight)), "{error:?}");
    assert!(
        ProgramBudget::install(totals(Some(2), None)).is_ok(),
        "the zero-weight refusal did not block the stream install"
    );
    let server = Server::builder(Identity::from_seed([0xD7; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(loopback())
        .budget(handle, 1)
        .forward_to(echo_target())
        .build()
        .expect("the rebuilt Server builds with the retained handle");
    assert!(
        server.has_stream_budget(),
        "the rebuilt Server joined the merged stream cap"
    );
}

#[test]
fn program_totals_slow_refusal_installs_nothing() {
    run_child(PT_SLOW_CHILD, "pt-slow");
}

/// `.program_totals(threads-only)` followed by a refused `.slow(..)`: the
/// preflight refuses BEFORE `ProgramBudget::install`, so the proposed thread
/// total installs NOTHING — proven by the later stream install succeeding and
/// the started runtime keeping the DEFAULT split, never the proposed `T = 6`.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn program_totals_slow_refusal_installs_nothing_child() {
    marker("pt-slow");
    let error = Server::builder(Identity::from_seed([0xD4; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(loopback())
        .forward_to(echo_target())
        .program_totals(totals(None, Some(6)))
        .slow(
            NonZeroU32::new(1).expect("a nonzero soft share"),
            NonZeroU64::new(1).expect("a nonzero byte rate"),
        )
        .build()
        .expect_err("a slowdown with no stream account is refused");
    assert!(
        matches!(&error, SdkError::Budget(BudgetError::SlowPolicyNeedsBudget)),
        "{error:?}"
    );
    // The refused build installed neither totals field and marked nothing.
    assert!(
        ProgramBudget::install(totals(Some(2), None)).is_ok(),
        "the refused build blocked no stream install"
    );
    let server = server_of(echo_target(), 0xD6)
        .start()
        .await
        .expect("the Server starts");
    let client = client_of(&server, 0xD5).await;
    assert_eq!(exchange(&client).await, super::PAYLOAD);
    client.shutdown().await.expect("the Client stops");
    server.shutdown().await.expect("the Server stops");
    assert_eq!(
        probe::sizing_receipt(),
        Some(uncap_sized()),
        "the proposed threads-only total never installed or sized the runtime"
    );
}

#[test]
fn program_totals_zero_weight_installs_nothing() {
    run_child(PT_ZERO_CHILD, "pt-zero");
}

/// `.program_totals(threads-only)` with a zero-weight explicit handle: the
/// preflight rejects the weight BEFORE the totals install, so the proposed
/// thread total installs NOTHING — proven by the later stream install and the
/// started runtime keeping the DEFAULT split, never the proposed `T = 6`.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn program_totals_zero_weight_installs_nothing_child() {
    marker("pt-zero");
    let isolated = ProgramBudget::isolated(None).expect("the isolated handle builds");
    let error = Server::builder(Identity::from_seed([0xD4; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(loopback())
        .budget(isolated, 0)
        .forward_to(echo_target())
        .program_totals(totals(None, Some(6)))
        .build()
        .expect_err("a zero weight is refused before anything installs");
    assert!(matches!(&error, SdkError::Budget(BudgetError::ZeroWeight)), "{error:?}");
    // The refused build installed neither totals field and marked nothing.
    assert!(
        ProgramBudget::install(totals(Some(2), None)).is_ok(),
        "the refused build blocked no stream install"
    );
    let server = server_of(echo_target(), 0xD6)
        .start()
        .await
        .expect("the Server starts");
    let client = client_of(&server, 0xD5).await;
    assert_eq!(exchange(&client).await, super::PAYLOAD);
    client.shutdown().await.expect("the Client stops");
    server.shutdown().await.expect("the Server stops");
    assert_eq!(
        probe::sizing_receipt(),
        Some(uncap_sized()),
        "the proposed threads-only total never installed or sized the runtime"
    );
}

#[test]
fn concurrent_client_start_claims_or_sizes() {
    run_child(CLAIM_CHILD, "claim");
}

/// The FIRST Client start and a program-thread install are serialized by the
/// startup slot: this child pins the deterministic claim-first order (the
/// start is parked at the admission gate after its claim), so the install is
/// refused typed, the generation is sized to the DEFAULT split (never sized
/// to a cap that a race then ignored), and the start completes legally.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn concurrent_client_start_claims_or_sizes_child() {
    marker("claim");
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel();
    probe::hold_register_gate(gate_rx);
    let mut start = std::pin::pin!(
        Client::builder(Identity::from_seed([0xD5; 32]), peer_key(0xD4))
            .server_address(loopback())
            .build()
            .expect("the Client builds")
            .start()
    );
    // Drive the start until its claim receipt: the claim precedes the
    // admission gate the start now parks at. Each pass is one noop-waker
    // poll; the iteration cap is only a hang watchdog.
    let waker = std::task::Waker::noop();
    let mut polls = 0usize;
    while !budget_test_hooks::generation_started() {
        polls += 1;
        assert!(polls < 10_000, "the start never reached its admission gate");
        let polled = start.as_mut().poll(&mut std::task::Context::from_waker(waker));
        assert!(polled.is_pending(), "the start ended before claiming the slot");
    }
    let refused = ProgramBudget::install(totals(None, Some(6)))
        .expect_err("the claimed slot refuses a new thread total");
    assert_eq!(refused, BudgetError::ProgramThreadsAfterStart);
    assert!(refused.to_string().contains("program_threads"), "{refused}");
    let _ = gate_tx.send(());
    // Any typed resolution of the uncapped Client start (it dials an empty
    // loopback port) is a legal completion of the parked start.
    let _ = bounded("the parked start resolves", start.as_mut()).await;
    assert_eq!(
        probe::sizing_receipt(),
        Some(uncap_sized()),
        "the generation was default-sized, never sized to an ignored cap"
    );
    assert_eq!(probe::RUNTIME_STARTS.load(Ordering::SeqCst), 1, "exactly one generation");
    // The claim is durable: a second install attempt is still refused.
    assert_eq!(
        ProgramBudget::install(totals(None, Some(6))).unwrap_err(),
        BudgetError::ProgramThreadsAfterStart
    );
}
