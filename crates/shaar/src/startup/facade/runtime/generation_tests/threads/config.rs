//! MK-F5B1 acceptance: the SDK configuration path (`Server::from_config*`)
//! accepts a configured `program_threads` through the SAME atomic
//! `attach_builder_budget` transaction as `program_streams` and the identity
//! registration.
//!
//! The budget install is a process-global singleton, so every scenario runs
//! in its own child process (marker + `run_child`, the exact existing
//! harness). The thread total is observed only through the real sizing
//! receipts of the unpinned shared runtime: `Server::start` sizes the
//! generation from the installed total. No Client is ever started and
//! nothing is dialed: the config targets loopback port 9 (never opened) and
//! binds loopback port zero (never connected to).

use crate::config::{ServerConfig, ServerOverrides};
use crate::identity::Identity;
use crate::startup::facade::runtime::generation_tests::{marker, run_child, sized, uncap_sized};
use crate::startup::facade::runtime::probe;
use crate::startup::facade::budget::GateCounters;
use crate::startup::facade::runtime::generation::work;
use crate::startup::facade::{AllowList, BudgetError, SdkError, Server};

const THREADS_ONLY_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::config::",
    "config_threads_only_sizes_child",
);
const BOTH_FIELDS_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::config::",
    "config_streams_and_threads_sizes_child",
);
const EQUAL_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::config::",
    "config_equal_second_shares_child",
);
const CONFLICT_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::config::",
    "config_conflict_installs_nothing_child",
);
const TOO_SMALL_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::config::",
    "config_too_small_refuses_child",
);
const AFTER_START_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::config::",
    "config_after_start_refuses_child",
);
const WEIGHT_PRESENCE_ONE_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::config::",
    "weight_presence_named_one_activates_the_gate_child",
);
const WEIGHT_PRESENCE_OMITTED_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::threads::config::",
    "weight_presence_omitted_gates_nothing_child",
);

/// A validated direct Server configuration: loopback port-zero bind (never
/// bound to by anyone) forwarding to loopback port 9 (never opened), plus
/// the budget fields under test.
fn config_with(extra: &str) -> ServerConfig {
    ServerConfig::from_text(
        &format!("target: 127.0.0.1:9\nbind: 127.0.0.1:0\n{extra}"),
        &ServerOverrides::default(),
    )
    .expect("a valid server configuration")
}

/// One `Server::from_config` attachment over [`config_with`].
fn server_with(seed: u8, extra: &str) -> Result<Server, SdkError> {
    let identity = Identity::from_seed([seed; 32]);
    Server::from_config(config_with(extra), identity, AllowList::default())
}

#[test]
fn config_threads_only_sizes() {
    run_child(THREADS_ONLY_CHILD, "cfg-threads");
}

/// A threads-only configuration total rides the same transaction as every
/// other config field: `from_config` accepts it and `Server::start` sizes
/// the generation from `T = 5`, never from the uncapped default. Hand
/// derivation of `sized(5)`: for parallelism `P`, the worker count is
/// `W = min(P, ceil((5 - 2) / 2)) = min(P, 2)` and the blocking count is
/// `B = 3 - W`; the uncapped default is `(P, min(P, 4))`, so the layouts
/// differ for EVERY `P >= 1` — the receipt cannot be the ignored default.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn config_threads_only_sizes_child() {
    marker("cfg-threads");
    let server =
        server_with(0xC1, "program_threads: 5\n").expect("a threads-only config total attaches");
    assert!(
        !server.has_stream_budget(),
        "a threads-only total never gates streams"
    );
    let server = server.start().await.expect("the Server starts");
    server.shutdown().await.expect("the Server stops");
    assert_eq!(
        probe::sizing_receipt(),
        Some(sized(5)),
        "the config total sized the generation"
    );
}

#[test]
fn config_streams_and_threads_sizes() {
    run_child(BOTH_FIELDS_CHILD, "cfg-both");
}

/// Both budget fields in ONE config commit together: the stream registration
/// is live (the built Server joined the stream account) and the start is
/// sized to `sized(5)` (same derivation as the threads-only child above) —
/// one transaction, both totals.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn config_streams_and_threads_sizes_child() {
    marker("cfg-both");
    let server = server_with(0xC2, "program_streams: 2\nprogram_threads: 5\n")
        .expect("both config totals attach together");
    assert!(
        server.has_stream_budget(),
        "the stream total registered in the same commit"
    );
    let server = server.start().await.expect("the Server starts");
    server.shutdown().await.expect("the Server stops");
    assert_eq!(
        probe::sizing_receipt(),
        Some(sized(5)),
        "the config thread total sized the generation"
    );
}

#[test]
fn config_equal_second_shares() {
    run_child(EQUAL_CHILD, "cfg-equal");
}

/// An equal second configuration total shares the installed one instead of
/// conflicting: both attachments succeed and nothing was overwritten.
#[test]
#[ignore = "runs only as a spawned child process"]
fn config_equal_second_shares_child() {
    marker("cfg-equal");
    let _first =
        server_with(0xC3, "program_threads: 5\n").expect("the first config total attaches");
    let _second =
        server_with(0xC4, "program_threads: 5\n").expect("the equal second config total shares");
}

#[test]
fn config_conflict_installs_nothing() {
    run_child(CONFLICT_CHILD, "cfg-conflict");
}

/// A conflicting second configuration carrying BOTH totals (different
/// streams, threads and the same weight) is refused typed and installs
/// NOTHING. The retry proves that twice over with the SAME refused identity:
/// (1) the same identity 0xC6 re-attaching under a DIFFERENT weight succeeds
/// only if the refused attempt never registered it (a leaked weight-1
/// registration fails `ConflictingWeight`); (2) that retry uses totals
/// different from the refused `T = 6` and its only start sizes cleanly to
/// `sized(5)`, so the refused totals leaked neither field.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn config_conflict_installs_nothing_child() {
    marker("cfg-conflict");
    let _first = server_with(0xC5, "program_streams: 2\nprogram_threads: 5\nweight: 1\n")
        .expect("the first config totals attach");
    let error = server_with(0xC6, "program_streams: 3\nprogram_threads: 6\nweight: 1\n")
        .expect_err("the conflicting second config totals are refused");
    assert!(
        matches!(
            &error,
            SdkError::Budget(BudgetError::ConflictingProgramThreads)
        ),
        "the conflict is typed against the installed thread total: {error}"
    );
    // Retry SAME identity 0xC6 under a different weight: the retry succeeds
    // only if the refused attempt left no live weight-1 registration behind.
    let retry = server_with(0xC6, "program_streams: 2\nprogram_threads: 5\nweight: 2\n")
        .expect("the refusal registered nothing and committed no total");
    let retry = retry.start().await.expect("the retry Server starts");
    retry.shutdown().await.expect("the retry Server stops");
    assert_eq!(
        probe::sizing_receipt(),
        Some(sized(5)),
        "the refused T = 6 leaked nothing; the retry sized cleanly"
    );
}

#[test]
fn config_too_small_refuses() {
    run_child(TOO_SMALL_CHILD, "cfg-small");
}

/// `program_threads = 3` is below the minimum four: the attachment is
/// refused typed, the Display names the field, NOTHING installs, and a
/// subsequent valid config carrying BOTH totals still attaches and sizes —
/// proving the refusal committed neither configured total and left no live
/// registration. The retry re-attaches the SAME refused identity 0xC8 with
/// streams = 3 (different from the refused streams = 2, so a partial stream
/// total would conflict), T = 5 and weight = 2 (different from the refused
/// weight = 1, so a leaked registration would conflict); its only start
/// sizes cleanly to `sized(5)` (derivation as above), so no partial stream
/// total leaked either.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn config_too_small_refuses_child() {
    marker("cfg-small");
    let error = server_with(0xC8, "program_streams: 2\nprogram_threads: 3\nweight: 1\n")
        .expect_err("a too-small config total is refused");
    assert!(
        matches!(
            &error,
            SdkError::Budget(BudgetError::ProgramThreadsTooSmall)
        ),
        "the too-small refusal is typed: {error}"
    );
    assert!(error.to_string().contains("program_threads"), "{error}");
    // Retry SAME identity 0xC8 with streams = 3 and a different weight: the
    // retry succeeds only if the refused attempt committed no stream total
    // and registered nothing, and its only start sizes cleanly.
    let retry = server_with(0xC8, "program_streams: 3\nprogram_threads: 5\nweight: 2\n")
        .expect("the refusal registered nothing and committed no total");
    let retry = retry.start().await.expect("the retry Server starts");
    retry.shutdown().await.expect("the retry Server stops");
    assert_eq!(
        probe::sizing_receipt(),
        Some(sized(5)),
        "the too-small refusal leaked nothing; the retry sized cleanly"
    );
}

#[test]
fn config_after_start_refuses() {
    run_child(AFTER_START_CHILD, "cfg-late");
}

/// A config thread total first introduced AFTER a prior role start is
/// refused typed: the shared runtime is already sized, so no late total may
/// install through the config path either. The first Server carries a real
/// stream total and its stop leaves the receipt at the UNCAPPED shared
/// layout — the after-start refusal never resized the installed generation.
/// Two refused probes with the SAME identity 0xCB then prove nothing
/// leaked: the first proposes T = 5, the second a DIFFERENT T = 6 — both
/// are exactly `ProgramThreadsAfterStart` (if T = 5 had installed, the T = 6
/// probe would conflict on the total instead). A final same-identity retry
/// without threads and weight = 2 builds: a leaked weight-1 registration
/// would fail `ConflictingWeight`, so the refusal registered nothing.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn config_after_start_refuses_child() {
    marker("cfg-late");
    let first = server_with(0xCA, "program_streams: 2\n")
        .expect("the uncapped config with a stream total attaches");
    assert!(first.has_stream_budget(), "the stream total registered");
    let first = first.start().await.expect("the first Server starts");
    first.shutdown().await.expect("the first Server stops");
    assert_eq!(
        probe::sizing_receipt(),
        Some(uncap_sized()),
        "the uncapped shared generation was not resized"
    );
    let late_five = server_with(0xCB, "program_streams: 2\nprogram_threads: 5\nweight: 1\n")
        .expect_err("a thread total after the first start is refused");
    assert!(
        matches!(
            &late_five,
            SdkError::Budget(BudgetError::ProgramThreadsAfterStart)
        ),
        "the after-start refusal is typed: {late_five}"
    );
    // Same identity, DIFFERENT proposed total T = 6: still exactly the same
    // typed refusal, proving the refused T = 5 never installed a total.
    let late_six = server_with(0xCB, "program_streams: 2\nprogram_threads: 6\nweight: 1\n")
        .expect_err("a second after-start total is also refused");
    assert!(
        matches!(
            &late_six,
            SdkError::Budget(BudgetError::ProgramThreadsAfterStart)
        ),
        "the leaked T = 5 would conflict instead: {late_six}"
    );
    // Retry SAME identity 0xCB without threads and weight = 2: a leaked
    // weight-1 registration would fail `ConflictingWeight`.
    let _retry = server_with(0xCB, "program_streams: 2\nweight: 2\n")
        .expect("the refusal registered nothing");
}

#[test]
fn weight_presence_named_one_activates_the_gate() {
    run_child(WEIGHT_PRESENCE_ONE_CHILD, "cfg-weight-one");
}

/// A weight NAMED in the configuration is explicit, and weight 1 gates
/// exactly like any other explicit weight: with the config's thread total
/// installed, the started Server's boot stages one activation allocation.
/// The counters are sampled while the Server is ALIVE — counter values
/// after the join are meaningless (the last join replaces the cell).
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn weight_presence_named_one_activates_the_gate_child() {
    marker("cfg-weight-one");
    let server = server_with(0xCC, "program_threads: 4\nweight: 1\n")
        .expect("the config totals with a named weight 1 attach");
    let server = server.start().await.expect("the Server starts");
    assert_eq!(
        work::counters().allocations,
        1,
        "the named weight 1 activated the gate while the Server is alive"
    );
    server.shutdown().await.expect("the Server stops");
}

#[test]
fn weight_presence_omitted_gates_nothing() {
    run_child(WEIGHT_PRESENCE_OMITTED_CHILD, "cfg-weight-omitted");
}

/// An OMITTED weight field is the default, not an explicit weight: even
/// with the config's thread total installed, the started Server's role
/// carries no explicit weight and the gate counters stay EXACTLY all-zero
/// while the Server is ALIVE (an omitted weight must never stage).
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn weight_presence_omitted_gates_nothing_child() {
    marker("cfg-weight-omitted");
    let server =
        server_with(0xCD, "program_threads: 4\n").expect("the threads-only config attaches");
    let server = server.start().await.expect("the Server starts");
    assert_eq!(
        work::counters(),
        GateCounters::default(),
        "zero allocation, registration and grant while the Server is alive"
    );
    server.shutdown().await.expect("the Server stops");
    // Zero counters alone cannot tell "total 4, weight omitted" from "no
    // total installed": the sizing receipt proves the total WAS installed.
    assert_eq!(
        probe::sizing_receipt(),
        Some(sized(4)),
        "the config total 4 was installed and sized the generation"
    );
}
