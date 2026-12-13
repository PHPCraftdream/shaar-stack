//! MK-F5A follow-up: rejected-install companion-field isolation, both orders.
//!
//! A rejected conflict pair must install NEITHER field. The proof retries a
//! DIFFERENT value for the rejected pair's companion field: an equal-value
//! retry could not distinguish a leak from a share. The retained original
//! field is then re-checked, and the pair is child-process isolated (the
//! process-global installer state stays uncontaminated).

use super::{marker, run_child, totals};
use crate::startup::facade::{BudgetError, ProgramBudget};

const STREAMS_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::rejected::",
    "streams_conflict_leaves_companion_threads_absent_child",
);
const THREADS_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::rejected::",
    "threads_conflict_leaves_companion_streams_absent_child",
);

#[test]
fn streams_conflict_leaves_companion_threads_absent() {
    run_child(STREAMS_CHILD, "rej-streams");
}

/// Streams-only start `(Some(4), None)`; the conflicting pair
/// `(Some(9), Some(6))` is refused field-specifically and installs nothing:
/// a DIFFERENT thread total 9 installs afterwards (so the pair's six never
/// leaked), and the stream field stays pinned at four.
#[test]
#[ignore = "runs only as a spawned child process"]
fn streams_conflict_leaves_companion_threads_absent_child() {
    marker("rej-streams");
    ProgramBudget::install(totals(Some(4), None)).expect("the streams-only total installs");
    let rejected =
        ProgramBudget::install(totals(Some(9), Some(6))).expect_err("the stream field conflicts");
    assert_eq!(rejected, BudgetError::ConflictingProgramStreams);
    assert!(
        rejected.to_string().contains("program_streams"),
        "{rejected}"
    );
    // The rejected pair's companion thread field stayed absent: a DIFFERENT
    // total (nine, not the rejected six) installs freshly.
    assert!(
        ProgramBudget::install(totals(None, Some(9))).is_ok(),
        "the rejected pair leaked a companion thread total",
    );
    // The original stream field stayed pinned at four.
    assert_eq!(
        ProgramBudget::install(totals(Some(9), None)).unwrap_err(),
        BudgetError::ConflictingProgramStreams,
        "the original stream field is retained",
    );
    // The installed nine now shares.
    assert!(
        ProgramBudget::install(totals(None, Some(9))).is_ok(),
        "the nine shares"
    );
}

#[test]
fn threads_conflict_leaves_companion_streams_absent() {
    run_child(THREADS_CHILD, "rej-threads");
}

/// The mirror order: threads-only start `(None, Some(6))`; the conflicting
/// pair `(Some(9), Some(4))` is refused on the thread field and installs
/// nothing: a DIFFERENT stream total 12 installs afterwards (so the pair's
/// nine never leaked), and the thread field stays pinned at six.
#[test]
#[ignore = "runs only as a spawned child process"]
fn threads_conflict_leaves_companion_streams_absent_child() {
    marker("rej-threads");
    ProgramBudget::install(totals(None, Some(6))).expect("the threads-only total installs");
    let rejected =
        ProgramBudget::install(totals(Some(9), Some(4))).expect_err("the thread field conflicts");
    assert_eq!(rejected, BudgetError::ConflictingProgramThreads);
    assert!(
        rejected.to_string().contains("program_threads"),
        "{rejected}"
    );
    // The rejected pair's companion stream field stayed absent: a DIFFERENT
    // total (twelve, not the rejected nine) installs freshly.
    assert!(
        ProgramBudget::install(totals(Some(12), None)).is_ok(),
        "the rejected pair leaked a companion stream total",
    );
    // The original thread field stayed pinned at six.
    assert_eq!(
        ProgramBudget::install(totals(None, Some(9))).unwrap_err(),
        BudgetError::ConflictingProgramThreads,
        "the original thread field is retained",
    );
    // The installed twelve now shares.
    assert!(
        ProgramBudget::install(totals(Some(12), None)).is_ok(),
        "the twelve shares"
    );
}
