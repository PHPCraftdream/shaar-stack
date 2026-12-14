//! MK-F5A follow-up: the builder attachment transaction. A build refused for
//! a weight conflicting with the identity's live registration must install
//! NEITHER its proposed totals field NOR its registration, and the earlier
//! Server keeps its stream budget. Child-process isolated (the process-global
//! installer state stays uncontaminated).

use super::{echo_target, loopback, marker, peer_key, run_child, server_of, totals};
use crate::identity::Identity;
use crate::startup::facade::{AllowList, BudgetError, ProgramBudget, SdkError, Server};

const CONFLICT_CHILD: &str = concat!(
    "startup::facade::runtime::generation_tests::atomic::",
    "conflicting_weight_build_installs_nothing_child",
);

#[test]
fn conflicting_weight_build_installs_nothing() {
    run_child(CONFLICT_CHILD, "atomic-weight");
}

/// Install streams 8, build the identity at weight 1, then rebuild the SAME
/// identity at weight 2 with a proposed NEW thread total 6: the whole build
/// fails typed `ConflictingWeight` and the proposed total installs NOTHING —
/// proven by a subsequent DIFFERENT thread total 9 installing cleanly (a
/// leaked six would conflict). The first Server remains stream-budgeted.
#[test]
#[ignore = "runs only as a spawned child process"]
fn conflicting_weight_build_installs_nothing_child() {
    marker("atomic-weight");
    let handle =
        ProgramBudget::install(totals(Some(8), None)).expect("the streams-only total installs");
    let first = server_of(echo_target(), 0xD4);
    assert!(
        first.has_stream_budget(),
        "the first build registers weight 1"
    );
    let rejected = Server::builder(Identity::from_seed([0xD4; 32]))
        .allow(AllowList::new([peer_key(0xD5)]).expect("the allowlist builds"))
        .bind(loopback())
        .forward_to(echo_target())
        .budget(handle, 2)
        .program_totals(totals(None, Some(6)))
        .build()
        .expect_err("a conflicting weight refuses the whole build");
    assert!(
        matches!(&rejected, SdkError::Budget(BudgetError::ConflictingWeight)),
        "{rejected:?}"
    );
    // The proposed thread total did NOT leak: a DIFFERENT value installs.
    assert!(
        ProgramBudget::install(totals(None, Some(9))).is_ok(),
        "the refused build leaked its proposed thread total",
    );
    assert!(
        first.has_stream_budget(),
        "the existing Server keeps its stream budget after the refused build",
    );
}
