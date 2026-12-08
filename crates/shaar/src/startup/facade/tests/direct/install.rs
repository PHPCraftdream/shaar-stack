//! The process-wide budget install, each case in its own child process: the install is a
//! singleton, so the parent test process must never hold it. Seed 0x4B.

use std::num::NonZeroU32;
use std::process::{Command, Stdio};

use super::super::identity;
use crate::startup::facade::{
    AllowList, BudgetError, ProgramBudget, ProgramTotals, Server, ServerBuilder,
};

const INSTALL_CHILD: &str =
    "startup::facade::tests::direct::install::install_shares_conflicts_and_attaches_child";
const LATE_CHILD: &str = "startup::facade::tests::direct::install::late_install_is_refused_child";

/// Marks the child role so an ignored child test never runs by accident in the parent.
const CHILD_ENV: &str = "SHAAR_PROGRAM_BUDGET_CHILD";

fn builder() -> ServerBuilder {
    Server::builder(identity(0x4B))
        .allow(AllowList::default())
        .forward_to("127.0.0.1:9".parse().unwrap())
}

fn run_child(name: &str, marker: &str) {
    let executable = std::env::current_exe().expect("locate the test harness executable");
    let output = Command::new(&executable)
        .args(["--ignored", "--exact", name, "--nocapture"])
        .env(CHILD_ENV, marker)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn the child test process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let summary = stdout
        .lines()
        .find(|line| line.contains(" passed;") && line.contains(" failed;"));
    assert!(
        output.status.success()
            && summary.is_some_and(|line| line
                .trim_start()
                .starts_with("test result: ok. 1 passed; 0 failed;")),
        "child {name} did not run exactly one passing test (status={}): stdout={stdout}; stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn installing_shares_equal_totals_refuses_others_and_attaches_new_servers() {
    run_child(INSTALL_CHILD, "install");
}

#[test]
fn installing_after_a_server_was_built_is_refused() {
    run_child(LATE_CHILD, "late");
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn install_shares_conflicts_and_attaches_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("install"));
    let two = ProgramTotals::new(NonZeroU32::new(2));
    ProgramBudget::install(two).expect("first install");
    assert!(
        ProgramBudget::install(two).is_ok(),
        "equal totals share the installed budget"
    );
    assert_eq!(
        ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(3))).unwrap_err(),
        BudgetError::ConflictingTotals
    );
    assert_eq!(
        ProgramBudget::install(ProgramTotals::new(None)).unwrap_err(),
        BudgetError::ConflictingTotals
    );
    let server = builder().build().expect("a Server builds");
    assert!(
        server.has_stream_budget(),
        "a Server built after the install joins the budget at the default weight"
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn late_install_is_refused_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("late"));
    let server = builder().build().expect("a Server builds");
    assert!(!server.has_stream_budget(), "no budget is installed yet");
    assert_eq!(
        ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(2))).unwrap_err(),
        BudgetError::ServerBuiltBeforeInstall
    );
}
