use std::num::NonZeroU32;
use std::process::{Command, Stdio};

use super::*;
use crate::config::{ServerConfig, ServerOverrides};
use crate::identity::Identity;
use crate::network::{Allowlist, Limits};
use crate::startup::facade::{ProgramBudget, ProgramTotals, ServerBudget};

/// Unique seed bytes for this module (crate-wide seed discipline); the
/// case below never starts I/O, so no process-wide identity claim is made.
const BUDGET_IDENTITY: u8 = 0x9F;
const ROLE_IDENTITY: u8 = 0xA0;

fn minimal_config() -> ServerConfig {
    let text = "target: 127.0.0.1:9\nfallback: signal\n";
    ServerConfig::from_text(text, &ServerOverrides::default()).expect("minimal role config parses")
}

/// `minimal_config` plus `extra` top-level budget fields under test.
fn config_with(extra: &str) -> ServerConfig {
    let text = format!("target: 127.0.0.1:9\nfallback: signal\n{extra}");
    ServerConfig::from_text(&text, &ServerOverrides::default())
        .expect("role config with budget fields parses")
}

/// A role built through the public constructor with no `with_stream_budget`
/// call: the budget, if any, came from the configuration attachment.
fn new_role(config: ServerConfig, seed: u8) -> Result<ServerRole, StartupError> {
    let identity = Identity::from_seed([seed; 32]);
    ServerRole::new(
        config,
        &identity,
        Allowlist::new(&[PeerKey::of(&identity)]).expect("one allowlisted key"),
        Limits::new(1).expect("limits"),
        RoleOptions::default(),
    )
}

/// A budget registered for identity A is refused on a role built for
/// identity B, before any start I/O, with the typed redacted error.
#[test]
fn with_stream_budget_refuses_a_registration_for_another_identity() {
    let role_identity = Identity::from_seed([ROLE_IDENTITY; 32]);
    let other_identity = Identity::from_seed([BUDGET_IDENTITY; 32]);
    let budget = ProgramBudget::isolated(std::num::NonZeroU32::new(1))
        .expect("isolated program budget installs");
    let registration = ServerBudget::register(&budget, &PeerKey::of(&other_identity), 1)
        .expect("registration validates")
        .expect("totals carry streams");
    let role = ServerRole::new(
        minimal_config(),
        &role_identity,
        Allowlist::new(&[PeerKey::of(&other_identity)]).expect("allowlist"),
        Limits::new(1).expect("limits"),
        RoleOptions::default(),
    )
    .expect("role builds");
    let error = role
        .with_stream_budget(registration)
        .err()
        .expect("mismatched identity is refused");
    assert_eq!(error, BudgetError::IdentityMismatch);
}

// The public constructor's configuration attachment. The program budget
// install is a process singleton, so every case runs in its own spawned
// child process (same pattern as the facade install cases); the parent
// test process never holds the install. Seed cohort 0x8E, 0x8F, 0x90
// (unique crate-wide; outside the 5b-owned 0xB*/0xE* ranges and unused by
// every other suite).

const CHILD_ENV: &str = "SHAAR_ROLE_BUDGET_CHILD";
const STREAMS_CHILD: &str =
    "startup::role::server::budget_identity_tests::role_new_attaches_program_streams_child";
const THREADS_CHILD: &str =
    "startup::role::server::budget_identity_tests::role_new_refuses_program_threads_child";
const UNCAPPED_CHILD: &str =
    "startup::role::server::budget_identity_tests::role_new_without_budget_fields_uncapped_child";
const STREAMS_IDENTITY: u8 = 0x90;
const THREADS_IDENTITY: u8 = 0x8E;
const UNCAPPED_IDENTITY: u8 = 0x8F;

/// Spawns this test binary for exactly one ignored child test and fails
/// loudly unless exactly that one test passed.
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
fn role_new_attaches_program_streams_in_a_fresh_process() {
    run_child(STREAMS_CHILD, "streams");
}

#[test]
fn role_new_refuses_program_threads_in_a_fresh_process() {
    run_child(THREADS_CHILD, "threads");
}

#[test]
fn role_new_without_budget_fields_stays_uncapped_in_a_fresh_process() {
    run_child(UNCAPPED_CHILD, "uncapped");
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn role_new_attaches_program_streams_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("streams"));
    let role = new_role(config_with("program_streams: 6\n"), STREAMS_IDENTITY)
        .expect("the constructor attaches the declared total");
    assert!(
        role.budget.is_some(),
        "an explicit program_streams attaches a budget"
    );
    assert!(
        ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(6))).is_ok(),
        "the equal total shares the constructor-installed budget"
    );
    assert_eq!(
        ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(7))).unwrap_err(),
        BudgetError::ConflictingTotals,
        "the installed total is the declared program_streams, not another"
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn role_new_refuses_program_threads_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("threads"));
    let error = new_role(config_with("program_threads: 2\n"), THREADS_IDENTITY)
        .err()
        .expect("program_threads is refused at construction");
    assert!(
        matches!(
            error,
            StartupError::Budget(BudgetError::ProgramThreadsRefused)
        ),
        "{error}"
    );
    assert!(error.to_string().contains("program_threads"), "{error}");
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn role_new_without_budget_fields_uncapped_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("uncapped"));
    let role = new_role(minimal_config(), UNCAPPED_IDENTITY)
        .expect("a configuration without budget fields builds");
    assert!(
        role.budget.is_none(),
        "with neither install nor declaration the role stays uncapped"
    );
}
