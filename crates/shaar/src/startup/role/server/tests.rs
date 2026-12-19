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
// test process never holds the install. Seed cohort 0x8E, 0x8F, 0x90,
// 0x7A (unique crate-wide and unused by other identity fixtures).

const CHILD_ENV: &str = "SHAAR_ROLE_BUDGET_CHILD";
const STREAMS_CHILD: &str =
    "startup::role::server::budget_identity_tests::role_new_attaches_program_streams_child";
const THREADS_CHILD: &str =
    "startup::role::server::budget_identity_tests::role_new_accepts_program_threads_child";
const UNCAPPED_CHILD: &str =
    "startup::role::server::budget_identity_tests::role_new_without_budget_fields_uncapped_child";
const STREAMS_IDENTITY: u8 = 0x90;
const THREADS_IDENTITY: u8 = 0x8E;
const THREADS_CONFLICT_IDENTITY: u8 = 0x7A;
const UNCAPPED_IDENTITY: u8 = 0x8F;

/// Spawns this test binary for exactly one ignored child test and fails
/// loudly unless exactly that one test passed.
fn run_child(name: &str, marker: &str) {
    let executable = std::env::current_exe().expect("locate the test harness executable");
    let mut command = Command::new(executable);
    command
        .args(["--ignored", "--exact", name, "--nocapture"])
        .env(CHILD_ENV, marker)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::startup::tests::child_support::run_bounded_child(&mut command, name, CHILD_DEADLINE);
}

/// Hard bound for one spawned child test process.
const CHILD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(90);

#[test]
fn role_new_attaches_program_streams_in_a_fresh_process() {
    run_child(STREAMS_CHILD, "streams");
}

#[test]
fn role_new_accepts_program_threads_in_a_fresh_process() {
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
        BudgetError::ConflictingProgramStreams,
        "the installed total is the declared program_streams, not another"
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn role_new_accepts_program_threads_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("threads"));
    let Err(error) = new_role(config_with("program_threads: 3\n"), THREADS_IDENTITY) else {
        panic!("a thread total below the minimum is rejected");
    };
    assert!(
        matches!(
            error,
            StartupError::Budget(BudgetError::ProgramThreadsTooSmall)
        ),
        "{error}"
    );
    assert!(
        ProgramBudget::install(ProgramTotals {
            streams: None,
            threads: NonZeroU32::new(4),
        })
        .is_ok(),
        "install the thread total without a role build or identity"
    );
    let Err(error) = new_role(
        config_with("program_threads: 5\nprogram_streams: 6\nweight: 1\n"),
        THREADS_CONFLICT_IDENTITY,
    ) else {
        panic!("a conflicting thread total rejects its proposed stream total");
    };
    assert!(
        matches!(
            error,
            StartupError::Budget(BudgetError::ConflictingProgramThreads)
        ),
        "the rejected pair reports a typed thread conflict: {error}"
    );
    assert!(
        error.to_string().contains("program_threads"),
        "the rejected pair reports the conflicting thread field: {error}"
    );
    assert!(
        ProgramBudget::install(ProgramTotals {
            streams: None,
            threads: NonZeroU32::new(4),
        })
        .is_ok(),
        "the rejected pair installed neither streams nor a changed thread total"
    );
    let role = new_role(
        config_with("program_threads: 4\nprogram_streams: 7\nweight: 2\n"),
        THREADS_CONFLICT_IDENTITY,
    )
    .expect("the same identity can retry with a different stream total and weight");
    assert!(
        role.budget.is_some(),
        "program_streams attaches after the conflicting pair is rejected"
    );
    assert!(
        ProgramBudget::install(ProgramTotals {
            streams: NonZeroU32::new(7),
            threads: NonZeroU32::new(4),
        })
        .is_ok(),
        "both retry totals install after the rejected pair"
    );
    assert_eq!(
        ProgramBudget::install(ProgramTotals {
            streams: NonZeroU32::new(6),
            threads: NonZeroU32::new(4),
        })
        .unwrap_err(),
        BudgetError::ConflictingProgramStreams,
        "the installed stream total is the retry's declared program_streams"
    );
    assert_eq!(
        ProgramBudget::install(ProgramTotals {
            streams: NonZeroU32::new(7),
            threads: NonZeroU32::new(5),
        })
        .unwrap_err(),
        BudgetError::ConflictingProgramThreads,
        "the installed thread total is the retry's declared program_threads"
    );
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

/// Test-only observation accessors of the live role, moved from the module body for
/// the 700-line rule.
impl ServerRole {
    /// Test-only observation of the parked hit-resume count (leaf RESUME-1):
    /// the counter the resume reservation bounds; `None` while not live.
    pub(crate) fn hit_parked_for_tests(
        &self,
    ) -> Option<std::sync::Arc<std::sync::atomic::AtomicUsize>> {
        match &self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                Some(parts.hit_parked.clone())
            }
            _ => None,
        }
    }

    /// Test-only observation of the LIVE adapter registry ids: red if the
    /// start transfer (`overlay.take().build()`) is deleted or if a late
    /// registration could sneak into an unconsumable builder.
    pub(crate) fn overlay_ids_for_tests(&self) -> Vec<BackupId> {
        match &self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => parts.overlay.ids(),
            _ => Vec::new(),
        }
    }

    /// Test-only observation of the ids in the RETURNED adapter slot: red if the
    /// closed adapters never come back to the role after `shutdown`.
    pub(crate) fn overlay_returned_ids_for_tests(&self) -> Vec<BackupId> {
        self.overlay_returned
            .lock()
            .expect("the returned-adapter slot locks")
            .iter()
            .map(|(id, _)| *id)
            .collect()
    }

    /// Test-only observation of the exact worker-completion labels, recorded
    /// from each joined session task's `(kind, result)` outcome in both the
    /// normal loop and the joined close; bounded, and readable after shutdown
    /// because the log lives on the role, not on the consumed parts.
    pub(crate) fn worker_labels_for_tests(&self) -> Vec<PathKind> {
        self.worker_labels
            .lock()
            .expect("the worker label log locks")
            .clone()
    }
}
