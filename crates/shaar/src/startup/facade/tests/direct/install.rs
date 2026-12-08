//! The process-wide budget install and the configuration attachment contract
//! (`attach_config_budget` behind `Server::from_config`); the install is a singleton, so every
//! case runs in its own child process and the parent test process must never hold it.
//! Seed cohort: builder 0x4B, configuration cases 0x4C-0x54, unique across the test binary.

use std::num::NonZeroU32;
use std::process::{Command, Stdio};

use super::super::{FixtureDir, identity};
use crate::config::{ServerConfig, ServerOverrides};
use crate::identity::Identity;
use crate::startup::facade::{
    AllowList, BudgetError, ProgramBudget, ProgramTotals, Server, ServerBuilder, SdkError,
};

const INSTALL_CHILD: &str =
    "startup::facade::tests::direct::install::install_shares_conflicts_and_attaches_child";
const LATE_CHILD: &str = "startup::facade::tests::direct::install::late_install_is_refused_child";
const UNCAPPED_CHILD: &str =
    "startup::facade::tests::direct::install::config_without_install_or_declaration_uncapped_child";
const INHERIT_CHILD: &str =
    "startup::facade::tests::direct::install::config_without_streams_inherits_the_install_child";
const EQUAL_CHILD: &str =
    "startup::facade::tests::direct::install::sdk_and_file_equal_totals_agree_child";
const SDK_FIRST_CONFLICT_CHILD: &str =
    "startup::facade::tests::direct::install::sdk_install_then_file_conflict_child";
const FILE_FIRST_CONFLICT_CHILD: &str =
    "startup::facade::tests::direct::install::file_install_then_sdk_conflict_child";
const WEIGHT_CONFLICT_CHILD: &str =
    "startup::facade::tests::direct::install::duplicate_identity_weight_conflict_child";
const THREADS_CHILD: &str =
    "startup::facade::tests::direct::install::program_threads_is_refused_at_attachment_child";
const THREADS_FILE_CHILD: &str =
    "startup::facade::tests::direct::install::file_config_refuses_program_threads_child";
const THREADS_PASSWORD_CHILD: &str =
    "startup::facade::tests::direct::install::password_file_config_refuses_program_threads_child";
const FILE_UNCAPPED_CHILD: &str =
    "startup::facade::tests::direct::install::file_config_without_budget_fields_is_uncapped_child";
const FILE_STREAMS_CHILD: &str =
    "startup::facade::tests::direct::install::file_config_explicit_streams_installs_budget_child";

/// Marks the child role so an ignored child test never runs by accident in the parent.
const CHILD_ENV: &str = "SHAAR_PROGRAM_BUDGET_CHILD";

fn builder() -> ServerBuilder {
    Server::builder(identity(0x4B))
        .allow(AllowList::default())
        .forward_to("127.0.0.1:9".parse().unwrap())
}

/// A validated configuration for `from_config`: loopback target (never dialed), port-zero
/// bind (never bound), plus the budget fields under test.
fn config_with(extra: &str) -> ServerConfig {
    ServerConfig::from_text(
        &format!("target: 127.0.0.1:9\nbind: 127.0.0.1:0\n{extra}"),
        &ServerOverrides::default(),
    )
    .expect("a valid server configuration")
}

fn from_config(seed: u8, extra: &str) -> Result<Server, SdkError> {
    Server::from_config(config_with(extra), identity(seed), AllowList::default())
}

/// Writes `server.key`, an empty (comment-only) allowlist file and a ktav config
/// naming them, plus `extra` budget fields; returns the config file path.
async fn write_server_files(dir: &std::path::Path, extra: &str) -> std::path::PathBuf {
    Identity::create_new(dir.join("server.key")).await.unwrap();
    std::fs::write(dir.join("allowed.txt"), "# no clients\n").unwrap();
    let text = format!(
        "target:: 127.0.0.1:9\nbind:: 127.0.0.1:0\nkey_file:: {}\nallowlist_path:: {}\n{extra}",
        dir.join("server.key").display(),
        dir.join("allowed.txt").display()
    );
    std::fs::write(dir.join("server.ktav"), &text).unwrap();
    dir.join("server.ktav")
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
fn config_without_install_or_declaration_stays_uncapped() {
    run_child(UNCAPPED_CHILD, "uncapped");
}

#[test]
fn config_without_streams_inherits_the_install() {
    run_child(INHERIT_CHILD, "inherit");
}

#[test]
fn sdk_and_file_equal_totals_agree() {
    run_child(EQUAL_CHILD, "equal");
}

#[test]
fn sdk_install_then_file_conflict_is_refused() {
    run_child(SDK_FIRST_CONFLICT_CHILD, "sdk-first");
}

#[test]
fn file_install_then_sdk_conflict_is_refused() {
    run_child(FILE_FIRST_CONFLICT_CHILD, "file-first");
}

#[test]
fn duplicate_identity_weight_conflict_is_refused() {
    run_child(WEIGHT_CONFLICT_CHILD, "weight");
}

#[test]
fn program_threads_is_refused_at_attachment() {
    run_child(THREADS_CHILD, "threads");
}

#[test]
fn file_config_refuses_program_threads() {
    run_child(THREADS_FILE_CHILD, "threads-file");
}

#[test]
fn password_file_config_refuses_program_threads() {
    run_child(THREADS_PASSWORD_CHILD, "threads-password");
}

#[test]
fn file_config_without_budget_fields_is_uncapped_in_a_fresh_process() {
    run_child(FILE_UNCAPPED_CHILD, "file-uncapped");
}

#[test]
fn file_config_explicit_streams_installs_budget_in_a_fresh_process() {
    run_child(FILE_STREAMS_CHILD, "file-streams");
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

// Configuration attachment cases; seed cohort 0x4C-0x54, one scenario per child process.

#[test]
#[ignore = "runs only as a spawned child process"]
fn config_without_install_or_declaration_uncapped_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("uncapped"));
    let server = from_config(0x4C, "").expect("a Server builds from the configuration");
    assert!(
        !server.has_stream_budget(),
        "with neither install nor declaration the Server stays uncapped"
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn config_without_streams_inherits_the_install_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("inherit"));
    let two = ProgramTotals::new(NonZeroU32::new(2));
    ProgramBudget::install(two).expect("the SDK install");
    let server = from_config(0x4D, "").expect("an omitted program_streams inherits");
    assert!(server.has_stream_budget(), "the Server joins the installed budget");
    assert!(
        ProgramBudget::install(two).is_ok(),
        "the inherited total is still the installed total"
    );
    assert_eq!(
        ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(3))).unwrap_err(),
        BudgetError::ConflictingTotals,
        "the inherited total is two, not an uncapped process"
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn sdk_and_file_equal_totals_agree_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("equal"));
    let two = ProgramTotals::new(NonZeroU32::new(2));
    ProgramBudget::install(two).expect("the SDK install");
    let server =
        from_config(0x4E, "program_streams: 2\n").expect("an equal explicit total agrees");
    assert!(server.has_stream_budget(), "the Server joins the shared budget");
    assert!(
        ProgramBudget::install(two).is_ok(),
        "the file attachment shared the SDK-installed budget"
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn sdk_install_then_file_conflict_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("sdk-first"));
    ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(2))).expect("the SDK install");
    let error = from_config(0x4F, "program_streams: 3\n").unwrap_err();
    assert!(
        matches!(
            &error,
            SdkError::Budget(BudgetError::ConflictingProgramStreams)
        ),
        "{error}"
    );
    assert!(error.to_string().contains("program_streams"), "{error}");
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn file_install_then_sdk_conflict_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("file-first"));
    from_config(0x50, "program_streams: 5\n").expect("the file attachment installs its total");
    let install_error =
        ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(2))).unwrap_err();
    assert_eq!(
        install_error, BudgetError::ConflictingTotals,
        "the conflicting SDK install is refused against the file-installed total"
    );
    // The Display names the field the file total pins down.
    assert!(
        install_error.to_string().contains("program_streams"),
        "{install_error}"
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn duplicate_identity_weight_conflict_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("weight"));
    // Both registrations use the same identity seed on purpose: the conflict
    // is exactly the weight change against the still-live first registration.
    let _first = from_config(0x51, "program_streams: 2\nweight: 1\n")
        .expect("the first registration under weight one");
    let error = from_config(0x51, "program_streams: 2\nweight: 2\n")
        .expect_err("the same identity cannot re-register under a different weight");
    assert!(
        matches!(&error, SdkError::Budget(BudgetError::ConflictingWeight)),
        "{error}"
    );
    assert!(error.to_string().contains("weight"), "{error}");
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn program_threads_is_refused_at_attachment_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("threads"));
    let error = from_config(0x52, "program_threads: 2\n")
        .expect_err("program_threads is refused at attachment");
    assert!(
        matches!(&error, SdkError::Budget(BudgetError::ProgramThreadsRefused)),
        "{error}"
    );
    assert!(error.to_string().contains("program_threads"), "{error}");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn file_config_refuses_program_threads_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("threads-file"));
    let dir = FixtureDir::new();
    let path = write_server_files(&dir.0, "program_threads: 2\n").await;
    let error = Server::from_config_file(&path).await.unwrap_err();
    assert!(
        matches!(&error, SdkError::Budget(BudgetError::ProgramThreadsRefused)),
        "{error}"
    );
    assert!(error.to_string().contains("program_threads"), "{error}");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn password_file_config_refuses_program_threads_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("threads-password"));
    let dir = FixtureDir::new();
    let path = write_server_files(&dir.0, "program_threads: 2\n").await;
    let cost = crate::identity::KeyCost {
        memory_kib: 8,
        passes: 1,
        lanes: 1,
    };
    crate::identity::encrypt_key(&dir.0.join("server.key"), "pw", cost)
        .await
        .unwrap();
    // The typed budget refusal proves the encrypted key opened and the
    // allowlist loaded before attachment refused `program_threads`.
    let error = Server::from_config_file_with_password(&path, "pw")
        .await
        .unwrap_err();
    assert!(
        matches!(&error, SdkError::Budget(BudgetError::ProgramThreadsRefused)),
        "{error}"
    );
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn file_config_without_budget_fields_is_uncapped_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("file-uncapped"));
    let dir = FixtureDir::new();
    // Absent budget fields: the file config loads and stays uncapped. This child must be the
    // process's first server, or an earlier load would pin UNBUDGETED_SERVER and mask the case.
    let path = write_server_files(&dir.0, "").await;
    let server = Server::from_config_file(&path).await.unwrap();
    assert!(!server.has_stream_budget(), "no declaration, no budget");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn file_config_explicit_streams_installs_budget_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("file-streams"));
    let dir = FixtureDir::new();
    // Creating the file key builds no server, so the install is still available. The explicit
    // `program_streams` file total installs the budget in this fresh process.
    let path = write_server_files(&dir.0, "program_streams: 2\n").await;
    let server = Server::from_config_file(&path).await.unwrap();
    assert!(server.has_stream_budget(), "the file total installs a budget");
}
