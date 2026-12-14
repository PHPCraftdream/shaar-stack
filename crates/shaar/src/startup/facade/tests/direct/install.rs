//! The process-wide budget install and the configuration attachment contract
//! (`attach_sdk_config_budget` behind `Server::from_config`); the install is a singleton, so
//! every case runs in its own child process and the parent test process must never hold it.
//! Seed cohort: builder 0x4B, configuration cases 0x4C, 0x4D, 0x4F, 0x50,
//! 0x52-0x54 plus free bytes 0x3B and 0x1B (the 0x4E and 0x51 slots moved off
//! the role-tests cohort); race case 0xBC/0xBE; slowdown cases 0x56-0x58;
//! settled-state case 0xD0; unique across the test binary.

use std::num::NonZeroU32;
use std::process::{Command, Stdio};

use super::super::{FixtureDir, identity};
use crate::config::{ServerConfig, ServerOverrides};
use crate::identity::Identity;
use crate::startup::facade::{
    AllowList, BudgetError, ProgramBudget, ProgramTotals, SdkError, Server, ServerBuilder,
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
    "startup::facade::tests::direct::install::config_threads_installs_child";
const THREADS_FILE_CHILD: &str =
    "startup::facade::tests::direct::install::file_config_threads_installs_child";
const THREADS_PASSWORD_CHILD: &str =
    "startup::facade::tests::direct::install::password_file_threads_installs_child";
const FILE_UNCAPPED_CHILD: &str =
    "startup::facade::tests::direct::install::file_config_without_budget_fields_is_uncapped_child";
const FILE_STREAMS_CHILD: &str =
    "startup::facade::tests::direct::install::file_config_explicit_streams_installs_budget_child";
const INTERLEAVE_CHILD: &str =
    "startup::facade::tests::direct::install::interleaved_uncapped_and_streams_child";
const SERIALIZE_CHILD: &str =
    "startup::facade::tests::direct::install::serialized_mark_blocks_install_until_released_child";
const ISOLATED_NO_MARK_CHILD: &str = concat!(
    "startup::facade::tests::direct::install::",
    "isolated_handle_build_does_not_block_process_install_child"
);
const INSTALL_MERGE_STREAMS_FIRST_CHILD: &str = concat!(
    "startup::facade::tests::direct::install::",
    "install_only_totals_streams_first_merge_child"
);
const INSTALL_MERGE_THREADS_FIRST_CHILD: &str = concat!(
    "startup::facade::tests::direct::install::",
    "install_only_totals_threads_first_merge_child"
);

/// Marks the child role so an ignored child test never runs by accident in the parent.
pub(super) const CHILD_ENV: &str = "SHAAR_PROGRAM_BUDGET_CHILD";

pub(super) fn builder() -> ServerBuilder {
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

pub(super) fn from_config(seed: u8, extra: &str) -> Result<Server, SdkError> {
    Server::from_config(config_with(extra), identity(seed), AllowList::default())
}

/// A DIFFERENT second thread total conflicts typed: the first total (5) was installed.
pub(super) fn assert_threads_installed(seed: u8) {
    let error =
        from_config(seed, "program_threads: 6\n").expect_err("a different thread total conflicts");
    assert!(
        matches!(
            &error,
            SdkError::Budget(BudgetError::ConflictingProgramThreads)
        ),
        "{error}"
    );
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

pub(super) fn run_child(name: &str, marker: &str) {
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
pub(super) const CHILD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(90);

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
fn config_threads_installs() {
    run_child(THREADS_CHILD, "threads");
}

#[test]
fn file_config_threads_installs() {
    run_child(THREADS_FILE_CHILD, "threads-file");
}

#[test]
fn password_file_threads_installs() {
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

/// What one racing thread observed about the singleton; only `Send` facts cross
/// the thread boundary (`Server` itself is not `Send`).
#[derive(Debug, PartialEq, Eq)]
enum BuildOutcome {
    /// The Server was built with (true) or without (false) a stream budget.
    Built(bool),
    /// The new stream total was refused because a Server was built first.
    RefusedBeforeInstall,
    /// The explicit total conflicted with what the other side pinned down.
    RefusedConflict,
}

/// Disclosure: the barrier aligns the two threads' start points but cannot pin
/// a total order, so which legal outcome occurs is nondeterministic; both are
/// asserted, making the contract meaningful without a production seam in
/// `facade/mod.rs` (the budget state is already mutex-serialized there, so no
/// seam is added). No timed waits are used.
#[test]
fn interleaved_uncapped_and_streams_server_never_escape_the_budget() {
    run_child(INTERLEAVE_CHILD, "race");
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn interleaved_uncapped_and_streams_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("race"));
    // A barrier starts both threads together so the no-streams read-or-mark and
    // the `program_streams: 8` install-or-refuse genuinely interleave; the
    // singleton mutex inside `ProgramBudget` must serialize them. Distinct
    // identity seeds (0xBC, 0xBE; unused elsewhere in the crate), loopback
    // target and port-zero bind: nothing is dialed or bound.
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let uncapped_barrier = barrier.clone();
    let streams_barrier = barrier.clone();
    let outcomes = std::thread::scope(|scope| {
        // Both threads are spawned before either is joined: joining the first
        // before spawning the second would deadlock the two-party barrier.
        let uncapped = scope.spawn(move || {
            uncapped_barrier.wait();
            match from_config(0xBC, "") {
                Ok(server) => BuildOutcome::Built(server.has_stream_budget()),
                Err(error) => {
                    assert!(
                        matches!(
                            &error,
                            SdkError::Budget(BudgetError::ProgramStreamsAfterServerBuilt)
                        ),
                        "{error}"
                    );
                    BuildOutcome::RefusedBeforeInstall
                }
            }
        });
        let streams = scope.spawn(move || {
            streams_barrier.wait();
            match from_config(0xBE, "program_streams: 8\n") {
                Ok(server) => BuildOutcome::Built(server.has_stream_budget()),
                Err(error) => {
                    if matches!(
                        &error,
                        SdkError::Budget(BudgetError::ProgramStreamsAfterServerBuilt)
                    ) {
                        BuildOutcome::RefusedBeforeInstall
                    } else {
                        assert!(
                            matches!(
                                &error,
                                SdkError::Budget(BudgetError::ConflictingProgramStreams)
                            ),
                            "{error}"
                        );
                        BuildOutcome::RefusedConflict
                    }
                }
            }
        });
        (
            uncapped.join().expect("the no-streams thread"),
            streams.join().expect("the streams thread"),
        )
    });
    // Forbidden: the no-streams Server stayed uncapped while the explicit
    // total still installed. Only the two serialized orders are legal.
    match outcomes {
        // The install won the race: the no-streams Server inherited the cap.
        (BuildOutcome::Built(true), BuildOutcome::Built(true)) => {}
        // The mark won the race: the explicit total must refuse to install.
        (BuildOutcome::Built(false), BuildOutcome::RefusedBeforeInstall) => {}
        (uncapped, streams) => {
            panic!(
                "illegal interleaving: no-streams Server {uncapped:?}, streams Server {streams:?}"
            )
        }
    }
}

/// Deterministic oracle for the singleton mutex: unlike the barrier test above,
/// this pins a total order. The main thread holds the budget mutex while the
/// installer thread first proves the blockage (`budget_test_hooks::
/// try_lock_available` reports `false` against the held lock) and only calls
/// `install` after a continue signal fires once the guard is released; the
/// install then observes the mark and refuses. The `from_config` entry point is
/// exercised afterwards against the settled state.
#[test]
fn serialized_mark_blocks_install_until_released() {
    run_child(SERIALIZE_CHILD, "serialize");
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn serialized_mark_blocks_install_until_released_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("serialize"));
    use crate::startup::facade::budget_test_hooks;
    use std::sync::mpsc;
    let (start_tx, start_rx) = mpsc::channel();
    let (available_tx, available_rx) = mpsc::channel();
    let (continue_tx, continue_rx) = mpsc::channel();
    let (result_tx, result_rx) = mpsc::channel();
    let installer = std::thread::spawn(move || {
        start_rx.recv().expect("receive the start command");
        // While the main thread still holds the singleton mutex, a plain
        // `try_lock` cannot acquire it: this is the blockage proof.
        available_tx
            .send(budget_test_hooks::try_lock_available())
            .expect("report the try_lock probe");
        continue_rx.recv().expect("receive the continue command");
        result_tx
            .send(ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(
                8,
            ))))
            .expect("report the install result");
    });
    let available = budget_test_hooks::lock(|state| {
        // The mutex is held from here on; only the exact production mutation
        // of `for_new_server` marks the state.
        state.mark_unbudgeted_server();
        start_tx.send(()).expect("command the install probe");
        available_rx
            .recv()
            .expect("the installer reported its try_lock probe")
    });
    // The guard is dropped before this assert: the installer could not even
    // `try_lock` the singleton while it was held.
    assert!(
        !available,
        "try_lock succeeded while the singleton mutex was held"
    );
    continue_tx.send(()).expect("command the actual install");
    installer.join().expect("the install thread");
    assert!(
        matches!(
            result_rx
                .recv()
                .expect("install finished after the guard was released"),
            Err(BudgetError::ProgramStreamsAfterServerBuilt)
        ),
        "the stream install is refused once the mark is set"
    );
    // With the mark settled, the real `from_config` path deterministically
    // builds an uncapped Server (seed 0xD0, unused anywhere else in the test
    // binary; 0xBD collides with the resources status cohort and 0xDB with
    // SEED_B in the resources ygg cohort) and a later
    // install stays refused.
    let server = from_config(0xD0, "").expect("a Server builds after the mark");
    assert!(
        !server.has_stream_budget(),
        "a Server built after the mark stays uncapped"
    );
    assert_eq!(
        ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(8))).unwrap_err(),
        BudgetError::ProgramStreamsAfterServerBuilt,
        "the stream field stays refused after the settled mark"
    );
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
        BudgetError::ConflictingProgramStreams
    );
    assert!(
        ProgramBudget::install(ProgramTotals::new(None)).is_ok(),
        "an omitted stream field inherits the installed total"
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
        BudgetError::ProgramStreamsAfterServerBuilt,
        "the stream field is refused field-specifically after the built Server"
    );
}

// Configuration attachment cases; seed cohort 0x4C, 0x4D, 0x4F, 0x50,
// 0x52-0x54 plus 0x3B and 0x1B; one scenario per child process.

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
    assert!(
        server.has_stream_budget(),
        "the Server joins the installed budget"
    );
    assert!(
        ProgramBudget::install(two).is_ok(),
        "the inherited total is still the installed total"
    );
    assert_eq!(
        ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(3))).unwrap_err(),
        BudgetError::ConflictingProgramStreams,
        "the inherited total is two, not an uncapped process"
    );
}

#[test]
#[ignore = "runs only as a spawned child process"]
fn sdk_and_file_equal_totals_agree_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("equal"));
    let two = ProgramTotals::new(NonZeroU32::new(2));
    ProgramBudget::install(two).expect("the SDK install");
    let server = from_config(0x3B, "program_streams: 2\n").expect("an equal explicit total agrees");
    assert!(
        server.has_stream_budget(),
        "the Server joins the shared budget"
    );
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
    let install_error = ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(2))).unwrap_err();
    assert_eq!(
        install_error,
        BudgetError::ConflictingProgramStreams,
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
    let _first = from_config(0x1B, "program_streams: 2\nweight: 1\n")
        .expect("the first registration under weight one");
    let error = from_config(0x1B, "program_streams: 2\nweight: 2\n")
        .expect_err("the same identity cannot re-register under a different weight");
    assert!(
        matches!(&error, SdkError::Budget(BudgetError::ConflictingWeight)),
        "{error}"
    );
    assert!(error.to_string().contains("weight"), "{error}");
}

/// A valid `program_threads` total is ACCEPTED at attachment and installed: a
/// threads-only total gates no streams, a different second total conflicts.
#[test]
#[ignore = "runs only as a spawned child process"]
fn config_threads_installs_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("threads"));
    let server = from_config(0x52, "program_threads: 5\n").expect("the total attaches");
    assert!(!server.has_stream_budget(), "no stream gate");
    assert_threads_installed(0x52);
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn file_config_threads_installs_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("threads-file"));
    let dir = FixtureDir::new();
    let path = write_server_files(&dir.0, "program_threads: 5\n").await;
    let _server = Server::from_config_file(&path).await.unwrap();
    assert_threads_installed(0x53);
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn password_file_threads_installs_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("threads-password"));
    let dir = FixtureDir::new();
    let path = write_server_files(&dir.0, "program_threads: 5\n").await;
    let cost = crate::identity::KeyCost {
        memory_kib: 8,
        passes: 1,
        lanes: 1,
    };
    crate::identity::encrypt_key(&dir.0.join("server.key"), "pw", cost)
        .await
        .unwrap();
    // The accepted attachment proves the key opened and the allowlist loaded.
    let _server = Server::from_config_file_with_password(&path, "pw")
        .await
        .unwrap();
    assert_threads_installed(0x54);
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn file_config_without_budget_fields_is_uncapped_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("file-uncapped"));
    let dir = FixtureDir::new();
    // The child starts with no prior server, so the absent fields test the
    // genuinely uncapped initial-load case.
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
    assert!(
        server.has_stream_budget(),
        "the file total installs a budget"
    );
}

#[test]
fn isolated_handle_build_does_not_block_process_install() {
    run_child(ISOLATED_NO_MARK_CHILD, "isolated-no-mark");
}

/// A test-only `isolated` handle is NOT the process-installed budget: a Server
/// built with it must not mark the global state, so the process-wide stream
/// total still installs afterwards (the stale behavior refused it with
/// `BudgetError::ProgramStreamsAfterServerBuilt`).
#[test]
#[ignore = "runs only as a spawned child process"]
fn isolated_handle_build_does_not_block_process_install_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("isolated-no-mark"));
    let handle = ProgramBudget::isolated(None).expect("the isolated uncapped budget builds");
    let server = builder()
        .budget(handle, 1)
        .build()
        .expect("the Server builds with the isolated uncapped handle");
    assert!(
        !server.has_stream_budget(),
        "the isolated handle gates nothing"
    );
    ProgramBudget::install(ProgramTotals::new(Some(NonZeroU32::new(2).unwrap())))
        .expect("the process-wide stream total installs after the isolated build");
}

#[test]
fn install_only_totals_streams_first_merge() {
    run_child(INSTALL_MERGE_STREAMS_FIRST_CHILD, "install-merge-s");
}

#[test]
fn install_only_totals_threads_first_merge() {
    run_child(INSTALL_MERGE_THREADS_FIRST_CHILD, "install-merge-t");
}

/// An INSTALL-ONLY transaction carries no identity: each merge order runs in
/// its OWN fresh child process (no installed threads reused, no global state
/// cross-contamination) and commits the totals without registering anything
/// or marking an uncapped Server — a spurious mark would refuse the stream
/// merge with `ProgramStreamsAfterServerBuilt`, and a restored identity
/// requirement would panic the capped install outright. Each child asserts
/// both final fields via the install API: an equal re-install shares, a
/// conflicting value per field is refused with the field's own typed error.
///
/// Shared body for both merge orders, parameterized by which field installs
/// first; the child process calling it still runs its own marker check and
/// its own installs.
fn install_only_merge_child_body(streams_first: bool, marker: &str) {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok(marker));
    let so = |s: u32| ProgramTotals {
        streams: NonZeroU32::new(s),
        threads: None,
    };
    let to = |t: u32| ProgramTotals {
        streams: None,
        threads: NonZeroU32::new(t),
    };
    // Each order installs its own field alone first, then merges the other.
    let ((first, first_label), (second, second_label)) = if streams_first {
        (
            (so(2), "the streams-only total installs"),
            (to(6), "the threads merge commits without identity or mark"),
        )
    } else {
        (
            (to(6), "the threads-only total installs"),
            (so(2), "the streams merge commits without identity or mark"),
        )
    };
    ProgramBudget::install(first).expect(first_label);
    ProgramBudget::install(second).expect(second_label);
    // The merged field is pinned at its merged value: a conflicting value for
    // it is refused with the field's own typed error, then the other pinned
    // field likewise.
    let (conflicting, expected, other, other_expected) = if streams_first {
        (
            so(3),
            BudgetError::ConflictingProgramStreams,
            to(7),
            BudgetError::ConflictingProgramThreads,
        )
    } else {
        (
            to(7),
            BudgetError::ConflictingProgramThreads,
            so(3),
            BudgetError::ConflictingProgramStreams,
        )
    };
    assert_eq!(ProgramBudget::install(conflicting).unwrap_err(), expected);
    assert_eq!(ProgramBudget::install(other).unwrap_err(), other_expected);
    // The equal pair re-install shares the installed budget, and nothing was
    // marked uncapped by either install: a plain builder Server joins it.
    assert!(
        ProgramBudget::install(ProgramTotals {
            streams: NonZeroU32::new(2),
            threads: NonZeroU32::new(6)
        })
        .is_ok(),
        "the equal pair re-install shares"
    );
    let server = builder().build().expect("a Server builds");
    assert!(
        server.has_stream_budget(),
        "a Server built after install-only totals joins the budget"
    );
}

/// The streams-first order in its own fresh child process.
#[test]
#[ignore = "runs only as a spawned child process"]
fn install_only_totals_streams_first_merge_child() {
    install_only_merge_child_body(true, "install-merge-s");
}

/// The reverse order in its own fresh child process: threads-only first, then
/// the streams merge; the same both-fields API assertions apply.
#[test]
#[ignore = "runs only as a spawned child process"]
fn install_only_totals_threads_first_merge_child() {
    install_only_merge_child_body(false, "install-merge-t");
}
