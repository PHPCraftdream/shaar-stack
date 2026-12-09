//! The process-wide budget install and the configuration attachment contract
//! (`attach_config_budget` behind `Server::from_config`); the install is a singleton, so every
//! case runs in its own child process and the parent test process must never hold it.
//! Seed cohort: builder 0x4B, configuration cases 0x4C, 0x4D, 0x4F, 0x50,
//! 0x52-0x54 plus free bytes 0x3B and 0x1B (the 0x4E and 0x51 slots moved off
//! the role-tests cohort); race case 0xBC/0xBE; slowdown cases 0x56-0x58;
//! settled-state case 0xD0; unique across the test binary.

use std::num::{NonZeroU32, NonZeroU64};
use std::process::{Command, Stdio};

use tokio::time::timeout;

use super::super::{FixtureDir, identity};
use super::{WAIT, client_of, echo_target, exchange, key, loopback};
use crate::config::{ServerConfig, ServerOverrides};
use crate::identity::Identity;
use crate::startup::facade::{
    AllowList, BudgetError, ProgramBudget, ProgramTotals, RunningServer, SdkError, Server,
    ServerBuilder,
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
const INTERLEAVE_CHILD: &str =
    "startup::facade::tests::direct::install::interleaved_uncapped_and_streams_child";
const SERIALIZE_CHILD: &str =
    "startup::facade::tests::direct::install::serialized_mark_blocks_install_until_released_child";
const SLOW_REFUSED_CHILD: &str =
    "startup::facade::tests::direct::install::slow_fields_without_a_budget_are_refused_child";
const SLOW_EQUIV_CHILD: &str =
    "startup::facade::tests::direct::install::slow_policy_ktav_and_builder_gates_agree_child";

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

/// What one racing thread observed about the singleton; only `Send` facts cross
/// the thread boundary (`Server` itself is not `Send`).
#[derive(Debug, PartialEq, Eq)]
enum BuildOutcome {
    /// The Server was built with (true) or without (false) a stream budget.
    Built(bool),
    /// Attachment was refused because a Server was built before the install.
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
                            SdkError::Budget(BudgetError::ServerBuiltBeforeInstall)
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
                        SdkError::Budget(BudgetError::ServerBuiltBeforeInstall)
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
fn slow_fields_without_a_budget_are_refused() {
    run_child(SLOW_REFUSED_CHILD, "slow-refused");
}

#[test]
fn slow_policy_ktav_and_builder_gates_agree() {
    run_child(SLOW_EQUIV_CHILD, "slow-equiv");
}

/// One soft/hard-share pacing oracle against a started Server: holds one stream
/// running below the soft share, then exchanges `payload` on a second stream at
/// the hard share and returns that exchange's elapsed time. The 8192-byte initial
/// burst means a paced 64 KiB exchange at 20 KiB/s cannot finish under `MIN_PACED`.
async fn paced_second_stream_exchange(
    server: &RunningServer,
    payload: &[u8],
) -> std::time::Duration {
    let client = timeout(WAIT, client_of(2, server))
        .await
        .expect("client starts in time")
        .expect("client starts");
    let held = timeout(WAIT, client.connect())
        .await
        .expect("held open resolves in time")
        .expect("the stream below the soft share is admitted");
    // The held stream stays open untouched — neither side written to or shut down — so the
    // echo service cannot finish and release its server charge before the second exchange.
    let started = tokio::time::Instant::now();
    let reply = timeout(WAIT, exchange(&client, payload))
        .await
        .expect("second-stream exchange finishes in time");
    let elapsed = started.elapsed();
    assert_eq!(reply, payload, "the second stream echoes exact bytes");
    drop(held);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client closes in time")
        .expect("client closes cleanly");
    elapsed
}

/// Exact pacing lower bound of [`paced_second_stream_exchange`]: 55_808 bytes (64_000
/// minus the 8192-byte initial burst) at 20_000 bytes per second.
const MIN_PACED: std::time::Duration = std::time::Duration::from_secs(2);

#[test]
#[ignore = "runs only as a spawned child process"]
fn slow_fields_without_a_budget_are_refused_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("slow-refused"));
    // Seed 0x56, unused elsewhere: with no installed budget the slowdown fields have no
    // account to pace against, so both paths refuse naming the field — side-effect-free.
    let error = from_config(0x56, "soft_streams: 1\nslow_bytes_per_second: 20000\n").unwrap_err();
    assert!(
        matches!(&error, SdkError::Budget(BudgetError::SlowPolicyNeedsBudget)),
        "{error}"
    );
    assert!(
        error.to_string().contains("slow_bytes_per_second"),
        "{error}"
    );
    let slow = (
        NonZeroU32::new(1).unwrap(),
        NonZeroU64::new(20_000).unwrap(),
    );
    let slow_err = builder().slow(slow.0, slow.1).build().unwrap_err();
    assert!(
        matches!(
            slow_err,
            SdkError::Budget(BudgetError::SlowPolicyNeedsBudget)
        ),
        "{slow_err}"
    );
    ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(1))).expect("refusals never mark");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn slow_policy_ktav_and_builder_gates_agree_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("slow-equiv"));
    ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(4))).expect("install four streams");
    let (target, _accepted) = echo_target().await;
    // The builder path: the typed `slow` option over the installed budget.
    let builder_server = builder()
        .allow(AllowList::new([key(2)]).expect("allowlist"))
        .forward_to(target)
        .bind(loopback())
        .slow(
            NonZeroU32::new(1).expect("positive soft_streams"),
            NonZeroU64::new(20_000).expect("positive slow_bytes_per_second"),
        )
        .build()
        .expect("a slow-configured builder Server builds");
    assert!(
        builder_server.has_stream_budget(),
        "builder path joined the installed budget"
    );
    let builder_server = timeout(WAIT, builder_server.start())
        .await
        .expect("builder Server starts in time")
        .expect("builder Server starts");
    // The ktav path: the same pair as fields in a real on-disk server.ktav.
    let dir = FixtureDir::new();
    Identity::create_new(dir.0.join("server.key"))
        .await
        .unwrap();
    std::fs::write(
        dir.0.join("allowed.txt"),
        format!("# clients\n{}\n", key(2)),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("server.ktav"),
        format!(
            concat!(
                "target:: {}\nbind:: 127.0.0.1:0\nkey_file:: {}\n",
                "allowlist_path:: {}\nsoft_streams: 1\n",
                "slow_bytes_per_second: 20000\n"
            ),
            target,
            dir.0.join("server.key").display(),
            dir.0.join("allowed.txt").display()
        ),
    )
    .unwrap();
    let config_server = timeout(WAIT, Server::from_config_file(dir.0.join("server.ktav")))
        .await
        .expect("file Server loads in time")
        .expect("file Server loads");
    assert!(
        config_server.has_stream_budget(),
        "file path joined the installed budget"
    );
    let config_server = timeout(WAIT, config_server.start())
        .await
        .expect("file Server starts in time")
        .expect("file Server starts");
    let payload = vec![0xa5; 64_000];
    let builder_elapsed = paced_second_stream_exchange(&builder_server, &payload).await;
    assert!(
        builder_elapsed >= MIN_PACED,
        "the builder-configured band is paced, took {builder_elapsed:?}"
    );
    let config_elapsed = paced_second_stream_exchange(&config_server, &payload).await;
    assert!(
        config_elapsed >= MIN_PACED,
        "the ktav-configured band is paced, took {config_elapsed:?}"
    );
    timeout(WAIT, builder_server.shutdown())
        .await
        .expect("builder Server closes in time")
        .expect("builder Server closes cleanly");
    timeout(WAIT, config_server.shutdown())
        .await
        .expect("file Server closes in time")
        .expect("file Server closes cleanly");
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
            Err(BudgetError::ServerBuiltBeforeInstall)
        ),
        "the install is refused once the mark is set"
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
        BudgetError::ServerBuiltBeforeInstall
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
        BudgetError::ConflictingTotals,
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
