//! The shared process-wide join supervisor: real thread starts and joins, with
//! each scenario isolated in a child process so process-global counters stay
//! uncontaminated. Seed cohort 0xC1-0xC6 and marker bytes remain unique.
//! Counters mean real supervisor starts, per-role thread starts (always zero
//! under the shared generation), transient exit-time helper starts, and
//! thread joins (one per generation drain, for the shared host thread).
//! The shared host starts are observed through `probe::HOST_THREAD_STARTS`.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::timeout;

use super::super::identity;
use super::WAIT;
use crate::config::{ServerConfig, ServerOverrides};
use crate::startup::facade::runtime::{Ready, Running, Stop, probe, spawn};
use crate::startup::facade::{AllowList, SdkError, Server};

const CHILD_ENV: &str = "SHAAR_REAPING_CHILD";

/// Hard bound for one spawned child test process.
const CHILD_DEADLINE: Duration = Duration::from_secs(90);

const ACCEPTANCE_CHILD: &str =
    "startup::facade::tests::direct::reaping::two_roles_share_one_supervisor_child";
const FAILED_BOOT_CHILD: &str =
    "startup::facade::tests::direct::reaping::a_failed_boot_joins_its_thread_child";
const CANCELLED_BOOT_CHILD: &str =
    "startup::facade::tests::direct::reaping::cancelled_boot_join_goes_to_the_supervisor_child";
const PANIC_CHILD: &str =
    "startup::facade::tests::direct::reaping::panicking_role_join_reaches_the_supervisor_child";
const FORCED_HELPER_CHILD: &str = "startup::facade::tests::direct::reaping::a_failed_helper_spawn_never_blocks_another_role_child";
const PANIC_OK_CHILD: &str =
    "startup::facade::tests::direct::reaping::post_outcome_panic_after_ok_child";
const PANIC_ERR_CHILD: &str =
    "startup::facade::tests::direct::reaping::post_outcome_panic_after_err_child";
const RACE_CHILD: &str =
    "startup::facade::tests::direct::reaping::concurrent_first_starts_create_one_supervisor_child";
const THREADS_CHILD: &str = concat!(
    "startup::facade::tests::direct::reaping::",
    "program_threads_installs_at_attachment_child",
);
const EARLY_EXIT_CHILD: &str =
    "startup::facade::tests::direct::reaping::nothing_starts_before_admission_child";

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

/// Set in the destructor of a thread-local of the shared host thread, which
/// runs only when that OS thread itself ends — including during unwind after
/// a panic. Roles install it to witness the host exit they rode on.
struct ThreadEnd(Arc<AtomicBool>);

impl Drop for ThreadEnd {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

thread_local! {
    static ROLE_THREAD_END: RefCell<Option<ThreadEnd>> = const { RefCell::new(None) };
}

fn arm_witness(flag: &Arc<AtomicBool>) {
    ROLE_THREAD_END.with(|slot| *slot.borrow_mut() = Some(ThreadEnd(Arc::clone(flag))));
}

/// Polls one `wait` future once and drops it: a cancellation at that point.
fn poll_wait_once_and_drop(running: &mut Running<()>) -> Poll<Result<(), SdkError>> {
    let mut wait = Box::pin(running.wait());
    let polled = wait.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    drop(wait);
    polled
}

/// Waits for an actual role-thread exit witness without sleeping; bounded only
/// to fail a hang, never used as a timing oracle.
async fn await_witness(flag: Arc<AtomicBool>) {
    timeout(WAIT, async move {
        while !flag.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the role thread ends");
}

/// Waits for the supervisor's real-join counter to reach `expected` without
/// sleeping; bounded only to fail a hang. Used where no join acknowledgement
/// receiver is observable.
async fn await_join_count(expected: usize) {
    timeout(WAIT, async move {
        while counters().3 < expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a role thread is joined");
}

type RoleFuture = Pin<Box<dyn Future<Output = Result<(), SdkError>> + Send>>;

/// A role that starts, then serves until it is asked to stop.
fn waiter_build(
    end_flag: Option<Arc<AtomicBool>>,
) -> impl FnOnce(Stop, Ready<()>) -> RoleFuture + Send + 'static {
    move |stop: Stop, mut ready: Ready<()>| {
        Box::pin(async move {
            if let Some(flag) = end_flag {
                arm_witness(&flag);
            }
            ready.announce(Ok(()));
            stop.wait().await;
            Ok(())
        })
    }
}

fn counters() -> (usize, usize, usize, usize) {
    (
        probe::SUPERVISOR_STARTS.load(Ordering::SeqCst),
        probe::ROLE_THREAD_STARTS.load(Ordering::SeqCst),
        probe::ROLE_JOINER_THREAD_STARTS.load(Ordering::SeqCst),
        probe::ROLE_JOINS.load(Ordering::SeqCst),
    )
}

fn host_starts() -> usize {
    probe::HOST_THREAD_STARTS.load(Ordering::SeqCst)
}

#[test]
fn two_roles_share_one_supervisor() {
    run_child(ACCEPTANCE_CHILD, "acceptance");
}

/// The acceptance scenario: two concurrently booted roles share one
/// supervisor and one shared host. A reports an error while its blocking
/// closure holds a shared slot; B's normal stop completes, and B's joined
/// acknowledgement (the drain trigger) follows the release and the host join.
/// Catches: a shared supervisor blocked in one role, multiple supervisors, or
/// a lost/corrupt outcome.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn two_roles_share_one_supervisor_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("acceptance"));
    shared_supervisor_scenario(0).await;
}

#[test]
fn a_failed_helper_spawn_never_blocks_another_role() {
    run_child(FORCED_HELPER_CHILD, "forced-helper-failure");
}

/// The acceptance scenario with the first two join-helper spawns refused, as under thread
/// exhaustion: the stranded host join is retried on a tick, so B's joined
/// acknowledgement still completes after the retries succeed.
/// Catches: a supervisor that falls back to joining the host itself when the helper cannot start.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn a_failed_helper_spawn_never_blocks_another_role_child() {
    assert_eq!(
        std::env::var(CHILD_ENV).as_deref(),
        Ok("forced-helper-failure")
    );
    shared_supervisor_scenario(2).await;
}

async fn shared_supervisor_scenario(forced_helper_failures: usize) {
    assert_eq!(counters(), (0, 0, 0, 0), "the child starts fresh");
    assert_eq!(host_starts(), 0, "no host yet");
    probe::force_helper_spawn_failures(forced_helper_failures);
    let (shutdown_open, shutdown_gate) = std::sync::mpsc::channel::<()>();
    let (shutdown_started_tx, shutdown_started_rx) = oneshot::channel::<()>();
    let b_end = Arc::new(AtomicBool::new(false));
    let build_a = move |_stop: Stop, mut ready: Ready<()>| {
        let shutdown_gate = shutdown_gate;
        let shutdown_started_tx = shutdown_started_tx;
        Box::pin(async move {
            // Raw app work, INTENTIONALLY detached per the F2 contract: it
            // carries no sink context and no per-role activity lease, so the
            // generation tracks it only through the runtime drop's join of
            // the blocking pool. The handle is dropped explicitly (not as a
            // bare expression statement) to make the detachment auditable.
            let job = tokio::task::spawn_blocking(move || {
                let _ = shutdown_started_tx.send(());
                let _ = shutdown_gate.recv();
            });
            drop(job);
            // Hold the shared blocking slot after the outcome, so the
            // generation teardown cannot finish until the gate opens.
            shutdown_started_rx.await.expect("the blocking task starts");
            ready.announce(Ok(()));
            Err(SdkError::Setup("A distinctive reaping error"))
        })
    };
    let build_b = waiter_build(Some(Arc::clone(&b_end)));
    // The two boots are polled concurrently: the supervisor's first start races.
    let (a, b) = tokio::join!(
        spawn("reaping-role-a", None, build_a),
        spawn("reaping-role-b", None, build_b),
    );
    let mut a = a.expect("role A starts");
    let (supervisors, roles, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "exactly one supervisor start");
    assert_eq!(roles, 0, "roles never own OS threads");
    assert_eq!(host_starts(), 1, "one shared host");
    assert_eq!(joiners, 0, "no helper starts before a role exits");
    assert_eq!(joins, 0, "no thread has been joined yet");
    let mut b = b.expect("role B starts");
    // A reports its distinctive error while its closure holds the slot.
    assert!(
        timeout(WAIT, a.receive_outcome())
            .await
            .expect("A reports before teardown"),
        "A's outcome is received"
    );
    // Cancelling A's wait loses nothing: the resumed call below still
    // returns the original error. A's own teardown no longer waits for the
    // shared slot, so this single poll may already finish the wait: then it
    // carries the outcome itself.
    let first_wait = poll_wait_once_and_drop(&mut a);
    assert!(!b_end.load(Ordering::SeqCst), "B is still live");
    // B stops and ends while A's closure still holds the slot.
    b.request_stop();
    assert!(
        timeout(WAIT, b.receive_outcome())
            .await
            .expect("B's outcome arrives while A's closure still blocks"),
        "B's outcome is received"
    );
    assert_eq!(counters().3, 0, "no thread join before the drain");
    // B is the drain trigger: the runtime drop joins A's held closure, so the
    // release must come before B's joined acknowledgement.
    shutdown_open.send(()).expect("the slot gate opens");
    timeout(WAIT, b.wait())
        .await
        .expect("B's joined wait completes")
        .expect("B ended cleanly");
    assert!(b_end.load(Ordering::SeqCst), "B's witness ran on the host");
    assert_eq!(counters().2, 1, "one join helper started for the host");
    assert_eq!(counters().3, 1, "the shared host was joined once");
    // Cancelling then resuming A's wait keeps the original error.
    let outcome_a = match first_wait {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => timeout(WAIT, a.wait()).await.expect("A's wait finishes"),
    };
    assert!(
        matches!(&outcome_a, Err(SdkError::Setup(text)) if text.contains("distinctive")),
        "the original error is returned once: {outcome_a:?}"
    );
    assert!(matches!(a.wait().await, Err(SdkError::Closed)));
}

#[test]
fn a_failed_boot_joins_its_thread() {
    run_child(FAILED_BOOT_CHILD, "failed-boot");
}

/// A boot that announces a startup error is admitted, its role task really
/// ends, and the error is reported after the role's join receipt. The test
/// checks real host starts and the supervisor's host join.
/// Catches: the old detached role on boot cancellation and a lost error.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn a_failed_boot_joins_its_thread_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("failed-boot"));
    let end = Arc::new(AtomicBool::new(false));
    let end_for_role = Arc::clone(&end);
    let error = spawn(
        "reaping-failed-boot",
        None,
        move |_stop: Stop, mut ready: Ready<()>| {
            let end_flag = Arc::clone(&end_for_role);
            Box::pin(async move {
                arm_witness(&end_flag);
                ready.announce(Err(SdkError::Setup("the boot is refused")));
                Err(SdkError::Setup("the boot is refused"))
            })
        },
    )
    .await
    .expect_err("the boot fails");
    assert!(
        matches!(&error, SdkError::Setup(text) if text.contains("refused")),
        "{error:?}"
    );
    let (supervisors, roles, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "one supervisor");
    assert_eq!(roles, 0, "roles never own OS threads");
    assert_eq!(host_starts(), 1, "one shared host");
    assert_eq!(joins, 1, "the failed boot's host was joined");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    // A waiter role rides the next generation only after the failed boot's
    // host is really joined; its host-thread TLS destructor then has run.
    let mut drainer = spawn("reaping-failed-boot-drainer", None, waiter_build(None))
        .await
        .expect("the next role starts after the failed boot drained");
    drainer.request_stop();
    timeout(WAIT, drainer.wait())
        .await
        .expect("the drainer joins")
        .expect("the drainer ends cleanly");
    assert!(end.load(Ordering::SeqCst), "the host really ended");
}

#[test]
fn a_cancelled_boot_leaves_the_join_to_the_supervisor() {
    run_child(CANCELLED_BOOT_CHILD, "cancelled-boot");
}

/// Cancelling the boot handshake drops the local handle but not the join: the
/// supervisor owns the thread, stops it and joins it after its exit.
/// Catches: the old detached thread on boot cancellation (the join counter
/// would stay at zero even though the thread ended).
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn cancelled_boot_join_goes_to_the_supervisor_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("cancelled-boot"));
    let (boot_started_tx, boot_started_rx) = oneshot::channel::<()>();
    let (finishing_tx, finishing_rx) = oneshot::channel::<()>();
    let end = Arc::new(AtomicBool::new(false));
    let end_for_role = Arc::clone(&end);
    let boot = spawn(
        "reaping-cancelled-boot",
        None,
        move |stop: Stop, _ready: Ready<()>| {
            let end_flag = Arc::clone(&end_for_role);
            let started_tx = boot_started_tx;
            Box::pin(async move {
                arm_witness(&end_flag);
                let _ = started_tx.send(());
                stop.wait().await;
                let _ = finishing_tx.send(());
                Ok(())
            })
        },
    );
    // An owning pin: dropping `boot` must destroy the pending `spawn` future,
    // dropping its stop sender and really cancelling the boot.
    let mut boot = Box::pin(boot);
    // One poll runs `spawn` past its registration and parks it awaiting readiness.
    let polled = boot.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert!(polled.is_pending(), "the boot parks awaiting readiness");
    // The role thread confirms it is up and parked before the boot is cancelled.
    timeout(WAIT, boot_started_rx)
        .await
        .expect("the boot handshake arrives")
        .expect("the handshake sender lives");
    // Cancel the genuinely pending boot future.
    drop(boot);
    timeout(WAIT, finishing_rx)
        .await
        .expect("the role sees the stop")
        .expect("the role finishes");
    await_witness(Arc::clone(&end)).await;
    await_join_count(1).await;
    let (supervisors, roles, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "one supervisor");
    assert_eq!(roles, 0, "roles never own OS threads");
    assert_eq!(host_starts(), 1, "one shared host");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 1, "the cancelled boot's host was joined");
}

#[test]
fn a_panicking_role_thread_is_joined_by_the_supervisor() {
    run_child(PANIC_CHILD, "panic");
}

/// The role panics before sending an outcome; `wait()` reports the panic that
/// the acknowledgement records.
/// Catches: omitting the drop-guard exit notification or losing the join result.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn panicking_role_join_reaches_the_supervisor_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("panic"));
    let end = Arc::new(AtomicBool::new(false));
    let end_for_role = Arc::clone(&end);
    let mut running = spawn(
        "reaping-panic",
        None,
        move |_stop: Stop, mut ready: Ready<()>| {
            let end_flag = Arc::clone(&end_for_role);
            Box::pin(async move {
                arm_witness(&end_flag);
                ready.announce(Ok(()));
                panic!("the role unwinds");
            })
        },
    )
    .await
    .expect("the role starts");
    await_witness(Arc::clone(&end)).await;
    assert!(running.stopping(), "an unwound role counts as ended");
    let outcome = timeout(WAIT, running.wait())
        .await
        .expect("the joined wait finishes");
    assert!(
        matches!(&outcome, Err(SdkError::RolePanicked)),
        "the role panic is typed: {outcome:?}"
    );
    let (supervisors, roles, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "one supervisor");
    assert_eq!(roles, 0, "roles never own OS threads");
    assert_eq!(host_starts(), 1, "one shared host");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 1, "the panicking role's host was joined");
}

#[test]
fn a_post_outcome_success_panic_is_typed() {
    run_child(PANIC_OK_CHILD, "panic-ok");
}

/// A panic after publishing `Ok(())` is reported as the dedicated SDK error.
/// Catches: dropping the join result or returning anything but `RolePanicked`.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn post_outcome_panic_after_ok_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("panic-ok"));
    probe::arm_panic_after_outcome();
    let mut running = spawn(
        "reaping-panic-after-ok",
        None,
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            Ok(())
        },
    )
    .await
    .expect("the role starts");
    let outcome = timeout(WAIT, running.wait())
        .await
        .expect("the joined wait completes");
    assert!(
        matches!(outcome, Err(SdkError::RolePanicked)),
        "the successful outcome's join reports panic: {outcome:?}"
    );
    let (supervisors, roles, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "one supervisor starts");
    assert_eq!(roles, 0, "roles never own OS threads");
    assert_eq!(host_starts(), 1, "one shared host starts");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 1, "the shared host is joined once");
    assert_eq!(
        probe::POST_OUTCOME_PANICS.load(Ordering::SeqCst),
        1,
        "the post-outcome panic hook ran"
    );
}

#[test]
fn a_post_outcome_error_panic_preserves_the_error() {
    run_child(PANIC_ERR_CHILD, "panic-err");
}

/// A panic after publishing an error does not replace that original error.
/// Catches: a joined panic masking a role outcome that already failed.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn post_outcome_panic_after_err_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("panic-err"));
    probe::arm_panic_after_outcome();
    let mut running = spawn(
        "reaping-panic-after-err",
        None,
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            Err(SdkError::Setup("original post-outcome error"))
        },
    )
    .await
    .expect("the role starts");
    let outcome = timeout(WAIT, running.wait())
        .await
        .expect("the joined wait completes");
    assert!(
        matches!(
            &outcome,
            Err(SdkError::Setup("original post-outcome error"))
        ),
        "the original role error is preserved: {outcome:?}"
    );
    let (supervisors, roles, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "one supervisor starts");
    assert_eq!(roles, 0, "roles never own OS threads");
    assert_eq!(host_starts(), 1, "one shared host starts");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 1, "the shared host is joined once");
    assert_eq!(
        probe::POST_OUTCOME_PANICS.load(Ordering::SeqCst),
        1,
        "the post-outcome panic hook ran"
    );
}

#[test]
fn concurrent_first_starts_create_one_supervisor() {
    run_child(RACE_CHILD, "race");
}

/// Four concurrently polled first starts still start exactly one supervisor,
/// one shared host and one runtime, with no role OS threads, and every role
/// is cleanly joined.
/// Catches: a lazily-started supervisor without a serialized first start,
/// which can create two supervisors under a start race.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn concurrent_first_starts_create_one_supervisor_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("race"));
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    let (a, b, c, d) = tokio::join!(
        spawn("reaping-race-a", None, waiter_build(None)),
        spawn("reaping-race-b", None, waiter_build(None)),
        spawn("reaping-race-c", None, waiter_build(None)),
        spawn("reaping-race-d", None, waiter_build(None)),
    );
    for role in [a, b, c, d] {
        let mut role = role.expect("the role starts");
        role.request_stop();
        let outcome = timeout(WAIT, role.wait())
            .await
            .expect("the joined wait finishes");
        assert!(outcome.is_ok(), "the role ended cleanly: {outcome:?}");
    }
    let (supervisors, started, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "one supervisor");
    assert_eq!(started, 0, "roles never own OS threads");
    assert_eq!(host_starts(), 1, "one shared host");
    assert_eq!(
        probe::WORKER_THREAD_STARTS.load(Ordering::SeqCst),
        1,
        "one shared runtime worker class"
    );
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 1, "the shared host was joined once");
}

#[test]
fn program_threads_installs_at_attachment() {
    run_child(THREADS_CHILD, "threads");
}

/// The SDK config path accepts a valid `program_threads` total through
/// `Server::from_config` (T=5 rides the same attachment transaction as
/// `program_streams`), and a threads-only total gates no streams.
/// Catches: silently refusing a valid thread total while the executor is
/// being reworked.
#[test]
#[ignore = "runs only as a spawned child process"]
fn program_threads_installs_at_attachment_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("threads"));
    let config = ServerConfig::from_text(
        "target: 127.0.0.1:9\nbind: 127.0.0.1:0\nprogram_threads: 5\n",
        &ServerOverrides::default(),
    )
    .expect("a valid server configuration");
    let server = Server::from_config(config, identity(0xC5), AllowList::default())
        .expect("program_threads attaches at from_config");
    assert!(
        !server.has_stream_budget(),
        "a threads-only total never gates streams"
    );
    super::install::assert_threads_installed(0xC5);
}

#[test]
fn nothing_starts_before_admission() {
    run_child(EARLY_EXIT_CHILD, "early-exit");
}

/// While `spawn` is held at the admission gate, nothing at all is started:
/// no supervisor, no shared host, no runtime, no role thread. Releasing the
/// gate boots one shared generation that serves the role.
/// Catches: eagerly starting infrastructure before the first admission.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn nothing_starts_before_admission_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("early-exit"));
    let (gate_open, gate_rx) = oneshot::channel::<()>();
    probe::hold_register_gate(gate_rx);
    let boot = spawn("reaping-early-exit", None, waiter_build(None));
    tokio::pin!(boot);
    // One poll parks `spawn` at the admission gate.
    let polled = boot.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert!(polled.is_pending(), "the boot parks before its admission");
    assert_eq!(counters(), (0, 0, 0, 0), "nothing started before admission");
    assert_eq!(host_starts(), 0, "no shared host before admission");
    gate_open.send(()).expect("the gate opens");
    let mut running = timeout(WAIT, boot)
        .await
        .expect("the boot resolves")
        .expect("the role starts after the gate opens");
    timeout(WAIT, probe::await_supervisor_start())
        .await
        .expect("the supervisor records its start");
    let (supervisors, roles, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "one supervisor");
    assert_eq!(roles, 0, "roles never own OS threads");
    assert_eq!(host_starts(), 1, "one shared host");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 0, "nothing was joined while the role is live");
    running.request_stop();
    timeout(WAIT, running.wait())
        .await
        .expect("the role joins")
        .expect("the role ends cleanly");
}
