//! The shared process-wide join supervisor: real thread starts and joins, with
//! each scenario isolated in a child process so process-global counters stay
//! uncontaminated. Seed cohort 0xC1-0xC6 and marker bytes remain unique.
//! Counters mean real supervisor starts, role-thread starts, transient
//! exit-time helper starts, and role-thread joins, respectively.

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
use crate::startup::facade::{AllowList, BudgetError, SdkError, Server};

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
const FORCED_HELPER_CHILD: &str =
    "startup::facade::tests::direct::reaping::a_failed_helper_spawn_never_blocks_another_role_child";
const PANIC_OK_CHILD: &str =
    "startup::facade::tests::direct::reaping::post_outcome_panic_after_ok_child";
const PANIC_ERR_CHILD: &str =
    "startup::facade::tests::direct::reaping::post_outcome_panic_after_err_child";
const RACE_CHILD: &str =
    "startup::facade::tests::direct::reaping::concurrent_first_starts_create_one_supervisor_child";
const THREADS_CHILD: &str =
    "startup::facade::tests::direct::reaping::program_threads_is_still_refused_child";
const EARLY_EXIT_CHILD: &str =
    "startup::facade::tests::direct::reaping::exit_before_registration_is_still_joined_child";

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

/// Set in the destructor of a thread-local of the role thread, which runs only
/// when that OS thread itself ends — including during unwind after a panic.
struct ThreadEnd(Arc<AtomicBool>);

impl Drop for ThreadEnd {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

thread_local! {
    static ROLE_THREAD_END: RefCell<Option<ThreadEnd>> = const { RefCell::new(None) };
    static ROLE_THREAD_END_GATE: RefCell<Option<GatedThreadEnd>> = const { RefCell::new(None) };
}

struct GatedThreadEnd {
    ended: Arc<AtomicBool>,
    entered: Option<oneshot::Sender<()>>,
    gate: std::sync::mpsc::Receiver<()>,
}

impl Drop for GatedThreadEnd {
    fn drop(&mut self) {
        if let Some(entered) = self.entered.take() {
            let _ = entered.send(());
        }
        let _ = self.gate.recv();
        self.ended.store(true, Ordering::SeqCst);
    }
}

fn arm_gated_witness(
    flag: &Arc<AtomicBool>,
    entered: oneshot::Sender<()>,
    gate: std::sync::mpsc::Receiver<()>,
) {
    ROLE_THREAD_END_GATE.with(|slot| {
        *slot.borrow_mut() = Some(GatedThreadEnd {
            ended: Arc::clone(flag),
            entered: Some(entered),
            gate,
        });
    });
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

#[test]
fn two_roles_share_one_supervisor() {
    run_child(ACCEPTANCE_CHILD, "acceptance");
}

/// The acceptance scenario: two concurrently booted roles share one
/// supervisor. A reports an error, then its TLS destructor is held at a gate;
/// B's normal wait completes while A is still held, then A completes after
/// release. The A wait is cancelled and resumed, preserving its outcome.
/// Catches: a shared supervisor blocked in A's join, a helper created before
/// exit, lost role exit, multiple supervisors, or a lost/corrupt outcome.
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
/// exhaustion: the stranded role A is retried on a tick and never joined in place, so B's
/// wait completes while A is still held in its TLS destructor.
/// Catches: a supervisor that falls back to joining a role itself when the helper cannot start.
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
    probe::force_helper_spawn_failures(forced_helper_failures);
    let (a_gate_open, a_gate) = std::sync::mpsc::channel::<()>();
    let (shutdown_open, shutdown_gate) = std::sync::mpsc::channel::<()>();
    let (shutdown_started_tx, shutdown_started_rx) = oneshot::channel::<()>();
    let (a_entered_tx, a_entered_rx) = oneshot::channel::<()>();
    let a_end = Arc::new(AtomicBool::new(false));
    let b_end = Arc::new(AtomicBool::new(false));
    let a_end_for_role = Arc::clone(&a_end);
    let build_a = move |_stop: Stop, mut ready: Ready<()>| {
        let end_flag = Arc::clone(&a_end_for_role);
        let gate = a_gate;
        let shutdown_gate = shutdown_gate;
        let shutdown_started_tx = shutdown_started_tx;
        Box::pin(async move {
            arm_gated_witness(&end_flag, a_entered_tx, gate);
            tokio::task::spawn_blocking(move || {
                let _ = shutdown_started_tx.send(());
                let _ = shutdown_gate.recv();
            });
            // Hold runtime teardown after the outcome, but before OS-thread exit.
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
    assert_eq!(roles, 2, "two role threads started");
    assert_eq!(joiners, 0, "no helper starts before a role exits");
    assert_eq!(joins, 0, "no role has ended yet");
    let mut b = b.expect("role B starts");
    // A reports its distinctive error while the gate holds its runtime open.
    assert!(
        timeout(WAIT, a.receive_outcome())
            .await
            .expect("A reports before teardown"),
        "A's outcome is received"
    );
    // Cancelling A's wait parks it on the join: A's thread is still held.
    assert!(
        poll_wait_once_and_drop(&mut a).is_pending(),
        "A's wait parks on the join"
    );
    assert!(
        !a_end.load(Ordering::SeqCst),
        "A's destructor is not running"
    );
    assert_eq!(
        counters().2,
        0,
        "no helper before A's TLS destructor starts"
    );
    assert_eq!(counters().3, 0, "A has not been joined");
    shutdown_open.send(()).expect("runtime teardown proceeds");
    timeout(WAIT, a_entered_rx)
        .await
        .expect("A's actual TLS destructor is entered")
        .expect("the destructor signals its entry");
    // B stops and joins normally while A's TLS destructor remains held.
    b.request_stop();
    let outcome_b = timeout(WAIT, b.wait())
        .await
        .expect("B's joined wait completes");
    assert!(outcome_b.is_ok(), "B ended cleanly: {outcome_b:?}");
    assert!(b_end.load(Ordering::SeqCst), "B's thread really ended");
    assert!(
        !a_end.load(Ordering::SeqCst),
        "A remains held in its TLS destructor"
    );
    assert!(counters().2 >= 1, "A's helper started while B progressed");
    assert_eq!(counters().3, 1, "only B was joined while A is held");
    // Cancelling then resuming A's wait keeps the original error.
    assert!(
        poll_wait_once_and_drop(&mut a).is_pending(),
        "A's resumed wait remains pending while its destructor is held"
    );
    a_gate_open.send(()).expect("the TLS destructor gate opens");
    let outcome_a = timeout(WAIT, a.wait()).await.expect("A's wait finishes");
    assert!(
        matches!(&outcome_a, Err(SdkError::Setup(text)) if text.contains("distinctive")),
        "the original error is returned once: {outcome_a:?}"
    );
    assert!(
        a_end.load(Ordering::SeqCst),
        "A's wait returned only after its TLS destructor completed"
    );
    let (_, _, _, joins) = counters();
    assert_eq!(joins, 2, "both role threads were joined once");
    assert!(matches!(a.wait().await, Err(SdkError::Closed)));
}

#[test]
fn a_failed_boot_joins_its_thread() {
    run_child(FAILED_BOOT_CHILD, "failed-boot");
}

/// A boot that announces a startup error is joined after the boot thread exits
/// and before `spawn` returns. The test checks real helper starts and joins.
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
    assert!(end.load(Ordering::SeqCst), "the role thread really ended");
    let (supervisors, roles, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "one supervisor");
    assert_eq!(roles, 1, "one role thread started");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 1, "the failed boot was joined");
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
    assert_eq!(roles, 1, "one role thread started");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 1, "one role thread was joined");
}

#[test]
fn a_panicking_role_thread_is_joined_by_the_supervisor() {
    run_child(PANIC_CHILD, "panic");
}

/// The role thread panics before sending an outcome; `wait()` therefore keeps
/// the existing `Closed` result while the acknowledgement records the panic.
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
        matches!(&outcome, Err(SdkError::Closed)),
        "no role outcome was sent: {outcome:?}"
    );
    let (supervisors, roles, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "one supervisor");
    assert_eq!(roles, 1, "one role thread started");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 1, "one panicking role thread was joined");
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
    assert_eq!(roles, 1, "one role thread starts");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 1, "the role thread is joined once");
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
    assert_eq!(roles, 1, "one role thread starts");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 1, "the role thread is joined once");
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

/// Four concurrently polled first starts still start exactly one supervisor
/// and each role thread is really joined.
/// Catches: a lazily-started supervisor without a serialized first start,
/// which can create two supervisors under a start race.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn concurrent_first_starts_create_one_supervisor_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("race"));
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
    assert_eq!(started, 4, "four role threads started");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 4, "all four role threads were joined");
}

#[test]
fn program_threads_is_still_refused() {
    run_child(THREADS_CHILD, "threads");
}

/// The typed `program_threads` refusal at attachment is unchanged.
/// Catches: silently accepting a thread total while the executor is being
/// reworked.
#[test]
#[ignore = "runs only as a spawned child process"]
fn program_threads_is_still_refused_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("threads"));
    let config = ServerConfig::from_text(
        "target: 127.0.0.1:9\nbind: 127.0.0.1:0\nprogram_threads: 4\n",
        &ServerOverrides::default(),
    )
    .expect("a valid server configuration");
    let error = Server::from_config(config, identity(0xC5), AllowList::default())
        .expect_err("program_threads is refused at attachment");
    assert!(
        matches!(&error, SdkError::Budget(BudgetError::ProgramThreadsRefused)),
        "{error}"
    );
    assert!(error.to_string().contains("program_threads"), "{error}");
}

#[test]
fn exit_before_registration_is_still_joined() {
    run_child(EARLY_EXIT_CHILD, "early-exit");
}

/// A role thread that ends before `spawn` registers it is retained by the
/// supervisor and joined the moment its registration arrives; the boot still
/// resolves only after the join acknowledgement.
/// Catches: discarding an exit that races ahead of its registration, which
/// would park the failed boot on a join that is never reported.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn exit_before_registration_is_still_joined_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("early-exit"));
    let (gate_open, gate_rx) = oneshot::channel::<()>();
    probe::hold_register_gate(gate_rx);
    let end = Arc::new(AtomicBool::new(false));
    let end_for_role = Arc::clone(&end);
    let boot = spawn(
        "reaping-early-exit",
        None,
        move |_stop: Stop, ready: Ready<()>| {
            let end_flag = Arc::clone(&end_for_role);
            Box::pin(async move {
                arm_witness(&end_flag);
                // The role ends without announcing; the boot channel closes.
                drop(ready);
                Err(SdkError::Closed)
            })
        },
    );
    tokio::pin!(boot);
    // One poll creates the role thread and parks `spawn` at the register gate.
    let polled = boot.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert!(
        polled.is_pending(),
        "the boot parks before its registration"
    );
    // The role thread exits while its registration is still held back.
    await_witness(Arc::clone(&end)).await;
    assert_eq!(counters().3, 0, "nothing was joined before registration");
    gate_open.send(()).expect("the gate opens");
    let error = timeout(WAIT, boot)
        .await
        .expect("the boot resolves")
        .expect_err("the boot failed");
    assert!(matches!(error, SdkError::Closed), "{error:?}");
    let (supervisors, roles, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "one supervisor");
    assert_eq!(roles, 1, "one role thread started");
    assert!(
        joiners <= joins,
        "helper starts do not exceed completed role joins"
    );
    assert_eq!(joins, 1, "the early exit was joined once registered");
}
