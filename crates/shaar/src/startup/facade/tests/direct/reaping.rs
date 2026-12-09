//! The shared process-wide join supervisor: real thread starts, real joins and
//! real role-thread exits, each scenario in its own child process so the
//! process-global counters stay uncontaminated. Seed cohort 0xC1-0xC6 and
//! marker bytes; unique across the test binary.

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
    .expect("the supervisor joins the role thread");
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

/// The acceptance scenario: two concurrently booted roles on private runtimes
/// use exactly one supervisor and no per-role joiner; A reports a distinctive
/// error while an already-started gated blocking job holds its runtime open;
/// B stops and joins; cancelling then resuming A's wait returns the original
/// error only after gate release and the observed A-thread exit; the next
/// wait is `Closed`.
/// Catches: a per-role join helper (joiner counter), a second supervisor, a
/// FIFO join of the still-running A (B could not join first), a join without
/// the thread's own exit notification, and a lost or duplicated outcome
/// across the cancelled wait.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn two_roles_share_one_supervisor_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("acceptance"));
    assert_eq!(counters(), (0, 0, 0, 0), "the child starts fresh");
    let (a_gate_open, a_gate) = std::sync::mpsc::channel::<()>();
    let (a_started_tx, a_started_rx) = oneshot::channel::<()>();
    let a_end = Arc::new(AtomicBool::new(false));
    let b_end = Arc::new(AtomicBool::new(false));
    let a_end_for_role = Arc::clone(&a_end);
    let build_a = move |_stop: Stop, mut ready: Ready<()>| {
        let end_flag = Arc::clone(&a_end_for_role);
        let gate = a_gate;
        let started_tx = a_started_tx;
        Box::pin(async move {
            arm_witness(&end_flag);
            // The runtime drop that ends A's role thread waits for this job,
            // so the thread outlives A's reported error until the gate opens.
            tokio::task::spawn_blocking(move || {
                let _ = started_tx.send(());
                let _ = gate.recv();
            });
            a_started_rx.await.expect("the blocking job runs");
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
    assert_eq!(joiners, 0, "no per-role joiner threads");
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
    assert!(!a_end.load(Ordering::SeqCst), "A's thread is still held");
    // B stops and joins while A remains held.
    b.request_stop();
    let outcome_b = timeout(WAIT, b.wait())
        .await
        .expect("B's joined wait completes");
    assert!(outcome_b.is_ok(), "B ended cleanly: {outcome_b:?}");
    assert!(b_end.load(Ordering::SeqCst), "B's thread really ended");
    assert_eq!(counters().3, 1, "only B was joined while A is held");
    // Cancelling then resuming A's wait keeps the original error.
    assert!(
        poll_wait_once_and_drop(&mut a).is_pending(),
        "the resumed wait parks again"
    );
    a_gate_open.send(()).expect("the gate opens");
    let outcome_a = timeout(WAIT, a.wait()).await.expect("A's wait finishes");
    assert!(
        matches!(&outcome_a, Err(SdkError::Setup(text)) if text.contains("distinctive")),
        "the original error is returned once: {outcome_a:?}"
    );
    assert!(
        a_end.load(Ordering::SeqCst),
        "A's wait returned only after its actual thread exit"
    );
    let (_, _, _, joins) = counters();
    assert_eq!(joins, 2, "the supervisor joined both role threads");
    assert!(matches!(a.wait().await, Err(SdkError::Closed)));
}

#[test]
fn a_failed_boot_joins_its_thread() {
    run_child(FAILED_BOOT_CHILD, "failed-boot");
}

/// A boot that announces a startup error is joined by the supervisor before
/// `spawn` returns the error.
/// Catches: joining on the caller's runtime (the old `spawn_blocking` path),
/// which the join counter never sees and a cancelled caller could drop.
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
    assert_eq!(joiners, 0, "no per-role joiner threads");
    assert_eq!(joins, 1, "the supervisor joined the failed boot");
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
    assert_eq!(joiners, 0, "no per-role joiner threads");
    assert_eq!(joins, 1, "the supervisor joined the cancelled boot");
}

#[test]
fn a_panicking_role_thread_is_joined_by_the_supervisor() {
    run_child(PANIC_CHILD, "panic");
}

/// A role thread that unwinds after it is up still signals the supervisor, and
/// the supervisor joins it.
/// Catches: an exit notification implemented as plain code after the role
/// future instead of a drop guard, which a panic would skip.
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
    assert!(matches!(outcome, Err(SdkError::Closed)), "{outcome:?}");
    let (supervisors, roles, joiners, joins) = counters();
    assert_eq!(supervisors, 1, "one supervisor");
    assert_eq!(roles, 1, "one role thread started");
    assert_eq!(joiners, 0, "no per-role joiner threads");
    assert_eq!(joins, 1, "the supervisor joined the unwound thread");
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
    assert_eq!(supervisors, 1, "exactly one supervisor under the race");
    assert_eq!(started, 4, "four role threads started");
    assert_eq!(joiners, 0, "no per-role joiner threads");
    assert_eq!(joins, 4, "every role thread was really joined");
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
    assert_eq!(joiners, 0, "no per-role joiner threads");
    assert_eq!(joins, 1, "the early exit was joined once registered");
}
