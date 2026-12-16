//! Deterministic role-thread reaping and cancellation regressions.

use std::cell::RefCell;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{JoinResult, Ready, Running, Stop, spawn};
use crate::identity::Identity;
use crate::network::observe::{self, SinkContext, SinkHandle};
use crate::network::{Allowlist, Endpoint, Limits};
use crate::startup::facade::SdkError;
use crate::startup::facade::{AllowList, Client, RunningClient, RunningServer, Server};

const WAIT: Duration = Duration::from_secs(15);
const PAYLOAD: &[u8] = b"mk-f3-exact-loopback-payload";

/// The async-poll work-gate regressions (slice B1a).
mod work;

/// Pins the private shared-generation layout for this module: the blocking
/// gate scenarios below need two blocking slots. Idempotent; child-process
/// acceptance tests pin the same layout in their own processes.
fn pin_layout() {
    assert!(super::probe::pin_test_layout(1, 2), "the layout is pinned");
}

/// Set in the destructor of a thread-local of the role thread, which runs
/// only when that OS thread itself ends.
struct ThreadEnd(Arc<AtomicBool>);

impl Drop for ThreadEnd {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

thread_local! {
    static ROLE_THREAD_END: RefCell<Option<ThreadEnd>> = const { RefCell::new(None) };
}

/// Polls one `wait` future once and drops it: a cancellation at that point.
fn poll_wait_once_and_drop<R>(running: &mut Running<R>) -> Poll<Result<(), SdkError>> {
    let mut wait = Box::pin(running.wait());
    let polled = wait.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    drop(wait);
    polled
}

/// Bounded spin until an atomic receipt reaches `expected`; a watchdog bound
/// that only fails a hang, never a timing oracle.
async fn await_count(counter: &Arc<std::sync::atomic::AtomicUsize>, expected: usize) {
    tokio::time::timeout(WAIT, async move {
        while counter.load(Ordering::SeqCst) < expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the receipt arrives");
}

/// Cancelling `wait` after the outcome was received keeps both: the next
/// `wait` returns the original outcome, and the drain-triggering role's
/// acknowledgement follows the host/runtime teardown. While A's wrapped
/// blocking closure holds its slot, role B is served through its own sink and
/// FULLY joins (B is not the drain trigger; A is still live). A's per-role
/// quiescence holds A's lease until the wrapped closure exits, so A — the
/// last role — triggers the drain only after the gate opens, and A's final
/// acknowledgement follows the host teardown.
#[test]
fn cancelled_wait_retains_outcome_until_submitted_blocking_work_exits() {
    run_child(CANCELLED_WAIT_CHILD, "cancelled-wait");
}

/// The scenario runs in a fresh process: the generation is process-global, so
/// any other live role of this test binary would stop A from being the last
/// role (and the drain trigger) that the host-teardown oracle assumes.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn cancelled_wait_retains_outcome_until_submitted_blocking_work_exits_child() {
    marker("cancelled-wait");
    pin_layout();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    // Two distinct receipts for one entry event: one consumed inside the
    // role future, one consumed by the test — no channel is moved twice.
    let (entered_role_tx, entered_role_rx) = tokio::sync::oneshot::channel::<()>();
    let (entered_test_tx, entered_test_rx) = tokio::sync::oneshot::channel::<()>();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let trait_arc: Arc<dyn crate::network::observe::LogSink> = {
        let calls = Arc::clone(&calls);
        Arc::new(move |line: &str| {
            assert_eq!(line, "blocking-after-release");
            calls.fetch_add(1, Ordering::SeqCst);
        })
    };
    let handle = SinkHandle::shared(Arc::clone(&trait_arc));
    let thread_ended = Arc::new(AtomicBool::new(false));
    let end_flag = Arc::clone(&thread_ended);
    // B lives first, so A's finish (not B's start) cannot drain the
    // generation while B is still live.
    let b_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let b_sink_calls = Arc::clone(&b_calls);
    let mut b_running = spawn(
        "join-resume-peer",
        Some(SinkHandle::new(move |line: &str| {
            assert_eq!(line, "B:delivered");
            b_sink_calls.fetch_add(1, Ordering::SeqCst);
        })),
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            let context = SinkContext::capture();
            let b_context = context.clone();
            let job = tokio::task::spawn_blocking(b_context.wrap_blocking(|| {
                observe::emit_str("B:delivered");
            }));
            job.await.expect("B blocking closure joins");
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("role B starts");
    let mut running = spawn(
        "join-resume-test",
        Some(handle),
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ROLE_THREAD_END.with(|slot| *slot.borrow_mut() = Some(ThreadEnd(end_flag)));
            let context = SinkContext::capture();
            let blocking_context = context.clone();
            let blocking = tokio::task::spawn_blocking(blocking_context.wrap_blocking(move || {
                let _ = entered_role_tx.send(());
                let _ = entered_test_tx.send(());
                let _ = release_rx.recv();
                observe::emit_str("blocking-after-release");
            }));
            drop(blocking);
            entered_role_rx.await.expect("A's blocking closure started");
            ready.announce(Ok(()));
            Err(SdkError::Setup("distinctive role outcome"))
        },
    )
    .await
    .expect("the role starts");
    entered_test_rx
        .await
        .expect("A's blocking closure entered its slot");
    assert!(
        tokio::time::timeout(WAIT, running.receive_outcome())
            .await
            .expect("role outcome arrives before runtime teardown")
    );
    assert!(
        running.outcome.is_some(),
        "outcome survives waiter cancellation"
    );
    assert!(!thread_ended.load(Ordering::SeqCst));

    // While A's submitted closure still blocks on the gate, role B delivers
    // through its own sink.
    b_running.request_stop();
    assert!(
        tokio::time::timeout(WAIT, b_running.receive_outcome())
            .await
            .expect("B outcome arrives while A's closure still blocks")
    );
    assert_eq!(
        b_calls.load(Ordering::SeqCst),
        1,
        "B sink callback observed while A blocks"
    );
    // B is NOT the drain trigger: B fully joins while A's wrapped closure is
    // still gated, and the host keeps running through all of it.
    assert!(
        tokio::time::timeout(WAIT, b_running.wait())
            .await
            .expect("B joins while A's closure is gated")
            .is_ok(),
        "B ends cleanly without draining"
    );
    assert!(
        !thread_ended.load(Ordering::SeqCst),
        "B's finish is not the drain: the host still runs while A is gated"
    );

    // A's per-role quiescence holds A's lease until the wrapped closure
    // exits: opening the gate ends that closure, A's lease drops last, and A
    // — the last role — triggers the drain.
    release_tx.send(()).expect("submitted closure gate opens");
    await_count(&calls, 1).await;

    let outcome = tokio::time::timeout(WAIT, running.wait())
        .await
        .expect("joined wait completes after the teardown")
        .expect_err("the distinctive error is retained");
    assert!(
        matches!(&outcome, SdkError::Setup(text) if text.contains("distinctive")),
        "the original role outcome is retained: {outcome:?}"
    );
    assert!(
        thread_ended.load(Ordering::SeqCst),
        "A, the last role, joined only after the host teardown"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "blocking callback completed once"
    );
    assert!(matches!(running.wait().await, Err(SdkError::Closed)));
    drop(running);
    assert_eq!(
        Arc::strong_count(&trait_arc),
        1,
        "joined role released its sink"
    );
    observe::install_sink(None);
    observe::emit_str("after-role-join");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "no callback follows joined wait"
    );
}

/// A role thread that unwinds after it is up ends without an outcome: the
/// handle must refuse connections from then on, with no stop requested and
/// no `wait` called.
#[test]
fn a_role_that_unwinds_after_ready_counts_as_ended() {
    run_child(UNWIND_CHILD, "unwind");
}

/// Child: the scenario touches the process-global generation and spawn, so
/// it runs in a fresh process against a pristine installer and generation.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn a_role_that_unwinds_after_ready_counts_as_ended_child() {
    marker("unwind");
    let mut running = spawn(
        "unwind-test",
        None,
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            if ready.announced() {
                panic!("the role unwinds");
            }
            Ok(())
        },
    )
    .await
    .expect("the role starts");
    let joined = running.joining.as_mut().expect("the join is pending");
    let joined = tokio::time::timeout(WAIT, joined)
        .await
        .expect("the helper joins the role thread")
        .expect("the helper reports the join result");
    assert_eq!(
        joined,
        JoinResult::Panicked,
        "the join captures the role panic"
    );
    assert!(running.stopping(), "an unwound role counts as ended");
}

/// Cancelling `wait` while the role still runs loses nothing either.
#[test]
fn a_wait_cancelled_while_the_role_runs_resumes_after_request_stop() {
    run_child(WAIT_RESUME_CHILD, "wait-resume");
}

/// Child: the scenario touches the process-global generation and spawn, so
/// it runs in a fresh process against a pristine installer and generation.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn a_wait_cancelled_while_the_role_runs_resumes_after_request_stop_child() {
    marker("wait-resume");
    let mut running = spawn(
        "join-resume-running",
        None,
        move |stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            stop.wait().await;
            Ok(())
        },
    )
    .await
    .expect("the role starts");
    assert!(poll_wait_once_and_drop(&mut running).is_pending());
    running.request_stop();
    running.request_stop();
    let outcome = tokio::time::timeout(WAIT, running.wait())
        .await
        .expect("the resumed wait finishes");
    assert!(outcome.is_ok(), "the role ended cleanly: {outcome:?}");
    assert!(matches!(running.wait().await, Err(SdkError::Closed)));
}

/// A panic in the synchronous `build` closure — fired BEFORE any role
/// future exists, while the runtime holds the role's composite context
/// entered around the call — is contained by the shared generation: the
/// boot reports `Closed`, nothing is detached, and the next role starts
/// after the drained generation. The per-role cleanup facility is active
/// inside the synchronous build (the queued close's `submit` succeeds only
/// because the context is entered), so the close queued before the panic is
/// drained on the panic path before the joined acknowledgement.
#[test]
fn a_panic_in_build_reports_closed_and_the_generation_recovers() {
    run_child(BUILD_PANIC_CHILD, "build-panic");
}

/// Child: the scenario touches the process-global generation and spawn, so
/// it runs in a fresh process against a pristine installer and generation;
/// the private layout stays pinned for the blocking-gate oracle.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn a_panic_in_build_reports_closed_and_the_generation_recovers_child() {
    marker("build-panic");
    pin_layout();
    let slot: Arc<std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<&'static str>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let slot_in_build = Arc::clone(&slot);
    let result = spawn(
        "build-panic-drain",
        None,
        move |_stop: Stop, _ready: Ready<()>| {
            let (receipt_tx, receipt_rx) = tokio::sync::oneshot::channel::<&'static str>();
            *slot_in_build.lock().expect("the receipt slot lock") = Some(receipt_rx);
            assert!(
                crate::network::cleanup::submit(async move {
                    let _ = receipt_tx.send("drained-despite-build-panic");
                })
                .is_ok(),
                "the SYNCHRONOUS build closure queues into this role's cleanup queue"
            );
            panic!("the build closure unwinds");
            #[allow(unreachable_code)]
            {
                let role: Pin<Box<dyn Future<Output = Result<(), SdkError>>>> =
                    Box::pin(async { Err(SdkError::Closed) });
                role
            }
        },
    )
    .await;
    assert!(
        matches!(result, Err(SdkError::Closed)),
        "a panicking build never announces a boot: {result:?}"
    );
    let mut receipt_rx = slot
        .lock()
        .expect("the receipt slot lock")
        .take()
        .expect("the queued close's receipt receiver was stored");
    assert_eq!(
        receipt_rx.try_recv(),
        Ok("drained-despite-build-panic"),
        "the panic path drained the role's queued close before the boot report"
    );
    // The drained generation admits the next role fresh.
    let mut recovered = spawn("build-panic-recovery", None, waiter_ready_build())
        .await
        .expect("the next role starts after the panic drained");
    recovered.request_stop();
    assert!(
        tokio::time::timeout(WAIT, recovered.wait())
            .await
            .expect("the recovery role joins")
            .is_ok()
    );
}

/// The generation is independent of the caller's runtime: a Server started
/// inside one runtime outlives its destruction, and a single-thread caller
/// runtime can start and serve roles too (no counters asserted). The
/// fixture is a real Server shape: an actual `AllowList` naming the paired
/// Client's key and an explicit loopback bind, never a wildcard.
#[test]
fn caller_runtime_destruction_and_entered_single_thread_caller() {
    run_child(CALLER_RUNTIME_CHILD, "caller-runtime");
}

/// Child: the scenario touches the process-global generation and spawn, so
/// it runs in a fresh process against a pristine installer and generation.
#[test]
#[ignore = "runs only as a spawned child process"]
fn caller_runtime_destruction_and_entered_single_thread_caller_child() {
    marker("caller-runtime");
    let first = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the first caller runtime builds");
    let target = echo_target();
    let mut server = first
        .block_on(server_of(target, 0xD6).start())
        .expect("the Server starts inside the caller runtime");
    drop(first);
    let second = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the second caller runtime builds");
    second.block_on(async {
        let client = client_of(&server, 0xD7).await;
        assert_eq!(exchange(&client).await, PAYLOAD);
        client.shutdown().await.expect("the Client stops");
    });
    // The un-stopped Server still runs; a plain drop of its handle asks it
    // to stop, and the joined shutdown is observed from the entered
    // single-thread caller runtime.
    server.request_stop();
    second
        .block_on(server.shutdown())
        .expect("the Server stops from the entered single-thread caller");
}

/// A std-thread echo target: independent of any caller runtime, so it
/// survives caller-runtime destruction in the caller-independence test.
fn echo_target() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the echo target binds");
    let address = listener.local_addr().expect("the echo target address");
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for socket in listener.incoming().flatten() {
            let mut socket = socket;
            let mut request = Vec::new();
            let _ = socket.read_to_end(&mut request);
            let _ = socket.write_all(&request);
            let _ = socket.flush();
        }
    });
    address
}

/// A wildcards-free loopback bind address for a Server under test.
fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback bind")
}

/// A forwarding Server bound to an explicit loopback listener, allowlisting
/// only its paired Client's key (`seed + 1`, as `client_of` seeds it).
fn server_of(target: SocketAddr, seed: u8) -> Server {
    Server::builder(Identity::from_seed([seed; 32]))
        .allow(
            AllowList::new([super::generation_tests::peer_key(seed.wrapping_add(1))])
                .expect("the allowlist builds"),
        )
        .bind(loopback())
        .forward_to(target)
        .build()
        .expect("the Server builds")
}

async fn client_of(server: &RunningServer, seed: u8) -> RunningClient {
    Client::builder(Identity::from_seed([seed; 32]), server.address())
        .server_address(server.local_addr().expect("the Server bound loopback"))
        .build()
        .expect("the Client builds")
        .start()
        .await
        .expect("the Client starts")
}

async fn exchange(client: &RunningClient) -> Vec<u8> {
    let mut stream = tokio::time::timeout(WAIT, client.connect())
        .await
        .expect("connect resolves in time")
        .expect("connect succeeds");
    stream
        .write_all(PAYLOAD)
        .await
        .expect("the payload is sent");
    stream.shutdown().await.expect("the write side closes");
    let mut reply = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut reply))
        .await
        .expect("the echo arrives in time")
        .expect("the echo reads");
    reply
}

/// The configured-T sizing rule, exercised directly on the pure split; the
/// supervisor and the host are reserved first, and totals below the minimum
/// four are rejected. The process-global installer itself is covered only by
/// the child-process tests of `generation_tests::threads`, never in-process.
#[test]
fn the_configured_thread_total_splits_like_the_spec() {
    use super::generation::{TotalTooSmall, sized_to_total};
    // W = min(P, ceil((T-2)/2)); B = min(512, T-2-W), checked wide math.
    assert_eq!(
        sized_to_total(7, 8),
        Ok((3, 2)),
        "ceil(5/2)=3 workers, room 2"
    );
    assert_eq!(
        sized_to_total(6, 2),
        Ok((2, 2)),
        "parallelism caps the workers"
    );
    assert_eq!(
        sized_to_total(1024, 4),
        Ok((4, 512)),
        "the blocking pool caps at 512"
    );
    // The minimum four: reserved pair plus one worker and one blocking slot.
    assert_eq!(sized_to_total(4, 8), Ok((1, 1)));
    // Totals that cannot fit a worker and a blocking slot are rejected.
    assert_eq!(sized_to_total(3, 8), Err(TotalTooSmall));
    assert_eq!(sized_to_total(2, 3), Err(TotalTooSmall));
    assert_eq!(sized_to_total(1, 3), Err(TotalTooSmall));
    assert_eq!(sized_to_total(0, 5), Err(TotalTooSmall));
}

/// A role that is ready at once and serves until it is stopped.
type WaiterReadyBuild = Box<
    dyn FnOnce(Stop, Ready<()>) -> Pin<Box<dyn Future<Output = Result<(), SdkError>>>>
        + Send
        + 'static,
>;

fn waiter_ready_build() -> WaiterReadyBuild {
    Box::new(move |_stop: Stop, mut ready: Ready<()>| {
        Box::pin(async move {
            // Synthetic roles obey the stop contract: the stop receipt is
            // taken first, and the role ends on the stop signal — never on a
            // detached pending that a host drop would have to cancel.
            let stop = _stop.wait();
            ready.announce(Ok(()));
            stop.await;
            Ok(())
        })
    })
}

// --- Moved from `generation_tests` to keep that module within its line cap.

const CHILD_DEADLINE: Duration = Duration::from_secs(120);
const CHILD_ENV: &str = "SHAAR_RUNTIME_TESTS_CHILD";
const RUN_ONLY_CHILD: &str = "startup::facade::runtime::tests::sink_free_run_starts_nothing_child";
const CANCELLED_WAIT_CHILD: &str = concat!(
    "startup::facade::runtime::tests::cancelled_wait_retains_outcome_until_submitted_",
    "blocking_work_exits_child"
);
const UNWIND_CHILD: &str = concat!(
    "startup::facade::runtime::tests::",
    "a_role_that_unwinds_after_ready_counts_as_ended_child"
);
const WAIT_RESUME_CHILD: &str = concat!(
    "startup::facade::runtime::tests::",
    "a_wait_cancelled_while_the_role_runs_resumes_after_request_stop_child"
);
const BUILD_PANIC_CHILD: &str = concat!(
    "startup::facade::runtime::tests::",
    "a_panic_in_build_reports_closed_and_the_generation_recovers_child"
);
const CALLER_RUNTIME_CHILD: &str = concat!(
    "startup::facade::runtime::tests::",
    "caller_runtime_destruction_and_entered_single_thread_caller_child"
);

fn run_child(name: &str, marker: &str) {
    let executable = std::env::current_exe().expect("locate the test harness executable");
    let mut command = std::process::Command::new(executable);
    command
        .args(["--ignored", "--exact", name, "--nocapture"])
        .env(CHILD_ENV, marker)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    crate::startup::tests::child_support::run_bounded_child(&mut command, name, CHILD_DEADLINE);
}

fn marker(expected: &str) {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok(expected));
}

fn counters() -> (usize, usize, usize, usize, usize) {
    use crate::startup::facade::runtime::probe;
    (
        probe::SUPERVISOR_STARTS.load(Ordering::SeqCst),
        probe::HOST_THREAD_STARTS.load(Ordering::SeqCst),
        probe::WORKER_THREAD_STARTS.load(Ordering::SeqCst),
        probe::ROLE_THREAD_STARTS.load(Ordering::SeqCst),
        probe::RUNTIME_STARTS.load(Ordering::SeqCst),
    )
}

#[test]
fn sink_free_run_starts_nothing() {
    run_child(RUN_ONLY_CHILD, "run-only");
}

/// A sink-free `Server::run` round serves on the CALLER's runtime: zero SDK
/// executors, zero SDK threads (supervisor, host, worker, role) start.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn sink_free_run_starts_nothing_child() {
    use super::generation_tests::{echo_target, peer_key};
    marker("run-only");
    assert_eq!(counters(), (0, 0, 0, 0, 0), "the child starts fresh");
    let target = echo_target();
    // Reserve a free loopback port so the child KNOWS the Server's bind
    // address up front (a port-0 bind would keep the address unknowable
    // until after `run` has already started serving). QUIC binds UDP, not
    // TCP, so the reservation is a UDP socket, held through the whole setup.
    let reserved = std::net::UdpSocket::bind("127.0.0.1:0").expect("a free loopback UDP port");
    let address = reserved.local_addr().expect("the reserved port");
    let server = Server::builder(Identity::from_seed([0xD8; 32]))
        .allow(AllowList::new([peer_key(0xD9)]).expect("the allowlist builds"))
        .bind(address)
        .forward_to(target)
        .build()
        .expect("the Server builds");
    // Receipt-driven completion: a plain client-side Endpoint on the CALLER's
    // runtime dials the Server's bound address, opens a REAL service stream
    // (`Session::open_stream`, the same `shaar/tcp/2` exchange `forward`
    // serves), round-trips the exact payload, and only then releases the
    // oneshot that ends the run round — so the release is a genuine serving
    // oracle, not a bare handshake. Each handshake attempt is individually
    // bounded so the probe keeps retrying until the Server is up, and the
    // outer `timeout(WAIT, ...)` stays the hang guard: no fixed delay is ever
    // an oracle for the round's completion.
    let (served_tx, served_rx) = tokio::sync::oneshot::channel::<()>();
    let serving_probe = tokio::spawn(async move {
        let endpoint = Endpoint::bind(
            &Identity::from_seed([0xD9; 32]),
            "127.0.0.1:0".parse().expect("loopback bind"),
            Allowlist::default(),
            Limits::new(1).expect("the probe limits build"),
        )
        .await
        .expect("the probe endpoint binds");
        let server_key = peer_key(0xD8);
        let session = loop {
            match tokio::time::timeout(
                Duration::from_secs(2),
                endpoint.connect(server_key, address),
            )
            .await
            {
                Ok(Ok(session)) => break session,
                // The Server is not up yet (or that attempt failed): retry
                // until a handshake really completes.
                _ => tokio::task::yield_now().await,
            }
        };
        let mut stream = tokio::time::timeout(WAIT, session.open_stream())
            .await
            .expect("the service stream opens in time")
            .expect("the Server serves the service stream");
        stream
            .write_all(PAYLOAD)
            .await
            .expect("the payload is sent");
        stream.shutdown().await.expect("the write side closes");
        let mut reply = Vec::new();
        tokio::time::timeout(WAIT, stream.read_to_end(&mut reply))
            .await
            .expect("the echo arrives in time")
            .expect("the echo reads");
        assert_eq!(reply, PAYLOAD, "the Server echoes the exact payload");
        let _ = served_tx.send(());
        endpoint.close().await;
    });
    // The Server binds inside `run`: release the UDP reservation at the last
    // moment, immediately before that bind.
    drop(reserved);
    let outcome = tokio::time::timeout(
        WAIT,
        server.run(async {
            served_rx
                .await
                .expect("the probe's exact payload echo confirms the Server serves")
        }),
    )
    .await
    .expect("the run-only round ends in time");
    assert!(outcome.is_ok(), "the run-only round serves: {outcome:?}");
    serving_probe.await.expect("the serving probe ends");
    assert_eq!(
        counters(),
        (0, 0, 0, 0, 0),
        "the sink-free run started no SDK executor or thread"
    );
}
