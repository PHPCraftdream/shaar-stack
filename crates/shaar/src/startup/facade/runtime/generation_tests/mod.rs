//! MK-F3 acceptance: the one-generation shared role factory.
//!
//! Receipt-sensitive scenarios run in dedicated child processes so the
//! process-global probe counters and the pinned private layout stay
//! uncontaminated. No sleep is an oracle: every wait is bounded.

mod atomic;
mod failed_send;
mod install;
mod lifecycle;
mod rejected;
mod threads;

use std::future::Future;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::{Ready, Stop, spawn};
use crate::identity::{Identity, PeerKey};
use crate::network::NetworkError;
use crate::startup::facade::SdkError;
use crate::startup::facade::runtime::probe;
use crate::startup::facade::{
    AllowList, Client, ProgramTotals, RunningClient, RunningServer, Server,
};
use crate::startup::tests::child_support::run_bounded_child;

const WAIT: Duration = Duration::from_secs(30);
const CHILD_DEADLINE: Duration = Duration::from_secs(120);
const PAYLOAD: &[u8] = b"mk-f3-exact-loopback-payload";
pub(super) const CHILD_ENV: &str = "SHAAR_GENERATION_CHILD";

pub(super) const CEILING_CHILD: &str =
    "startup::facade::runtime::cleanup_tests::five_live_thread_ceiling_child";
const SINGLE_RUNTIME_CHILD: &str =
    "startup::facade::runtime::generation_tests::a_started_round_starts_one_sdk_runtime_child";
const INFRA_CHILD: &str =
    "startup::facade::runtime::generation_tests::infrastructure_failures_stay_typed_child";
const RACE_CHILD: &str =
    "startup::facade::runtime::generation_tests::concurrent_first_starts_child";
const FAILURES_CHILD: &str =
    "startup::facade::runtime::generation_tests::failures_and_panics_child";

/// Bounded receipt wait: polls until it holds; the bound only guards a hang.
pub(super) async fn await_receipt(check: impl Fn() -> bool) {
    while !check() {
        tokio::task::yield_now().await;
    }
}

/// A bounded watchdog around one future: the bound only guards a hang.
pub(super) async fn bounded<T>(what: &'static str, future: impl Future<Output = T>) -> T {
    timeout(WAIT, future).await.expect(what)
}

/// Drives a released Client start until its generation sizing is receipted, and no
/// further: the dial that follows is not awaited (a closed TCP port says nothing about
/// the QUIC/UDP dial time). The start is polled until it ends on its own, if ever.
pub(super) async fn drive_until_sized<F: Future>(mut start: Pin<&mut F>) {
    let mut ended = false;
    bounded("the released start sizes its generation", async {
        loop {
            if probe::sizing_receipt().is_some() {
                break;
            }
            assert!(!ended, "the start ended without sizing a generation");
            tokio::select! {
                biased;
                _ = start.as_mut(), if !ended => {
                    ended = true;
                }
                () = tokio::task::yield_now() => {}
            }
        }
    })
    .await;
}

/// The declared totals pair for one child scenario.
pub(super) fn totals(streams: Option<u32>, threads: Option<u32>) -> ProgramTotals {
    ProgramTotals {
        streams: streams.map(|value| NonZeroU32::new(value).expect("a nonzero stream total")),
        threads: threads.map(|value| NonZeroU32::new(value).expect("a nonzero thread total")),
    }
}

/// The worker/blocking split of `T` for this process' parallelism.
pub(super) fn sized(total: u32) -> (usize, usize) {
    let parallelism = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    let workers = parallelism.min(((total as usize) - 2).div_ceil(2));
    (workers, (total as usize) - 2 - workers)
}

/// The default sizing with no configured total.
pub(super) fn uncap_sized() -> (usize, usize) {
    let parallelism = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    (parallelism, parallelism.min(4))
}

/// Only the two typed `AccessDenied` errors count; a generic `SdkError::Closed`
/// is NOT accepted (ground truth: `network/admission/tests/base.rs`).
fn is_denial(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Network(NetworkError::AccessDenied)
            | SdkError::Forward(crate::network::ForwardError::AccessDenied)
    )
}

/// One crossed start, observed at its ACTUAL typed boundary: the allowlist is
/// enforced SERVER-side after the transport handshake, so `start` may resolve
/// `Ok` and the refusal surfaces at the stream-open boundary or the role end —
/// never as a successful crossed payload. `accepted`/`allowed` are the
/// crossed-attempt's OWN target's accepted-connection count and expected
/// value, asserted at EVERY exit path: the only way a removed allowlist check
/// survives is a forwarded crossed connection (one extra accept) — which fails.
async fn crossed_start_is_refused(
    start: impl Future<Output = Result<RunningClient, SdkError>>,
    what: &'static str,
    accepted: &AtomicUsize,
    allowed: usize,
) {
    // A typed denial at `start` is legitimate, but NOT an early return without
    // the per-target count assertion; the result is bound ONCE — no re-await.
    let mut client = match bounded("the crossed start resolves in time", start).await {
        Err(error) => {
            assert!(
                is_denial(&error),
                "{what} failed for an unexpected reason: {error}"
            );
            assert_eq!(
                accepted.load(Ordering::SeqCst),
                allowed,
                "{what}'s Server forwarded crossed traffic despite denying the start"
            );
            return;
        }
        Ok(client) => client,
    };
    // The denial surfaces here, typed, at the stream-open boundary.
    match bounded("the crossed connect resolves in time", client.connect()).await {
        Err(error) if is_denial(&error) => {}
        // The role may end on the denial before the open is answered; this
        // generic `Closed` is accepted ONLY because the exact per-target
        // accepted count below proves no crossed payload was forwarded.
        Err(SdkError::Closed) => {}
        Err(error) => panic!("{what} refused its stream for an unexpected reason: {error}"),
        Ok(mut stream) => {
            let exchange = async {
                stream.write_all(PAYLOAD).await?;
                stream.shutdown().await?;
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await?;
                Ok::<_, std::io::Error>(reply)
            };
            // An error or an empty end of stream both mean refusal; the
            // accepted counts below are the payload oracle.
            if let Ok(reply) = bounded("the crossed exchange completes in time", exchange).await {
                assert!(
                    reply.is_empty(),
                    "{what} delivered a crossed payload: {reply:?}"
                );
            }
        }
    }
    // Exact per-target witness: a removed allowlist check would forward the
    // crossed stream and add one accepted connection, failing here.
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        allowed,
        "{what}'s Server forwarded crossed traffic to its target"
    );
    // The role ends on the denial, typed `AccessDenied`; a generic `Closed`
    // would be indistinguishable from an ordinary stop and is NOT accepted.
    match bounded("the crossed role ends in time", client.wait()).await {
        Err(error) if is_denial(&error) => {}
        outcome => panic!("{what} ended without a typed AccessDenied: {outcome:?}"),
    }
}

pub(super) fn run_child(name: &str, marker: &str) {
    let executable = std::env::current_exe().expect("locate the test harness executable");
    let mut command = std::process::Command::new(executable);
    command
        .args(["--ignored", "--exact", name, "--nocapture"])
        .env(CHILD_ENV, marker)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    run_bounded_child(&mut command, name, CHILD_DEADLINE);
}

pub(super) fn marker(expected: &str) {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok(expected));
}

fn counters() -> (usize, usize, usize, usize, usize) {
    let supervisor = probe::SUPERVISOR_STARTS.load(Ordering::SeqCst);
    let host = probe::HOST_THREAD_STARTS.load(Ordering::SeqCst);
    let worker = probe::WORKER_THREAD_STARTS.load(Ordering::SeqCst);
    let role = probe::ROLE_THREAD_STARTS.load(Ordering::SeqCst);
    let runtime = probe::RUNTIME_STARTS.load(Ordering::SeqCst);
    (supervisor, host, worker, role, runtime)
}

/// A std-thread echo target, independent of any caller runtime; shared with
/// the sibling `tests` module (its moved run-only child).
pub(super) fn echo_target() -> SocketAddr {
    counted_echo_target().0
}

/// The same echo target with one receipt per ACCEPTED TCP connection.
fn counted_echo_target() -> (SocketAddr, Arc<AtomicUsize>) {
    let accepted = Arc::new(AtomicUsize::new(0));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the echo target binds");
    let address = listener.local_addr().expect("the echo target address");
    let counter = Arc::clone(&accepted);
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for socket in listener.incoming().flatten() {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut socket = socket;
            let mut request = Vec::new();
            let _ = socket.read_to_end(&mut request);
            let _ = socket.write_all(&request);
            let _ = socket.flush();
        }
    });
    (address, accepted)
}

/// A wildcards-free loopback bind address for a Server under test.
pub(super) fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback bind")
}

/// A bound-then-released loopback destination: a VALID nonzero port whose
/// listener is already closed, so a dial to it fails with the typed connect
/// error instead of refusing an invalid port-0 address up front.
pub(super) fn closed_port() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the probe listener binds");
    listener.local_addr().expect("the probe listener address")
}

/// A client's wire key, for per-server allowlists.
pub(super) fn peer_key(seed: u8) -> PeerKey {
    PeerKey::of(&Identity::from_seed([seed; 32]))
}

/// A forwarding Server bound to the shared loopback helper, allowlisting
/// only its paired Client's key (`seed + 1`, as `client_of` is seeded).
pub(super) fn server_of(target: SocketAddr, seed: u8) -> Server {
    Server::builder(Identity::from_seed([seed; 32]))
        .allow(AllowList::new([peer_key(seed.wrapping_add(1))]).expect("the allowlist builds"))
        .bind(loopback())
        .forward_to(target)
        .build()
        .expect("the Server builds")
}

pub(super) async fn client_of(server: &RunningServer, seed: u8) -> RunningClient {
    Client::builder(Identity::from_seed([seed; 32]), server.address())
        .server_address(server.local_addr().expect("the Server bound loopback"))
        .build()
        .expect("the Client builds")
        .start()
        .await
        .expect("the Client starts")
}

pub(super) async fn exchange(client: &RunningClient) -> Vec<u8> {
    let mut stream = bounded("connect resolves in time", client.connect())
        .await
        .expect("connect succeeds");
    stream
        .write_all(PAYLOAD)
        .await
        .expect("the payload is sent");
    stream.shutdown().await.expect("the write side closes");
    let mut reply = Vec::new();
    bounded("the echo arrives in time", stream.read_to_end(&mut reply))
        .await
        .expect("the echo reads");
    reply
}

/// A role that is ready at once and serves until it is stopped.
type WaiterBuild = Box<
    dyn FnOnce(Stop, Ready<()>) -> Pin<Box<dyn Future<Output = Result<(), SdkError>>>>
        + Send
        + 'static,
>;

pub(super) fn waiter_ready() -> WaiterBuild {
    Box::new(move |stop: Stop, mut ready: Ready<()>| {
        Box::pin(async move {
            // Synthetic roles end on the stop signal, never detached.
            let stop = stop.wait();
            ready.announce(Ok(()));
            stop.await;
            Ok(())
        })
    })
}

#[test]
fn a_started_round_starts_one_sdk_runtime() {
    run_child(SINGLE_RUNTIME_CHILD, "one-runtime");
}

/// A STARTED (via `start`) sink-free Server+Client round uses exactly one SDK
/// runtime (the generation's) and zero role threads or per-role executors;
/// the run-only path is the sibling `tests` module's own child.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn a_started_round_starts_one_sdk_runtime_child() {
    marker("one-runtime");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    let target = echo_target();
    let server = server_of(target, 0xD4).start().await.expect("starts");
    let client = client_of(&server, 0xD5).await;
    assert_eq!(exchange(&client).await, PAYLOAD);
    client.shutdown().await.expect("the Client stops");
    server.shutdown().await.expect("the Server stops");
    let (_, hosts, workers, roles, runtimes) = counters();
    assert_eq!(
        (hosts, roles, runtimes),
        (1, 0, 1),
        "exactly one SDK runtime, no per-role executors or threads"
    );
    assert!(workers >= 1, "the shared runtime runs at least one thread");
}

#[test]
fn infrastructure_failures_stay_typed() {
    run_child(INFRA_CHILD, "infra");
}

/// Injected host-spawn and runtime-build failures: a refused host spawn
/// reports its typed setup error with nothing installed; a refused runtime
/// build fails its admission with the factory gone, joins the host through
/// the supervisor, and the next role starts a fresh generation.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn infrastructure_failures_stay_typed_child() {
    marker("infra");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    probe::force_host_spawn_failures(1);
    let error = spawn("gen-infra-host", None, waiter_ready())
        .await
        .expect_err("the refused host spawn is reported");
    assert!(
        matches!(&error, SdkError::Setup(text) if text.contains("could not start the shared host")),
        "{error:?}"
    );
    // The supervisor thread notes its own start: wait for that receipt.
    bounded("the supervisor start is receipted", async {
        await_receipt(|| probe::SUPERVISOR_STARTS.load(Ordering::SeqCst) >= 1).await
    })
    .await;
    let (supervisors, hosts, _, _, runtimes) = counters();
    assert_eq!(
        (supervisors, hosts, runtimes),
        (1, 0, 0),
        "the supervisor started, no host, no runtime"
    );
    probe::force_runtime_build_failures(1);
    let error = spawn("gen-infra-runtime", None, waiter_ready())
        .await
        .expect_err("the refused runtime build is reported");
    // A host that died before running the job waits out the host join and
    // reports the typed factory failure, strictly `Setup` — never `Closed`.
    assert!(
        matches!(&error, SdkError::Setup(text) if text.contains("factory is gone")),
        "{error:?}"
    );
    // The typed Setup error carries a host join receipt: the supervisor
    // really joined the failed host (bounded receipt wait, not a sleep).
    bounded("the failed host's join receipt arrives", async {
        await_receipt(|| probe::ROLE_JOINS.load(Ordering::SeqCst) >= 1).await
    })
    .await;
    let (_, hosts, _, _, runtimes) = counters();
    assert_eq!(hosts, 1, "the failed generation's host started");
    assert_eq!(
        runtimes, 1,
        "one runtime ATTEMPT receipt (the build was refused)"
    );
    assert_eq!(
        probe::RUNTIME_FAILURES.load(Ordering::SeqCst),
        1,
        "the runtime build failure is receipted"
    );
    // The next role starts a fresh generation and joins cleanly.
    let mut recovered = spawn("gen-infra-recovery", None, waiter_ready())
        .await
        .expect("the next role starts");
    recovered.request_stop();
    bounded("the recovery role joins", recovered.wait())
        .await
        .expect("the recovery role ends");
}

#[test]
fn concurrent_first_starts_share_one_generation() {
    run_child(RACE_CHILD, "race");
}

/// Four concurrently polled first starts still start exactly one supervisor,
/// one host and one runtime, and every role is cleanly joined.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn concurrent_first_starts_child() {
    marker("race");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    let (a, b, c, d) = tokio::join!(
        spawn("gen-race-a", None, waiter_ready()),
        spawn("gen-race-b", None, waiter_ready()),
        spawn("gen-race-c", None, waiter_ready()),
        spawn("gen-race-d", None, waiter_ready()),
    );
    let mut running = Vec::new();
    for role in [a, b, c, d] {
        running.push(role.expect("the role starts"));
    }
    // The supervisor thread notes its own start asynchronously: wait for that receipt.
    bounded("the supervisor start is receipted", async {
        await_receipt(|| probe::SUPERVISOR_STARTS.load(Ordering::SeqCst) >= 1).await
    })
    .await;
    let (supervisors, hosts, _, roles, runtimes) = counters();
    assert_eq!(
        (supervisors, hosts, roles, runtimes),
        (1, 1, 0, 1),
        "one shared generation under a start race"
    );
    for role in running.iter_mut() {
        role.request_stop();
        bounded("the joined stop resolves", role.wait())
            .await
            .expect("the role ends cleanly");
    }
    // The worker thread notes its own start asynchronously: read it only after
    // the joined teardown, when the one worker has necessarily started.
    let (_, _, workers, _, _) = counters();
    assert_eq!(workers, 1, "one shared runtime worker thread");
}

#[test]
fn failures_and_panics_stay_contained() {
    run_child(FAILURES_CHILD, "failures");
}

/// A failed boot reports its error, a panic before ready reports `Closed`,
/// a panic after ready reports `RolePanicked`, and each failure drained its
/// generation so the next role starts fresh.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn failures_and_panics_child() {
    marker("failures");
    let error = spawn(
        "gen-fail-boot",
        None,
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Err(SdkError::Setup("the boot is refused")));
            Err(SdkError::Setup("the boot is refused"))
        },
    )
    .await
    .expect_err("the failed boot is reported");
    assert!(
        matches!(&error, SdkError::Setup(text) if text.contains("refused")),
        "{error:?}"
    );
    let outcome = spawn(
        "gen-fail-early-panic",
        None,
        move |_stop: Stop, _ready: Ready<()>| async move {
            panic!("the role panics before ready");
        },
    )
    .await;
    assert!(matches!(outcome, Err(SdkError::Closed)), "{outcome:?}");
    probe::arm_panic_after_outcome();
    let mut running = spawn(
        "gen-fail-late-panic",
        None,
        move |_stop: Stop, mut ready: Ready<()>| async move {
            ready.announce(Ok(()));
            Ok(())
        },
    )
    .await
    .expect("the role starts");
    let outcome = bounded("the joined wait resolves", running.wait()).await;
    assert!(
        matches!(outcome, Err(SdkError::RolePanicked)),
        "the post-outcome panic is typed: {outcome:?}"
    );
    assert_eq!(
        probe::POST_OUTCOME_PANICS.load(Ordering::SeqCst),
        1,
        "the panic hook ran"
    );
}
