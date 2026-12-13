//! MK-F3 acceptance: the one-generation shared role factory.
//!
//! Receipt-sensitive scenarios run in dedicated child processes so the
//! process-global probe counters and the pinned private layout stay
//! uncontaminated (same isolation as `tests::direct::reaping`). No sleep is
//! an oracle: every wait is a bounded watchdog around receipts and gates.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::{Ready, Running, Stop, spawn};
use crate::identity::{Identity, PeerKey};
use crate::network::NetworkError;
use crate::startup::facade::SdkError;
use crate::startup::facade::runtime::probe;
use crate::startup::facade::{AllowList, Client, RunningClient, RunningServer, Server};
use crate::startup::tests::child_support::run_bounded_child;

const WAIT: Duration = Duration::from_secs(30);
const CHILD_DEADLINE: Duration = Duration::from_secs(120);
const PAYLOAD: &[u8] = b"mk-f3-exact-loopback-payload";
pub(super) const CHILD_ENV: &str = "SHAAR_GENERATION_CHILD";

const LOOPBACK_CHILD: &str =
    "startup::facade::runtime::generation_tests::distinct_roles_loopback_child";
const LIFECYCLE_CHILD: &str =
    "startup::facade::runtime::generation_tests::lifecycle_restart_never_overlaps_child";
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

/// Bounded receipt wait: polls a receipt closure until it holds; the caller
/// wraps it in a timeout, so the bound only guards a hang, never timing.
async fn await_receipt(check: impl Fn() -> bool) {
    while !check() {
        tokio::task::yield_now().await;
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
    (
        probe::SUPERVISOR_STARTS.load(Ordering::SeqCst),
        probe::HOST_THREAD_STARTS.load(Ordering::SeqCst),
        probe::WORKER_THREAD_STARTS.load(Ordering::SeqCst),
        probe::ROLE_THREAD_STARTS.load(Ordering::SeqCst),
        probe::RUNTIME_STARTS.load(Ordering::SeqCst),
    )
}

/// A std-thread echo target: independent of any caller runtime, so it
/// survives caller-runtime destruction in the caller-independence test.
/// Shared with the sibling `tests` module (its moved run-only child).
pub(super) fn echo_target() -> SocketAddr {
    counted_echo_target().0
}

/// The same echo target with one receipt per ACCEPTED TCP connection, so a
/// test can assert an exact forward count per Server (a crossed connection
/// that never gets admitted must never reach the target).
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

/// A client's wire key, for per-server allowlists.
pub(super) fn peer_key(seed: u8) -> PeerKey {
    PeerKey::of(&Identity::from_seed([seed; 32]))
}

/// A forwarding Server bound to the shared loopback helper.
pub(super) fn server_of(target: SocketAddr, seed: u8) -> Server {
    Server::builder(Identity::from_seed([seed; 32]))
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
    let mut stream = timeout(WAIT, client.connect())
        .await
        .expect("connect resolves in time")
        .expect("connect succeeds");
    stream
        .write_all(PAYLOAD)
        .await
        .expect("the payload is sent");
    stream.shutdown().await.expect("the write side closes");
    let mut reply = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut reply))
        .await
        .expect("the echo arrives in time")
        .expect("the echo reads");
    reply
}

/// A role that is ready at once and serves until it is stopped.
type WaiterBuild = Box<
    dyn FnOnce(Stop, Ready<()>) -> Pin<Box<dyn Future<Output = Result<(), SdkError>>>>
        + Send
        + 'static,
>;

fn waiter_ready() -> WaiterBuild {
    Box::new(move |stop: Stop, mut ready: Ready<()>| {
        Box::pin(async move {
            // Synthetic roles obey the stop contract: the stop receipt is
            // taken first, and the role ends on the stop signal — never on a
            // detached `pending` that a host drop would have to cancel.
            let stop = stop.wait();
            ready.announce(Ok(()));
            stop.await;
            Ok(())
        })
    })
}

/// The lifecycle roles' fixed names.
fn name_of(index: usize) -> &'static str {
    ["gen-lifecycle-a", "gen-lifecycle-b"][index]
}

/// The last lifecycle role: a synthetic waiter that additionally parks one
/// RAW blocking closure — test-only and INTENTIONALLY unwrapped, so it
/// carries no per-role activity lease and holds no role lease — inside the
/// shared runtime's blocking pool. The host teardown's runtime drop joins
/// that closure, so the drain phase demonstrably lasts until the test's
/// gate opens: a real hold, not a yield-count or a sleep.
fn gated_teardown_hold(
    gate: std::sync::mpsc::Receiver<()>,
    entered: oneshot::Sender<()>,
) -> WaiterBuild {
    Box::new(move |stop: Stop, mut ready: Ready<()>| {
        Box::pin(async move {
            let stop = stop.wait();
            ready.announce(Ok(()));
            let job = tokio::task::spawn_blocking(move || {
                let _ = entered.send(());
                let _ = gate.recv();
            });
            // Detached on purpose: raw app work is outside SDK ownership.
            drop(job);
            stop.await;
            Ok(())
        })
    })
}

#[test]
fn distinct_roles_exchange_and_stop_independently() {
    run_child(LOOPBACK_CHILD, "loopback");
}

/// TWO real Servers and TWO Clients in one generation, each Server on its
/// OWN bound loopback listener and allowlisting only its own Client's key:
/// each pair exchanges the exact payload, both client keys cross-dial the
/// OPPOSITE bound Server and are refused there, and stopping pair A leaves
/// pair B exchanging.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn distinct_roles_loopback_child() {
    marker("loopback");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    // Each pair gets its OWN counted forwarding target, so the accepted
    // connection count is a deterministic per-Server payload witness.
    let (target_a, accepted_a) = counted_echo_target();
    let (target_b, accepted_b) = counted_echo_target();
    // Each pair: a real Server bound to its own loopback listener (never a
    // wildcard), admitting only its own Client's key, and a real Client
    // dialing that Server's BOUND address.
    let pair = |server_seed: u8, client_seed: u8, target: SocketAddr| {
        async move {
            let server = timeout(
                WAIT,
                Server::builder(Identity::from_seed([server_seed; 32]))
                    .allow(AllowList::new([peer_key(client_seed)]).expect("the allowlist builds"))
                    .bind(loopback())
                    .forward_to(target)
                    .build()
                    .expect("the Server builds")
                    .start(),
            )
            .await
            .expect("the Server starts in time")
            .expect("the Server starts");
            let bound = server.local_addr().expect("the Server bound loopback");
            assert_ne!(bound.port(), 0, "the Server bound a real listener");
            let client = Client::builder(Identity::from_seed([client_seed; 32]), server.address())
                .server_address(bound)
                .build()
                .expect("the Client builds")
                .start()
                .await
                .expect("the Client starts");
            (server, client)
        }
    };
    let (server_a, client_a) = pair(0xE1, 0xE2, target_a).await;
    let (server_b, client_b) = pair(0xE3, 0xE4, target_b).await;
    assert_eq!(
        exchange(&client_a).await,
        PAYLOAD,
        "pair A exchanges exactly"
    );
    assert_eq!(
        exchange(&client_b).await,
        PAYLOAD,
        "pair B exchanges exactly"
    );
    // Before any crossed attempt: each target saw exactly its own pair's one
    // accepted exchange, so a crossed connection cannot be blamed later.
    assert_eq!(accepted_a.load(Ordering::SeqCst), 1, "pair A pre-cross");
    assert_eq!(accepted_b.load(Ordering::SeqCst), 1, "pair B pre-cross");
    // Crossed client: these Clients use the DIRECT shape, whose `start` dials
    // its Server (see `client::direct`). The allowlist is enforced on the
    // SERVER side of that dial once the connection is established, the `dial`
    // helper (`client::dial`) treats `AccessDenied` as final, and `Client::start`
    // surfaces it as `SdkError::Network(NetworkError::AccessDenied)` before the
    // role is up — exactly the typed refusal asserted on the same receipt in
    // `startup/facade/tests/direct/exchange.rs`. There is no later-connect
    // shape: the assertion is the exact variant at `Client::start`.
    for (started, what) in [
        (
            Client::builder(Identity::from_seed([0xE2; 32]), server_b.address())
                .server_address(server_b.local_addr().expect("pair B's bound listener"))
                .build()
                .expect("the crossed Client builds")
                .start()
                .await,
            "pair A's key against pair B's Server",
        ),
        (
            Client::builder(Identity::from_seed([0xE4; 32]), server_a.address())
                .server_address(server_a.local_addr().expect("pair A's bound listener"))
                .build()
                .expect("the crossed Client builds")
                .start()
                .await,
            "pair B's key against pair A's Server",
        ),
    ] {
        assert!(
            matches!(started, Err(SdkError::Network(NetworkError::AccessDenied))),
            "{what} is refused at Client start with the typed access denial: {started:?}"
        );
    }
    // Deterministic payload witness: each Server forwarded exactly its own
    // pair's one exchange; the refused crossed starts delivered nothing.
    assert_eq!(
        accepted_a.load(Ordering::SeqCst),
        1,
        "pair A's target saw exactly pair A's exchange"
    );
    assert_eq!(
        accepted_b.load(Ordering::SeqCst),
        1,
        "pair B's target saw exactly pair B's exchange"
    );
    // Stopping pair A entirely leaves pair B still exchanging.
    client_a.shutdown().await.expect("A's Client stops cleanly");
    server_a.shutdown().await.expect("A's Server stops cleanly");
    assert_eq!(
        exchange(&client_b).await,
        PAYLOAD,
        "pair B still exchanges after pair A stopped"
    );
    client_b.shutdown().await.expect("B's Client stops cleanly");
    server_b.shutdown().await.expect("B's Server stops cleanly");
    // Final witness: pair A forwarded its one exchange and nothing else; pair
    // B forwarded its two (the pre-stop exchange and the post-stop one).
    assert_eq!(accepted_a.load(Ordering::SeqCst), 1);
    assert_eq!(accepted_b.load(Ordering::SeqCst), 2);
}

#[test]
fn lifecycle_restart_never_overlaps() {
    run_child(LIFECYCLE_CHILD, "lifecycle");
}

/// The lifecycle receipts run idle -> starting -> running with no draining
/// while any role is live; the restart starts the next role WHILE the old
/// generation drains — the admission waits the drain out, the drain-trigger
/// role's acknowledgement follows the host teardown, and only then does the
/// next role start a fresh generation (a second host, never a role OS
/// thread). Synthetic futures obey the stop signal.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn lifecycle_restart_never_overlaps_child() {
    marker("lifecycle");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    let mut running = Vec::<Running<()>>::new();
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let (closure_entered_tx, closure_entered_rx) = oneshot::channel::<()>();
    running.push(
        spawn(name_of(0), None, waiter_ready())
            .await
            .expect("the role starts"),
    );
    // The second (last-ending) role holds the gated raw blocking closure
    // that parks the HOST teardown while the restart admission runs.
    running.push(
        spawn(
            name_of(1),
            None,
            gated_teardown_hold(gate_rx, closure_entered_tx),
        )
        .await
        .expect("the role starts"),
    );
    let phases = probe::phases();
    let first_running = phases
        .iter()
        .position(|phase| *phase == "running")
        .expect("the generation reached running");
    assert!(
        !phases[..first_running].contains(&"draining"),
        "nothing drained while roles were live: {phases:?}"
    );
    let (_, hosts_before, _, _, _) = counters();
    // The teardown hold is armed only once the raw closure really entered
    // its blocking slot: an entry receipt, not a sleep.
    timeout(WAIT, closure_entered_rx)
        .await
        .expect("the raw blocking closure entered in time")
        .expect("the entry receipt arrives");
    // Stop both old roles. Each role's raw join receipt resolves exactly
    // when its lease dropped — so once BOTH resolved, the generation is
    // provably draining (both roles ended, host teardown pending) and the
    // restart's admission is issued deterministically in that window, never
    // overlapping the drain and never polling for it. The hold is REAL, not
    // a timing bet: B's raw (test-only, intentionally unwrapped) blocking
    // closure still parks inside the shared runtime's blocking pool, so the
    // host teardown's runtime drop cannot finish until the gate opens.
    running[0].request_stop();
    running[1].request_stop();
    let mut join_receipts: Vec<_> = running
        .iter_mut()
        .map(|role| role.joining.take().expect("the join receipt is pending"))
        .collect();
    for receipt in join_receipts.drain(..) {
        let _ = timeout(WAIT, receipt)
            .await
            .expect("the raw join receipt resolves in time");
    }
    assert!(
        probe::phases().contains(&"draining"),
        "both leases dropped: the generation is draining while the raw closure holds the teardown"
    );
    // The next role starts while the old generation drains: the admission
    // observes `draining` and waits the teardown out. The admission's POLLED
    // receipt (a probe hook inside the draining branch of the admission)
    // arrives before the hold opens — a receipt, not a delay. The admission
    // future is a caller-thread fixture and `tokio::spawn` would demand
    // `Send` from it, so it is driven as a LOCAL task on this thread.
    let local = tokio::task::LocalSet::new();
    let restarted = local
        .run_until(async {
            let restart =
                tokio::task::spawn_local(spawn("gen-lifecycle-c", None, waiter_ready()));
            timeout(
                WAIT,
                await_receipt(|| probe::ADMISSION_DRAIN_POLLS.load(Ordering::SeqCst) >= 1),
            )
            .await
            .expect("the restart admission is polled while the old generation drains");
            // The deterministic teardown hold releases only now, after the
            // restart admission was PROVEN to have been polled inside the
            // draining window.
            let _ = gate_tx.send(());
            for role in running.iter_mut() {
                timeout(WAIT, role.wait())
                    .await
                    .expect("the joined stop resolves")
                    .expect("the old role ends cleanly");
            }
            let phases = probe::phases();
            assert!(
                phases.contains(&"draining"),
                "the old generation drained between the roles: {phases:?}"
            );
            timeout(WAIT, restart)
                .await
                .expect("the restart admission resolves in time")
                .expect("the restarted role starts after the drain")
        })
        .await;
    let mut restarted = restarted.expect("the restarted role starts after the drain");
    // A restart runs on a fresh generation: a second host thread, after the
    // first generation fully drained, and never a role OS thread. The
    // runtime-thread starts only grow: task workers and blocking-pool
    // threads share one class, so the receipt is a floor, not a fixed count.
    let (_, hosts_after, workers_after, roles, _) = counters();
    assert_eq!(hosts_after, hosts_before + 1, "a fresh generation host");
    assert!(workers_after >= 1, "the fresh generation runs a worker");
    assert_eq!(roles, 0, "roles never own OS threads");
    // The restarted role stops and joins; the synthetic future ends on its
    // stop signal.
    restarted.request_stop();
    timeout(WAIT, restarted.wait())
        .await
        .expect("the restarted role joins")
        .expect("the restarted role ends cleanly");
    let phases = probe::phases();
    assert_eq!(
        phases.last().copied(),
        Some("idle"),
        "the generation returned to idle: {phases:?}"
    );
}

#[test]
fn a_started_round_starts_one_sdk_runtime() {
    run_child(SINGLE_RUNTIME_CHILD, "one-runtime");
}

/// A STARTED (via `start`) sink-free Server+Client round uses exactly one
/// SDK runtime (the generation's) and zero role threads or per-role
/// executors. This is the started-path receipt; the run-only path is the
/// separate `sink_free_run_starts_nothing` child in the sibling `tests`
/// module.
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
    // The bounded send cannot race the host's exit into a `Closed` boot
    // report: a host that died before running the job waits out the host
    // join and reports the typed factory failure, strictly `Setup`.
    assert!(
        matches!(&error, SdkError::Setup(text) if text.contains("factory is gone")),
        "{error:?}"
    );
    // The typed Setup error carries a host join receipt: the supervisor
    // really joined the failed host (bounded receipt wait, not a sleep).
    timeout(
        WAIT,
        await_receipt(|| probe::ROLE_JOINS.load(Ordering::SeqCst) >= 1),
    )
    .await
    .expect("the failed host's join receipt arrives");
    let (_, hosts, _, _, runtimes) = counters();
    assert_eq!(hosts, 1, "the failed generation's host started");
    assert_eq!(
        runtimes, 1,
        "one runtime construction ATTEMPT receipt (the build was refused)"
    );
    assert_eq!(
        probe::RUNTIME_FAILURES.load(Ordering::SeqCst),
        1,
        "the runtime build failure is receipted"
    );
    // The next role starts a fresh generation and joins cleanly.
    let mut recovered = spawn("gen-infra-recovery", None, waiter_ready())
        .await
        .expect("the next role starts after the failures");
    recovered.request_stop();
    timeout(WAIT, recovered.wait())
        .await
        .expect("the recovery role joins")
        .expect("the recovery role ends cleanly");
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
    let (supervisors, hosts, workers, roles, runtimes) = counters();
    assert_eq!(
        (supervisors, hosts, roles, runtimes),
        (1, 1, 0, 1),
        "one shared generation under a start race"
    );
    assert_eq!(workers, 1, "the synthetic race uses no blocking slots");
    for role in running.iter_mut() {
        role.request_stop();
    }
    for role in running.iter_mut() {
        timeout(WAIT, role.wait())
            .await
            .expect("the joined stop resolves")
            .expect("the role ends cleanly");
    }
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
    let outcome = timeout(WAIT, running.wait())
        .await
        .expect("the joined wait resolves");
    assert!(
        matches!(outcome, Err(SdkError::RolePanicked)),
        "the post-outcome panic is typed: {outcome:?}"
    );
    assert_eq!(
        probe::POST_OUTCOME_PANICS.load(Ordering::SeqCst),
        1,
        "the post-outcome panic hook ran"
    );
}
