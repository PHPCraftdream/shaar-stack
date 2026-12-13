//! MK-F3 acceptance: the one-generation shared role factory.
//!
//! Receipt-sensitive scenarios run in dedicated child processes so the
//! process-global probe counters and the pinned private layout stay
//! uncontaminated. No sleep is an oracle: every wait is bounded.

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
const INTERLEAVE_CHILD: &str = "startup::facade::runtime::generation_tests::failed_send_gate_serializes_concurrent_admission_child";

/// Bounded receipt wait: polls until it holds; the bound only guards a hang.
async fn await_receipt(check: impl Fn() -> bool) {
    while !check() {
        tokio::task::yield_now().await;
    }
}

/// A bounded watchdog around one future: the bound only guards a hang.
async fn bounded<T>(what: &'static str, future: impl Future<Output = T>) -> T {
    timeout(WAIT, future).await.expect(what)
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

fn waiter_ready() -> WaiterBuild {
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

/// The lifecycle roles' fixed names.
fn name_of(index: usize) -> &'static str {
    ["gen-lifecycle-a", "gen-lifecycle-b"][index]
}

/// The last lifecycle role: a synthetic waiter that additionally parks one
/// RAW blocking closure — test-only and INTENTIONALLY unwrapped, so it
/// carries no per-role activity lease — inside the shared runtime's blocking
/// pool, so the host teardown's runtime drop cannot finish until the gate
/// opens: a real hold, not a yield-count or a sleep.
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
            drop(job); // detached on purpose: raw app work is outside SDK ownership
            stop.await;
            Ok(())
        })
    })
}

#[test]
fn distinct_roles_exchange_and_stop_independently() {
    run_child(LOOPBACK_CHILD, "loopback");
}

/// TWO real Servers and TWO Clients in one generation, each Server on its OWN
/// bound loopback listener and allowlisting only its own Client's key: each
/// pair exchanges the exact payload, both client keys cross-dial the OPPOSITE
/// bound Server and are refused there, and stopping pair A leaves pair B
/// exchanging. Mutation oracle: removing either allowlist check fails the
/// crossed-refusal and per-target accepted-count assertions.
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn distinct_roles_loopback_child() {
    marker("loopback");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    // Each pair gets its OWN counted forwarding target, so the accepted
    // connection count is a deterministic per-Server payload witness.
    let (target_a, accepted_a) = counted_echo_target();
    let (target_b, accepted_b) = counted_echo_target();
    let pair = |server_seed: u8, client_seed: u8, target: SocketAddr| async move {
        let server = Server::builder(Identity::from_seed([server_seed; 32]))
            .allow(AllowList::new([peer_key(client_seed)]).expect("the allowlist builds"))
            .bind(loopback())
            .forward_to(target)
            .build()
            .expect("the Server builds");
        let server = bounded("the Server starts in time", server.start())
            .await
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
    let crossed_b = Client::builder(Identity::from_seed([0xE2; 32]), server_b.address())
        .server_address(server_b.local_addr().expect("pair B's bound listener"))
        .build()
        .expect("the crossed Client builds");
    crossed_start_is_refused(crossed_b.start(), "pair A key vs B Server", &accepted_b, 1).await;
    let crossed_a = Client::builder(Identity::from_seed([0xE4; 32]), server_a.address())
        .server_address(server_a.local_addr().expect("pair A's bound listener"))
        .build()
        .expect("the crossed Client builds");
    crossed_start_is_refused(crossed_a.start(), "pair B key vs A Server", &accepted_a, 1).await;
    // Deterministic payload witness: each Server forwarded exactly its own
    // pair's one exchange; the denied crossed clients delivered nothing.
    assert_eq!(
        accepted_a.load(Ordering::SeqCst),
        1,
        "pair A's target saw one exchange"
    );
    assert_eq!(
        accepted_b.load(Ordering::SeqCst),
        1,
        "pair B's target saw one exchange"
    );
    // Stopping pair A entirely leaves pair B still exchanging.
    client_a.shutdown().await.expect("A's Client stops cleanly");
    server_a.shutdown().await.expect("A's Server stops cleanly");
    assert_eq!(
        exchange(&client_b).await,
        PAYLOAD,
        "pair B still exchanges after A stopped"
    );
    client_b.shutdown().await.expect("B's Client stops cleanly");
    server_b.shutdown().await.expect("B's Server stops cleanly");
    // Final witness: pair A forwarded one exchange and nothing else; pair B
    // forwarded two (the pre-stop exchange and the post-stop one).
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
/// next role start a fresh generation (a second host, never a role OS thread).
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
    bounded(
        "the raw blocking closure entered in time",
        closure_entered_rx,
    )
    .await
    .expect("the entry receipt arrives");
    // Stop both old roles. Once BOTH raw join receipts resolved, the leases
    // dropped, so the generation is provably draining (host teardown pending)
    // and the restart's admission is issued deterministically in that window.
    // The hold is REAL, not a timing bet: B's raw blocking closure parks
    // inside the shared runtime's blocking pool until the gate opens.
    running[0].request_stop();
    running[1].request_stop();
    let mut join_receipts: Vec<_> = running
        .iter_mut()
        .map(|r| r.joining.take().expect("the join receipt is pending"))
        .collect();
    for receipt in join_receipts.drain(..) {
        let _ = bounded("the raw join receipt resolves in time", receipt).await;
    }
    assert!(
        probe::phases().contains(&"draining"),
        "both leases dropped: the generation is draining while the raw closure holds the teardown"
    );
    // The next role starts while the old generation drains: the admission
    // observes `draining` and waits the teardown out. Its POLLED receipt (a
    // probe hook inside the draining branch) arrives before the hold opens.
    // The admission future is a caller-thread fixture and `tokio::spawn`
    // would demand `Send`, so it is driven as a LOCAL task on this thread.
    let local = tokio::task::LocalSet::new();
    let restarted = local
        .run_until(async {
            let restart = tokio::task::spawn_local(spawn("gen-lifecycle-c", None, waiter_ready()));
            bounded(
                "the restart admission is polled while the old generation drains",
                async {
                    await_receipt(|| probe::ADMISSION_DRAIN_POLLS.load(Ordering::SeqCst) >= 1).await
                },
            )
            .await;
            // The deterministic teardown hold releases only now, after the
            // restart admission was PROVEN polled inside the draining window.
            let _ = gate_tx.send(());
            for role in running.iter_mut() {
                bounded("the joined stop resolves", role.wait())
                    .await
                    .expect("the old role ends");
            }
            assert!(
                probe::phases().contains(&"draining"),
                "the old generation drained between the roles: {:?}",
                probe::phases()
            );
            bounded("the restart admission resolves in time", restart)
                .await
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
    // The restarted role stops and joins; the synthetic future ends on stop.
    restarted.request_stop();
    bounded("the restarted role joins", restarted.wait())
        .await
        .expect("the restarted role ends");
    assert_eq!(
        probe::phases().last().copied(),
        Some("idle"),
        "the generation returned to idle: {:?}",
        probe::phases()
    );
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
    let (supervisors, hosts, workers, roles, runtimes) = counters();
    assert_eq!(
        (supervisors, hosts, roles, runtimes),
        (1, 1, 0, 1),
        "one shared generation under a start race"
    );
    assert_eq!(workers, 1, "the synthetic race uses no blocking slots");
    for role in running.iter_mut() {
        role.request_stop();
        bounded("the joined stop resolves", role.wait())
            .await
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

#[test]
fn failed_send_gate_serializes_concurrent_admission() {
    run_child(INTERLEAVE_CHILD, "interleave");
}

/// The failed-send / concurrent-admission interleaving, made deterministic: a
/// test gate parks the first admission AFTER its lock-released `Action::Send`
/// but BEFORE its `try_send`; the forced runtime failure then closes the host
/// receiver and parks the host at the exit gate; releasing the admission gate
/// proves the `try_send` itself returns `Closed` and sets `draining`; the
/// concurrent admission is PROVEN polled while draining, no host starts while
/// the exit gate holds, and releasing it lets the old teardown finish before
/// the blocked admission starts the next generation (alternating receipts).
#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn failed_send_gate_serializes_concurrent_admission_child() {
    marker("interleave");
    assert!(probe::pin_test_layout(1, 2), "the private layout is pinned");
    // Generation 1 drains cleanly: one host start, then its end.
    let mut first = spawn("gen-inter-a", None, waiter_ready())
        .await
        .expect("the first role starts");
    first.request_stop();
    bounded("the first role joins", first.wait())
        .await
        .expect("the first role ends cleanly");
    assert_eq!(
        probe::class_receipt("host"),
        (0, 1, 1),
        "the first host ended; peak one"
    );
    // Park the FIRST admission before its `try_send`, THEN force the runtime
    // failure: the host closes its receiver and parks at the exit gate while
    // the admission still holds its unsent, armed-reservation job.
    let send_gate = probe::arm_admission_send_gate();
    let gate = probe::arm_host_exit_gate();
    probe::force_runtime_build_failures(1);
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let failed = tokio::task::spawn_local(spawn("gen-inter-b", None, waiter_ready()));
            bounded("the failed host parked at the gate in time", async {
                await_receipt(|| probe::HOST_EXIT_GATE_ENTRIES.load(Ordering::SeqCst) >= 1).await
            })
            .await;
            assert_eq!(
                probe::class_receipt("host"),
                (1, 1, 2),
                "failed host live, peak one"
            );
            assert_eq!(
                probe::FAILED_SEND_DRAINS.load(Ordering::SeqCst),
                0,
                "no drain yet"
            );
            // Release the admission gate: its `try_send` runs against the
            // CLOSED receiver, returns `Closed`, and sets `draining`.
            drop(send_gate);
            bounded("the failed-send drain is receipted", async {
                await_receipt(|| probe::FAILED_SEND_DRAINS.load(Ordering::SeqCst) >= 1).await
            })
            .await;
            assert_eq!(
                probe::class_receipt("host").2,
                2,
                "no host starts while gated"
            );
            let blocked = tokio::task::spawn_local(spawn("gen-inter-c", None, waiter_ready()));
            bounded("the blocked admission polled during the drain", async {
                await_receipt(|| probe::ADMISSION_DRAIN_POLLS.load(Ordering::SeqCst) >= 1).await
            })
            .await;
            drop(gate);
            let error = bounded("the failed admission resolves in time", failed)
                .await
                .expect_err("the failed send is reported");
            assert!(
                matches!(&error, SdkError::Setup(text) if text.contains("factory is gone")),
                "{error:?}"
            );
            let mut next = bounded("the blocked admission resolves in time", blocked)
                .await
                .expect("the blocked admission starts the next generation");
            assert_eq!(
                probe::class_receipt("host"),
                (1, 1, 3),
                "one new host, no overlap"
            );
            next.request_stop();
            bounded("the next role joins", next.wait())
                .await
                .expect("the next role ends cleanly");
        })
        .await;
    // Alternating end/start receipts; the final generation returns to idle.
    assert_eq!(
        probe::host_events(),
        ["start", "end", "start", "end", "start", "end"]
    );
    assert_eq!(probe::phases().last().copied(), Some("idle"));
}
