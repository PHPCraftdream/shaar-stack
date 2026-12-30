//! Process-wide key-lease integration: one live Server per identity key,
//! refusal before any bind or Ygg claim, and release at the role tail,
//! on failed, dropped and panicked starts.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::config::{Fallback, PublishAddress};
use crate::identity::{Identity, PeerKey};
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::network::ForwardError;
use crate::startup::facade::tests::composed::local_transit_listener_seed;
use crate::startup::facade::tests::direct::{WAIT, exchange, loopback, pong_handler};
use crate::startup::facade::{
    AddressError, AllowList, Client, Network, NetworkSpec, Peer, ProgramBudget, RunningClient,
    RunningServer, SdkError, Server, ServerBuilder, ServiceStream,
};
use crate::startup::{StartupError, YggStartFailure};
use crate::{ServerControl, ServingState};

fn lease_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l5Rg");
    seed[4] = tag;
    seed
}

fn lease_identity(tag: u8) -> Identity {
    Identity::from_seed(lease_seed(tag))
}

fn lease_key(tag: u8) -> PeerKey {
    PeerKey::of(&lease_identity(tag))
}

/// The named real-time no-PUT quiet window the neighbouring tests already use.
const QUIET: Duration = Duration::from_millis(500);
const CHILD_ENV: &str = "SHAAR_LEASE_CHILD";
const CHILD_DEADLINE: Duration = Duration::from_secs(90);
const PANIC_CHILD: &str =
    "startup::facade::server::flex::tests::live_keys::lease::panicked_role_releases_lease_child";

fn direct_builder(tag: u8, allowed: &[PeerKey]) -> ServerBuilder {
    let allow = if allowed.is_empty() {
        AllowList::default()
    } else {
        AllowList::new(allowed.iter().copied()).expect("the allowlist builds")
    };
    Server::builder(lease_identity(tag))
        .allow(allow)
        .bind(loopback())
}

fn pong_builder(tag: u8, allowed: &[PeerKey]) -> ServerBuilder {
    direct_builder(tag, allowed).handler(pong_handler(Arc::new(AtomicUsize::new(0))))
}

async fn start_direct(builder: ServerBuilder) -> RunningServer {
    timeout(WAIT, builder.build().expect("the Server builds").start())
        .await
        .expect("the Server starts in time")
        .expect("the Server starts")
}

async fn start_pong(tag: u8, allowed: &[PeerKey]) -> RunningServer {
    start_direct(pong_builder(tag, allowed)).await
}

async fn start_client(identity: Identity, server: &RunningServer) -> RunningClient {
    timeout(
        WAIT,
        Client::builder(identity, server.key())
            .server_address(server.local_addr().expect("the bound address"))
            .build()
            .expect("the Client builds")
            .start(),
    )
    .await
    .expect("the Client starts in time")
    .expect("the Client starts")
}

fn poll_start_once(server: Server) -> Poll<Result<RunningServer, SdkError>> {
    let mut start = Box::pin(server.start());
    start.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

fn key_in_use(builder: ServerBuilder) -> bool {
    matches!(
        poll_start_once(builder.build().expect("the Server builds")),
        Poll::Ready(Err(SdkError::Address(AddressError::KeyInUse)))
    )
}

fn assert_key_in_use(builder: ServerBuilder) {
    assert!(
        key_in_use(builder),
        "the same-key start must be refused with KeyInUse on the first poll"
    );
}

fn composed_builder(
    server_tag: u8,
    allowed: &[PeerKey],
    bootstrap: std::net::SocketAddrV4,
    transit_port: u16,
    calls: Arc<AtomicUsize>,
) -> ServerBuilder {
    let allow = if allowed.is_empty() {
        AllowList::default()
    } else {
        AllowList::new(allowed.iter().copied()).expect("the allowlist builds")
    };
    // A composed Server config rejects a top-level `bind`, so none is set.
    Server::builder(lease_identity(server_tag))
        .allow(allow)
        .handler(pong_handler(calls))
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
            ygg_listen: None,
            ygg_listen_keys: None,
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
            relay: None,
        }))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
}

async fn shutdown_server(server: RunningServer) {
    timeout(WAIT, server.shutdown())
        .await
        .expect("the Server shuts down in time")
        .expect("the Server shuts down cleanly");
}

async fn shutdown_client(client: RunningClient) {
    timeout(WAIT, client.shutdown())
        .await
        .expect("the Client shuts down in time")
        .expect("the Client shuts down cleanly");
}

fn run_child(name: &str, marker: &str) {
    let executable = std::env::current_exe().expect("the test harness executable");
    let mut command = Command::new(executable);
    command
        .args(["--ignored", "--exact", name, "--nocapture"])
        .env(CHILD_ENV, marker)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::startup::tests::child_support::run_bounded_child(&mut command, name, CHILD_DEADLINE);
}

#[tokio::test]
async fn second_direct_server_same_key_is_refused_before_bind() {
    let server = start_pong(0x01, &[lease_key(0x02)]).await;
    let taken = UdpSocket::bind(loopback())
        .await
        .expect("the taken port binds");
    assert_key_in_use(
        pong_builder(0x01, &[lease_key(0x02)]).bind(taken.local_addr().expect("the taken port")),
    );
    drop(taken);
    let client = start_client(lease_identity(0x02), &server).await;
    assert_eq!(
        exchange(&client, b"ping").await,
        format!("pong:ping:{}", lease_key(0x02)).into_bytes()
    );
    shutdown_client(client).await;
    shutdown_server(server).await;
}

#[tokio::test]
async fn refused_second_start_leaves_first_server_and_budget_untouched() {
    let budget = ProgramBudget::isolated(NonZeroU32::new(1)).expect("the isolated budget builds");
    let (ready_tx, mut ready_rx) = tokio::sync::mpsc::channel(1);
    let (done_tx, mut done_rx) = tokio::sync::mpsc::channel(1);
    let first = Arc::new(AtomicBool::new(false));
    let server = start_direct(
        direct_builder(0x10, &[lease_key(0x11)])
            .handler(move |peer, mut stream: ServiceStream| {
                let first = Arc::clone(&first);
                let ready = ready_tx.clone();
                let done = done_tx.clone();
                async move {
                    if !first.swap(true, Ordering::SeqCst) {
                        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
                        ready
                            .send(release_tx)
                            .await
                            .expect("the test awaits readiness");
                        release_rx.await.expect("the test releases the held stream");
                        let _ = stream.write_all(b"first").await;
                        let _ = stream.shutdown().await;
                    } else {
                        let mut request = Vec::new();
                        let _ = stream.read_to_end(&mut request).await;
                        let mut reply = b"pong:".to_vec();
                        reply.extend(request);
                        reply.extend(format!(":{peer}").into_bytes());
                        let _ = stream.write_all(&reply).await;
                        let _ = stream.shutdown().await;
                    }
                    drop(stream);
                    done.send(())
                        .await
                        .expect("the test awaits the handler drop");
                }
            })
            .budget(budget.clone(), 1),
    )
    .await;
    let client = start_client(lease_identity(0x11), &server).await;
    let mut held = timeout(WAIT, client.connect())
        .await
        .expect("the open resolves")
        .expect("the held stream is admitted");
    let release_tx = timeout(WAIT, ready_rx.recv())
        .await
        .expect("readiness arrives in time")
        .expect("the handler signals readiness");
    held.write_all(b"go")
        .await
        .expect("the held stream is written");
    held.shutdown().await.expect("the held stream is shut down");
    assert_key_in_use(
        direct_builder(0x10, &[lease_key(0x11)])
            .handler(pong_handler(Arc::new(AtomicUsize::new(0))))
            .budget(budget.clone(), 1),
    );
    match timeout(WAIT, client.connect()).await {
        Ok(Err(SdkError::Forward(ForwardError::LimitReached))) => {}
        Ok(Ok(_)) => panic!("the one-stream budget must still refuse a second stream"),
        Ok(Err(other)) => panic!("unexpected connect failure: {other:?}"),
        Err(_) => panic!("the refused connect does not resolve in time"),
    }
    release_tx
        .send(())
        .expect("the handler waits for the release");
    drop(held);
    timeout(WAIT, done_rx.recv())
        .await
        .expect("done arrives in time")
        .expect("the handler confirms its drop");
    assert_eq!(
        exchange(&client, b"after").await,
        format!("pong:after:{}", lease_key(0x11)).into_bytes()
    );
    shutdown_client(client).await;
    shutdown_server(server).await;
}

#[tokio::test]
async fn one_per_key_spans_shapes() {
    // Part 1: a live direct Server key refuses a composed Server start.
    let direct = start_pong(0x20, &[lease_key(0x21)]).await;
    let mut bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(addr) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    assert_key_in_use(composed_builder(
        0x20,
        &[lease_key(0x21)],
        addr,
        1,
        Arc::new(AtomicUsize::new(0)),
    ));
    bootstrap.assert_no_put_for(QUIET).await;
    let client = start_client(lease_identity(0x21), &direct).await;
    assert_eq!(
        exchange(&client, b"ping").await,
        format!("pong:ping:{}", lease_key(0x21)).into_bytes()
    );
    shutdown_client(client).await;
    shutdown_server(direct).await;
    // Part 2: a live composed Server key refuses a direct Server bind.
    let bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(addr) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(lease_seed(0x24)).await;
    let composed = start_direct(composed_builder(
        0x22,
        &[lease_key(0x23)],
        addr,
        transit_port,
        Arc::new(AtomicUsize::new(0)),
    ))
    .await;
    let taken = UdpSocket::bind(loopback())
        .await
        .expect("the taken port binds");
    assert_key_in_use(
        pong_builder(0x22, &[lease_key(0x23)]).bind(taken.local_addr().expect("the taken port")),
    );
    drop(taken);
    shutdown_server(composed).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn second_composed_same_key_is_refused_by_the_lease_not_ygg() {
    let bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(addr) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener_seed(lease_seed(0x32)).await;
    let server = start_direct(composed_builder(
        0x30,
        &[lease_key(0x31)],
        addr,
        transit_port,
        Arc::new(AtomicUsize::new(0)),
    ))
    .await;
    // The lease refuses before any Ygg dial, so this is not a Ygg failure.
    assert_key_in_use(composed_builder(
        0x30,
        &[lease_key(0x31)],
        addr,
        transit_port,
        Arc::new(AtomicUsize::new(0)),
    ));
    shutdown_server(server).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}

/// Lives in a held handler: a stop aborts and joins the handlers before the role
/// ends, so this drop runs while the Server is stopping and before its lease goes.
struct StopProbe {
    control: ServerControl,
    seen: Option<tokio::sync::oneshot::Sender<(ServingState, bool)>>,
}

impl Drop for StopProbe {
    fn drop(&mut self) {
        let refused = key_in_use(pong_builder(0x40, &[lease_key(0x41)]));
        if let Some(seen) = self.seen.take() {
            let _ = seen.send((self.control.state(), refused));
        }
    }
}

#[tokio::test]
async fn lease_is_held_while_stopping_and_free_after_wait() {
    let (ready_tx, mut ready_rx) = tokio::sync::mpsc::channel(1);
    let control = Arc::new(OnceLock::<ServerControl>::new());
    let handler_control = Arc::clone(&control);
    let mut server = start_direct(direct_builder(0x40, &[lease_key(0x41)]).handler(
        move |_peer, stream: ServiceStream| {
            let ready = ready_tx.clone();
            let control = handler_control
                .get()
                .expect("the control is set before the client connects")
                .clone();
            async move {
                let _stream = stream;
                let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
                let _probe = StopProbe {
                    control,
                    seen: Some(seen_tx),
                };
                ready
                    .send(seen_rx)
                    .await
                    .expect("the test awaits readiness");
                std::future::pending::<()>().await;
            }
        },
    ))
    .await;
    assert!(control.set(server.control()).is_ok(), "the control is new");
    let client = start_client(lease_identity(0x41), &server).await;
    let held = timeout(WAIT, client.connect())
        .await
        .expect("the open resolves")
        .expect("the held stream is admitted");
    let seen = timeout(WAIT, ready_rx.recv())
        .await
        .expect("readiness arrives in time")
        .expect("the handler signals readiness");
    server.request_stop();
    let (state, refused) = timeout(WAIT, seen)
        .await
        .expect("the stop drops the handler in time")
        .expect("the probe reports");
    assert_eq!(state, ServingState::Stopping);
    assert!(refused, "a stopping Server still holds its key");
    timeout(WAIT, server.wait())
        .await
        .expect("the wait resolves in time")
        .expect("the wait is clean");
    let restarted = start_pong(0x40, &[lease_key(0x41)]).await;
    drop(held);
    // The Server is already stopped, so the client's shutdown outcome is not
    // guaranteed clean; it is still bounded and awaited.
    let _ = timeout(WAIT, client.shutdown()).await;
    shutdown_server(restarted).await;
}

#[tokio::test]
async fn failed_start_releases_lease() {
    let bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(addr) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (blocked, blocked_port) = local_transit_listener_seed(lease_seed(0x50)).await;
    let server = composed_builder(
        0x50,
        &[lease_key(0x51)],
        addr,
        blocked_port,
        Arc::new(AtomicUsize::new(0)),
    );
    let failure = timeout(WAIT, server.build().expect("the Server builds").start())
        .await
        .expect("the failed start resolves in time");
    assert!(
        matches!(
            &failure,
            Err(SdkError::Startup(StartupError::Ygg(
                YggStartFailure::KeyInUse
            )))
        ),
        "the blocked transit owns the Ygg key, so the start must fail with Ygg KeyInUse"
    );
    timeout(WAIT, blocked.close())
        .await
        .expect("the blocked transit closes in time")
        .expect("the blocked transit closes");
    let (fresh, fresh_port) = local_transit_listener_seed(lease_seed(0x52)).await;
    let restarted = timeout(WAIT, async {
        let mut attempts = 0;
        loop {
            attempts += 1;
            assert!(
                attempts < 5_000,
                "the same-key composed start retries too long"
            );
            let candidate = composed_builder(
                0x50,
                &[lease_key(0x51)],
                addr,
                fresh_port,
                Arc::new(AtomicUsize::new(0)),
            );
            match candidate
                .build()
                .expect("the candidate builds")
                .start()
                .await
            {
                Ok(server) => break server,
                Err(SdkError::Address(AddressError::KeyInUse)) => {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(other) => panic!("unexpected start failure: {other:?}"),
            }
        }
    })
    .await
    .expect("the lease is released after the failed start");
    shutdown_server(restarted).await;
    timeout(WAIT, fresh.close())
        .await
        .expect("the fresh transit closes in time")
        .expect("the fresh transit closes");
    drop(bootstrap);
}

#[tokio::test]
async fn dropped_start_future_releases_lease() {
    // Poll once and drop the start future: the poll outcome itself is not
    // asserted (a fast free-key start may answer Ready on the first poll);
    // the lease is released only at the old role tail, so the retry below
    // cannot overlap a live core.
    let polled = poll_start_once(pong_builder(0x60, &[]).build().expect("the Server builds"));
    drop(polled);
    let restarted = timeout(WAIT, async {
        let mut attempts = 0;
        loop {
            attempts += 1;
            assert!(
                attempts < 5_000,
                "the release after the dropped start future is too slow"
            );
            let candidate = pong_builder(0x60, &[])
                .build()
                .expect("the candidate builds");
            match candidate.start().await {
                Ok(server) => break server,
                Err(SdkError::Address(AddressError::KeyInUse)) => {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(other) => panic!("unexpected start failure: {other:?}"),
            }
        }
    })
    .await
    .expect("the lease is released after the dropped start future");
    shutdown_server(restarted).await;
}

#[tokio::test]
async fn dropped_handle_releases_lease() {
    let server = start_pong(0x70, &[]).await;
    let control = server.control();
    let mut status = control.status();
    drop(server);
    let restarted = timeout(WAIT, async {
        let mut attempts = 0;
        loop {
            attempts += 1;
            assert!(
                attempts < 5_000,
                "the release after the dropped handle is too slow"
            );
            if *status.borrow_and_update() == ServingState::Stopped {
                let candidate = pong_builder(0x70, &[])
                    .build()
                    .expect("the candidate builds");
                match candidate.start().await {
                    Ok(server) => {
                        assert_eq!(*status.borrow(), ServingState::Stopped);
                        break server;
                    }
                    Err(SdkError::Address(AddressError::KeyInUse)) => {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Err(other) => panic!("unexpected start failure: {other:?}"),
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the lease is released after the dropped handle");
    shutdown_server(restarted).await;
}

#[test]
fn panicked_role_releases_lease() {
    run_child(PANIC_CHILD, "panic-lease");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn panicked_role_releases_lease_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("panic-lease"));
    crate::startup::facade::runtime::probe::arm_panic_after_outcome();
    let mut running = start_pong(0x80, &[]).await;
    running.request_stop();
    match timeout(WAIT, running.wait()).await {
        Ok(Err(SdkError::RolePanicked)) => {}
        Ok(Ok(())) => panic!("the role must panic after its reported outcome"),
        Ok(Err(other)) => panic!("unexpected wait failure: {other:?}"),
        Err(_) => panic!("the panicked wait does not resolve in time"),
    }
    let restarted = start_pong(0x80, &[]).await;
    shutdown_server(restarted).await;
}

#[tokio::test]
async fn restart_after_wait_succeeds_twenty_times_without_sleep() {
    for _ in 0..20 {
        let mut running = start_pong(0x90, &[lease_key(0x91)]).await;
        running.request_stop();
        timeout(WAIT, running.wait())
            .await
            .expect("the wait resolves in time")
            .expect("the wait is clean");
    }
    let server = start_pong(0x90, &[lease_key(0x91)]).await;
    shutdown_server(server).await;
    let restarted = start_pong(0x90, &[lease_key(0x91)]).await;
    shutdown_server(restarted).await;
}

#[tokio::test]
async fn run_and_peer_refuse_a_key_that_is_live() {
    let server = start_pong(0xA0, &[]).await;
    for with_sink in [false, true] {
        let mut builder = pong_builder(0xA0, &[]);
        if with_sink {
            builder = builder.log_sink(|_: &str| {});
        }
        let run = builder
            .build()
            .expect("the Server builds")
            .run(std::future::pending());
        let outcome = timeout(WAIT, run).await.expect("the refusal is immediate");
        assert!(
            matches!(outcome, Err(SdkError::Address(AddressError::KeyInUse))),
            "sink {with_sink}: {outcome:?}"
        );
    }
    let peer = Peer::start(pong_builder(0xA0, &[]).build().expect("the Server builds"));
    let outcome = timeout(WAIT, peer).await.expect("the refusal is immediate");
    assert!(
        matches!(outcome, Err(SdkError::Address(AddressError::KeyInUse))),
        "{outcome:?}"
    );
    shutdown_server(server).await;
}

#[tokio::test]
async fn a_sink_free_run_holds_the_key_until_it_is_dropped() {
    let mut run = Box::pin(
        pong_builder(0xA2, &[])
            .build()
            .expect("the Server builds")
            .run(std::future::pending()),
    );
    let polled = run.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert!(polled.is_pending(), "{polled:?}");
    assert_key_in_use(pong_builder(0xA2, &[]));
    drop(run);
    let restarted = start_pong(0xA2, &[]).await;
    shutdown_server(restarted).await;
}
