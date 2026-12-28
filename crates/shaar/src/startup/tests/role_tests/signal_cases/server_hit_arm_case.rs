//! The third accept arm of the real drive loop (leaf BDAY-2c-2): the hit receiver admits a real
//! hit session — a loopback birthday handshake that the Server's `HitSink` accepted and
//! delivered,
//! exactly what the punch responder leaves in the hit channel — as `PathKind::Native`, spawned
//! through `spawn_session` with a real stream handler, served, and joined. The parts are the real
//! ones: a real native endpoint for the other accept arm, and the detached
//! composition construction (the loop itself touches no retained operation). The module stays a
//! child of `server_seams`, so the private `drive_loop` and `ServerParts` of `server.rs` stay
//! reachable.

use std::{
    future::Future,
    net::{SocketAddr, SocketAddrV4},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::UdpSocket,
    sync::{Notify, oneshot, watch},
};

use super::*;
use crate::identity::PeerKey;
use crate::network::{Allowlist, Handover, HitDirection as Direction, HitSink};
use crate::startup::role::server::dispatch::{Dispatcher, ServicePlan};
use crate::startup::role::server::serve::drive_loop;

/// Seeds of this file only: 0xE8/0xE9 are unused by any other suite in the crate (0xD8/0xD9
/// belong to the resources close tests, 0xDA–0xDF to the Yggdrasil fixture suites).
const SERVER: u8 = 0xE8;
const CLIENT: u8 = 0xE9;
const BUDGET: Duration = Duration::from_secs(30);
const WINDOW: Duration = Duration::from_secs(15);
/// The exact payload the client sends through the served hit session.
const EXCHANGE: &[u8] = b"hit-arm-echo";

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback bind address")
}

async fn socket() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("loopback bind");
    let SocketAddr::V4(address) = socket.local_addr().expect("local addr") else {
        unreachable!("bound to an IPv4 address");
    };
    (socket, address)
}

/// A real stream handler: reads the known payload of one service stream, echoes it and shuts
/// the stream down — so the session report names one completed stream — and then HOLDS the
/// handler task until the test releases it: it signals `ready` (after the echo is on the wire)
/// and awaits `release`, so the top-of-loop reap of the drive loop cannot consume the session
/// task while the loop is still being driven. `done` fires when the handler future has ended,
/// so the test can stop the session only after the worker finished and is counted as completed.
fn echo_handler(
    ready: Arc<Notify>,
    release: Arc<Notify>,
    done: Arc<Notify>,
    expected_peer: PeerKey,
) -> StreamHandler {
    /// Signals the end of the handler future, whichever way it ends.
    struct Done(Arc<Notify>);
    impl Drop for Done {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }
    Arc::new(
        move |peer: PeerKey,
              mut stream: crate::network::ServiceStream|
              -> Pin<Box<dyn Future<Output = ()> + Send>> {
            let ready = Arc::clone(&ready);
            let release = Arc::clone(&release);
            let done = Done(Arc::clone(&done));
            Box::pin(async move {
                let _done = done;
                assert_eq!(
                    peer, expected_peer,
                    "the served session peer must be the exact client key"
                );
                let mut got = vec![0_u8; EXCHANGE.len()];
                stream.read_exact(&mut got).await.expect("echo read");
                stream.write_all(&got).await.expect("echo write");
                stream.shutdown().await.expect("echo shutdown");
                ready.notify_one();
                release.notified().await;
            })
        },
    )
}

#[tokio::test]
async fn the_hit_accept_arm_admits_serves_and_joins_a_delivered_hit_session() {
    tokio::time::timeout(BUDGET, async {
        let identity = Identity::from_seed([SERVER; 32]);
        let client_identity = Identity::from_seed([CLIENT; 32]);
        let client_key = client_identity.transport_key().public();
        let server_key = identity.transport_key().public();
        // A real hit handshake on loopback: the Server's sink accepts over its hit socket and
        // delivers the accepted session, as the punch responder does into the hit channel. The
        // sink is created after the endpoint below, because its Server handover must share the
        // endpoint's already-bound admission pool (B1) — never an artificial one.
        let client_handover = Handover::new(
            &client_identity,
            &[server_key],
            Limits::default(),
            crate::network::AdmissionSlots::of(2),
        );
        // A separate real native endpoint satisfies the other accept arm of the loop.
        let endpoint = SignaledEndpoint::bind(
            &identity,
            loopback(),
            loopback(),
            &[client_key],
            Limits::default(),
        )
        .await
        .expect("hit-arm endpoint binds");
        // The Server handover shares the live `SignaledEndpoint`'s already-bound admission pool
        // (B1): the pool is taken BEFORE the endpoint moves into `parts`, so the artificial
        // `Semaphore(2)` is gone and the loop's hit arm sees the endpoint's real capacity.
        let server_slots = endpoint.admission_slots();
        let (sink, hit_rx) = HitSink::channel(Handover::new(
            &identity,
            &[client_key],
            Limits::default(),
            // Cloned, not moved: the dispatcher below borrows the same pool.
            server_slots.clone(),
        ));
        let (server_socket, server_address) = socket().await;
        let (client_socket, client_address) = socket().await;
        let (delivered, opened) = tokio::join!(
            sink.deliver(
                server_socket,
                client_address,
                Direction::AcceptExpected(client_key)
            ),
            client_handover.open(
                client_socket,
                server_address,
                Direction::Dial(server_key),
                WINDOW
            ),
        );
        assert!(delivered, "the hit reached the sink");
        // The accepted SERVER-side session stays in the sink's receiver, which is moved into the
        // loop unchanged; `deliver` returning true is the delivery oracle.
        // The dial-side session stays alive so the peer does not close the hit session while the
        // loop serves it; its identity is the oracle for the far end.
        let opened = opened.expect("the hit handshake completes");
        assert_eq!(opened.peer_id(), PeerKey::from_iroh(server_key));
        let events = RoleEventLog::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let stop_for_test = stop_tx.clone();
        let ready = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let done = Arc::new(Notify::new());
        let handler = echo_handler(
            Arc::clone(&ready),
            Arc::clone(&release),
            Arc::clone(&done),
            PeerKey::of(&client_identity),
        );
        // The loop now dispatches through the single Server ingress: this
        // fixture's provenance is the real server identity, the endpoint's
        // real bound admission pool, the one allowed client key, the loop's
        // own session bound, and the handler plan.
        let dispatcher = Dispatcher::new(
            &identity,
            &server_slots,
            &Allowlist::new(&[PeerKey::from_iroh(client_key)]).expect("fixture allowlist"),
            ServicePlan::of_handler(handler),
            None,
        );
        let mut parts = ServerParts::new(
            SharedResources::detached_start_for_tests(),
            SharedResources::detached_for_tests(),
            None,
            crate::network::signaling::spray::remember_nodes(&[]),
            crate::path::PolicyConfig::default(),
            Some(events.clone()),
        );
        parts.endpoint = Some(endpoint);
        parts.stop = Some((stop_tx, stop_rx));
        parts.hits = Some(hit_rx);
        // Explicitly leave the hit arm enabled while its real receiver is installed.
        parts.hits_down = false;
        // The loop future borrows `parts` for its whole life, so the pinning, the admission, the
        // stream exchange, the held-handler barrier and the awaited loop end all live in one
        // inner block; after it, the borrow is over and the queued session task can be joined.
        let outcome = {
            let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
            let shutdown = async move {
                let _ = shutdown_rx.await;
            };
            tokio::pin!(shutdown);
            let loop_fut = drive_loop(&mut parts, Limits::default(), &dispatcher, &mut shutdown);
            tokio::pin!(loop_fut);
            let admitted = tokio::time::timeout(BUDGET, async {
                tokio::select! {
                    event = events
                        .wait(|event| matches!(event, RoleEvent::SessionAdmitted(_))) => event,
                    outcome = &mut loop_fut => {
                        panic!("the accept loop ended before the hit arm: {outcome:?}")
                    }
                }
            })
            .await
            .expect("the hit arm admits within the budget");
            assert_eq!(admitted, RoleEvent::SessionAdmitted(PathKind::Native));
            // The spawned hit session really serves: the client sends the known payload over one
            // service stream and reads its echo back byte for byte. The loop future stays parked
            // here; the runtime runs the spawned session task at its stream awaits regardless.
            let mut stream = opened
                .open_stream()
                .await
                .expect("the session opens a stream");
            stream.write_all(EXCHANGE).await.expect("the client writes");
            stream.shutdown().await.expect("the client half-closes");
            let mut echoed = vec![0_u8; EXCHANGE.len()];
            stream
                .read_exact(&mut echoed)
                .await
                .expect("the client reads");
            assert_eq!(echoed, EXCHANGE);
            // The handler reports ready only after its echo is on the wire, and then holds its
            // task until released, so the session task cannot finish while the loop is polled.
            tokio::time::timeout(BUDGET, ready.notified())
                .await
                .expect("the handler echoed");
            // The loop ends through the shutdown first (biased arm, no reap), while the handler
            // task is still held; the session stop is only sent after the loop has exited.
            let _ = shutdown_tx.send(());
            tokio::time::timeout(BUDGET, &mut loop_fut)
                .await
                .expect("the loop breaks")
        };
        assert!(outcome.is_none(), "{outcome:?}");
        // The loop has exited: release the held handler, wait until its future has ended (the
        // worker is then finished and counted), end the session through the stop watch, then
        // strictly join the one spawned session task.
        release.notify_one();
        tokio::time::timeout(BUDGET, done.notified())
            .await
            .expect("the handler finished after its release");
        let _ = stop_for_test.send(true);
        let joined = tokio::time::timeout(BUDGET, parts.sessions.join_next())
            .await
            .expect("the session task joins within the budget")
            .expect("the loop left the hit session task to join");
        let (kind, report) = joined.expect("the session task did not panic");
        assert_eq!(kind, PathKind::Native);
        let report = report.expect("the served session ended without a forward error");
        // The stop may cancel a worker that has already echoed; the exact echo proves the stream.
        assert_eq!(
            report.completed + report.cancelled,
            1,
            "one stream was echoed"
        );
        assert_eq!(report.failed, 0);
        assert!(parts.sessions.is_empty(), "no session task was left queued");
        let admits = events
            .snapshot()
            .into_iter()
            .filter(|event| matches!(event, RoleEvent::SessionAdmitted(_)))
            .count();
        assert_eq!(admits, 1, "exactly one hit session was admitted");
    })
    .await
    .expect("hit-arm case deadline");
}
