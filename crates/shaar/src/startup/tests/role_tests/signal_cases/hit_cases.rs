//! Fixture seed sets are unique per test because identity claims are process-wide:
//! e2e 0x96-0x98, cap 0x99/0xA5/0xA6, absent 0xA7/0x9F/0xA0, closed 0xAA/0xC0/0xCF;
//! queued slot 0x30/0xF5/0x40, parked-resume regression 0x12/0x13/0x14. (The held-slot
//! 0x94/0x45/0x95 and resume 0xAD-0xAF cohorts live in `hit_budget_cases`; 0xB* is the 5b suites'.)

use std::net::{SocketAddr, SocketAddrV4};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use iroh_base::PublicKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, oneshot};

use crate::config::ServerConfig;
use crate::identity::{Identity, PeerKey};
use crate::network::{Allowlist, Handover, HitDirection, HitSink, Limits, NetworkError};
use crate::path::{PathKind, PolicyConfig};
use crate::startup::facade::{ProgramBudget, ServerBudget};
use crate::startup::role::server_close;
use crate::startup::role::{RoleEvent, RoleEventLog, RoleOptions, ServerRole};

use super::super::fixtures::{identity, server_role_config_without_relay, start_listener};

pub(super) const BUDGET: Duration = Duration::from_secs(45);
pub(super) fn key(identity: &Identity) -> PublicKey {
    PublicKey::from_bytes(&identity.public_key_bytes()).expect("fixture key")
}

pub(super) fn options() -> RoleOptions {
    RoleOptions {
        policy: PolicyConfig {
            loss_grace: 200,
            attempt_timeout: 15_000,
            backoff_base: 20,
            backoff_cap: 200,
            max_attempts: 2,
            stable_hold: 200,
        },
        ..RoleOptions::default()
    }
}

pub(super) async fn socket() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("UDP socket");
    let SocketAddr::V4(address) = socket.local_addr().expect("socket address") else {
        unreachable!("loopback UDP socket is IPv4")
    };
    (socket, address)
}

/// Bounded, observable wait for the cfg(test) capture of the PRODUCTION `HitSink`
/// that `spawn_responders` builds on `run`'s first poll (Finding 4): the port is
/// requested into the per-port registry first (idempotent). Callers that poll `run`
/// before this helper must request the port themselves (see `ygg_parked_case`).
pub(super) async fn production_sink_while_running(
    run: &mut (impl std::future::Future<Output = Result<(), crate::startup::StartupError>> + Unpin),
    native_port: u16,
) -> HitSink {
    server_close::request_production_hit_sink_capture_for_tests(native_port);
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(sink) = server_close::take_production_hit_sink_for_tests(native_port) {
                break sink;
            }
            tokio::select! {
                result = &mut *run => {
                    panic!("Server loop ended before the production sink: {result:?}")
                }
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
    })
    .await
    .expect("the production HitSink is captured while the role runs")
}

/// Awaits `future` while the Server loop keeps running; the loop ending early fails the test.
pub(super) async fn driven<T>(
    run: &mut (impl std::future::Future<Output = Result<(), crate::startup::StartupError>> + Unpin),
    future: impl std::future::Future<Output = T>,
) -> T {
    tokio::select! {
        result = run => panic!("Server loop ended early: {result:?}"),
        value = future => value,
    }
}

pub(super) async fn server(
    target: SocketAddr,
    service_seed: u8,
    client_seed: u8,
    transit_seed: u8,
    budgeted: bool,
    handler: Option<crate::startup::StreamHandler>,
) -> (
    ServerRole,
    RoleEventLog,
    Identity,
    Identity,
    shaar_ygg::YggTransport,
) {
    let (transit, transit_port) = start_listener(transit_seed).await;
    let dead_bootstrap = {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(address) = socket.local_addr().unwrap() else {
            unreachable!()
        };
        drop(socket);
        address
    };
    let server_identity = identity(service_seed);
    let allowed_identity = identity(client_seed);
    let config: ServerConfig = server_role_config_without_relay(
        target,
        dead_bootstrap,
        &format!("tcp://127.0.0.1:{transit_port}"),
        "signal",
    );
    let log = RoleEventLog::new();
    let mut role = ServerRole::with_events(
        config,
        &server_identity,
        Allowlist::new(&[PeerKey::from_iroh(key(&allowed_identity))]).unwrap(),
        if budgeted {
            Limits::new(2).unwrap()
        } else {
            Limits::new(1).unwrap()
        },
        options(),
        log.clone(),
    )
    .unwrap();
    if let Some(handler) = handler {
        role = role.with_handler(handler);
    }
    if budgeted {
        let budget = ProgramBudget::isolated(NonZeroU32::new(1)).unwrap();
        let registration =
            ServerBudget::register(&budget, &PeerKey::from_iroh(key(&server_identity)), 1)
                .unwrap()
                .unwrap();
        role = role.with_stream_budget(registration).unwrap();
    }
    role.start().await.unwrap();
    (role, log, server_identity, allowed_identity, transit)
}

/// The delivered hit is consumed by `ServerRole::run`'s actual hit select arm
/// through the PRODUCTION `HitSink` that `spawn_responders` built (Finding 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hit_receiver_loop_serves_native_session_and_returns_exact_target_answer() {
    tokio::time::timeout(BUDGET, async {
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_address = target_listener.local_addr().unwrap();
        let target = tokio::spawn(async move {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            stream.write_all(&request).await.unwrap();
            request
        });
        let (mut server, log, server_identity, client_identity, transit) =
            server(target_address, 0x96, 0x97, 0x98, false, None).await;
        let native_port = server.native_addr().expect("server native address").port();
        let client_key = key(&client_identity);
        let limits = Limits::new(1).unwrap();
        let client_handover = Handover::new(
            &client_identity,
            &[key(&server_identity)],
            limits,
            Arc::new(Semaphore::new(1)),
        );
        let (stop, stop_rx) = oneshot::channel();
        {
            let mut shutdown = std::pin::pin!(async move {
                let _ = stop_rx.await;
            });
            // ONE pinned `run` future, selected against repeatedly (Finding 6).
            let mut run = std::pin::pin!(server.run(&mut shutdown));
            let sink = production_sink_while_running(&mut run, native_port).await;
            let (client_socket, client_address) = socket().await;
            let (server_socket, server_address) = socket().await;
            let (delivered, dialed) = driven(&mut run, async {
                tokio::join!(
                    sink.deliver(
                        server_socket,
                        client_address,
                        HitDirection::AcceptExpected(client_key)
                    ),
                    client_handover.open(
                        client_socket,
                        server_address,
                        HitDirection::Dial(key(&server_identity)),
                        Duration::from_secs(15),
                    ),
                )
            })
            .await;
            assert!(
                delivered,
                "hit session delivered through the production sink"
            );
            let client = dialed.expect("client hit session");
            let expected = b"birthday-trial-native-hit-exact-answer";
            let request = async {
                let mut stream = client.open_stream().await.unwrap();
                stream.write_all(expected).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await.unwrap();
                answer
            };
            let answer = tokio::select! {
                result = &mut run => panic!("Server loop ended during hit request: {result:?}"),
                answer = tokio::time::timeout(Duration::from_secs(10), request) => answer.unwrap(),
            };
            assert_eq!(answer, expected);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(10), target)
                    .await
                    .expect("target answer arrives within the deadline")
                    .unwrap(),
                expected,
                "the target answered the production-sink session"
            );
            let events = log.snapshot();
            assert!(events.contains(&RoleEvent::SessionAdmitted(PathKind::Native)));
            let native_admissions = events
                .iter()
                .filter(|event| **event == RoleEvent::SessionAdmitted(PathKind::Native))
                .count();
            assert_eq!(native_admissions, 1, "admission stays at the cap of one");
            let _ = stop.send(());
            tokio::time::timeout(Duration::from_secs(10), &mut run)
                .await
                .expect("Server run exits on shutdown")
                .expect("Server run succeeds");
            assert_eq!(
                native_admissions, 1,
                "admission stays at the cap of one after close"
            );
        }
        server.shutdown().await.unwrap();
        client.close();
        transit
            .close()
            .await
            .expect("the owned transit closes explicitly");
    })
    .await
    .expect("hit receiver integration deadline");
}

/// At the cap of one, the production shared pool refuses a second hit before any delivery, and
/// the admitted session still carries an exact exchange through the PRODUCTION `HitSink`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hit_receiver_never_exceeds_session_cap() {
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target_listener.local_addr().unwrap();
    let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(2);
    let (target_stop, target_stop_rx) = oneshot::channel::<()>();
    // The echo children are OWNED by the target task's JoinSet, never detached:
    // the graceful stop lets the listener task abort and JOIN every child itself.
    let target = tokio::spawn(async move {
        let mut children = tokio::task::JoinSet::new();
        let mut stop = std::pin::pin!(async move {
            let _ = target_stop_rx.await;
        });
        loop {
            let (stream, _) = tokio::select! {
                _ = &mut stop => break,
                accepted = target_listener.accept() => accepted.unwrap(),
            };
            target_tx.send(()).await.unwrap();
            children.spawn(async move {
                let mut request = Vec::new();
                if stream.read_to_end(&mut request).await.is_ok() {
                    let _ = stream.write_all(&request).await;
                }
            });
        }
        // Graceful stop: every owned child is aborted and joined, never discarded.
        children.abort_all();
        while children.join_next().await.is_some() {}
    });
    let (mut server, log, server_identity, client_identity, transit) =
        server(target_address, 0x99, 0xA5, 0xA6, false, None).await;
    // The Server handover shares the role's actual one-permit production admission pool (B1).
    let slots = server
        .admission_slots_for_tests()
        .expect("the live role exposes its production admission pool");
    assert_eq!(
        slots.available_permits(),
        1,
        "the live role starts at one free slot"
    );
    let native_port = server.native_addr().expect("server native address").port();
    let limits = Limits::new(1).unwrap();
    let server_key = key(&server_identity);
    let client_key = key(&client_identity);
    let server_handover = Handover::new(&server_identity, &[client_key], limits, slots.clone());
    let client_handover = Handover::new(
        &client_identity,
        &[server_key],
        limits,
        Arc::new(Semaphore::new(2)),
    );
    let (stop, stop_rx) = oneshot::channel();
    {
        let mut shutdown = std::pin::pin!(async move {
            let _ = stop_rx.await;
        });
        // ONE pinned `run` future, selected against repeatedly (Finding 6).
        let mut run = std::pin::pin!(server.run(&mut shutdown));
        let sink = production_sink_while_running(&mut run, native_port).await;
        let (first_client_socket, first_client_address) = socket().await;
        let (first_server_socket, first_server_address) = socket().await;
        let (first_delivered, first_client) = driven(&mut run, async {
            tokio::join!(
                sink.deliver(
                    first_server_socket,
                    first_client_address,
                    HitDirection::AcceptExpected(client_key)
                ),
                client_handover.open(
                    first_client_socket,
                    first_server_address,
                    HitDirection::Dial(server_key),
                    Duration::from_secs(15),
                ),
            )
        })
        .await;
        assert!(
            first_delivered,
            "first hit delivered through the production sink"
        );
        let first_client = first_client.expect("first client hit session");
        assert_eq!(
            slots.available_permits(),
            0,
            "the accepted hit holds the pool's one permit"
        );
        let first_request = async {
            let mut stream = first_client.open_stream().await.unwrap();
            stream.write_all(b"hold-cap").await.unwrap();
            stream
        };
        let (held_stream, first_target_event) = tokio::select! {
            result = &mut run => panic!("Server loop ended before first target: {result:?}"),
            result = async {
                let (stream, target_event) = tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio::join!(first_request, target_rx.recv()),
                )
                .await
                .expect("the first session reaches the target in time");
                (stream, target_event)
            } => result,
        };
        assert_eq!(first_target_event, Some(()), "first session reaches target");
        // The refusal attempt stays a typed `Handover::open` so the
        // `NetworkError::Capacity` oracle survives (decided at the shared pool).
        let (second_server_socket, second_server_address) = socket().await;
        let (second_client_socket, second_client_address) = socket().await;
        let (second_server, second_client) = tokio::join!(
            server_handover.open(
                second_server_socket,
                second_client_address,
                HitDirection::AcceptExpected(client_key),
                Duration::from_secs(15),
            ),
            client_handover.open(
                second_client_socket,
                second_server_address,
                HitDirection::Dial(server_key),
                Duration::from_secs(15),
            ),
        );
        assert!(
            matches!(second_server, Err(NetworkError::Capacity)),
            "the cap-one pool refuses the second hit before delivery"
        );
        match second_client {
            Err(_) => {}
            Ok(session) => session.close(),
        }
        assert!(target_rx.try_recv().is_err(), "no second target connection");
        assert_eq!(
            log.snapshot()
                .iter()
                .filter(|event| **event == RoleEvent::SessionAdmitted(PathKind::Native))
                .count(),
            1,
            "only the first session was admitted at cap=1"
        );
        drop(held_stream);
        let payload = b"cap-one-exact-echo";
        let answer = tokio::select! {
            result = &mut run => panic!("Server loop ended during exchange: {result:?}"),
            answer = tokio::time::timeout(Duration::from_secs(10), async {
                let mut stream = first_client.open_stream().await.unwrap();
                stream.write_all(payload).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await.unwrap();
                answer
            }) => answer.unwrap(),
        };
        assert_eq!(answer.as_slice(), payload);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(10), target_rx.recv())
                .await
                .expect("the target event arrives within the deadline"),
            Some(()),
            "the exchange reaches target"
        );
        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(10), &mut run)
            .await
            .expect("run exits after shutdown")
            .expect("run succeeds");
        first_client.close();
    }
    server.shutdown().await.unwrap();
    let _ = target_stop.send(());
    tokio::time::timeout(Duration::from_secs(10), target)
        .await
        .expect("the target listener stops and joins its children in time")
        .expect("the target loop task");
    transit
        .close()
        .await
        .expect("the owned transit closes explicitly");
}

/// Regression (Task #533, finding 1): at cap one, ONE parked hit resume must not disable
/// dequeueing a new hit that owns the freed last slot; the parked resumes are bounded
/// independently at the resume reservation point, never at the accept loop.
/// Seeds of this test only: server 0x12, client 0x13, transit 0x14.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parked_resume_does_not_block_the_next_hit_at_cap_one() {
    tokio::time::timeout(BUDGET, async {
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_address = target_listener.local_addr().unwrap();
        let target = tokio::spawn(async move {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            stream.write_all(&request).await.unwrap();
            request
        });
        let (mut server, _log, server_identity, client_identity, transit) =
            server(target_address, 0x12, 0x13, 0x14, false, None).await;
        // The parked-resume counter, observed through the smallest cfg(test) accessor.
        let parked = server
            .hit_parked_for_tests()
            .expect("the live role exposes its parked-resume counter");
        assert_eq!(
            parked.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "no resume parked yet"
        );
        // The next admitted hit's first serve ends as a path loss: its task drops
        // the live session (releasing the last slot) and parks on its resume wait.
        server
            .force_next_hit_path_loss_for_tests()
            .expect("the live role forces the next hit's first serve into a path loss");
        let native_port = server.native_addr().expect("server native address").port();
        let limits = Limits::new(1).unwrap();
        let server_key = key(&server_identity);
        let client_key = key(&client_identity);
        let client_handover = Handover::new(
            &client_identity,
            &[server_key],
            limits,
            Arc::new(Semaphore::new(2)),
        );
        let (stop, stop_rx) = oneshot::channel();
        {
            let mut shutdown = std::pin::pin!(async move {
                let _ = stop_rx.await;
            });
            // ONE pinned `run` future, selected against repeatedly (Finding 6).
            let mut run = std::pin::pin!(server.run(&mut shutdown));
            let sink = production_sink_while_running(&mut run, native_port).await;
            // FIRST hit: admitted via the production sink, then forced into a path loss to park.
            let (first_server_socket, first_server_address) = socket().await;
            let (first_client_socket, first_client_address) = socket().await;
            let (first_delivered, first_client) = driven(&mut run, async {
                tokio::join!(
                    sink.deliver(
                        first_server_socket,
                        first_client_address,
                        HitDirection::AcceptExpected(client_key)
                    ),
                    client_handover.open(
                        first_client_socket,
                        first_server_address,
                        HitDirection::Dial(server_key),
                        Duration::from_secs(15),
                    ),
                )
            })
            .await;
            assert!(
                first_delivered,
                "first hit delivered through the production sink"
            );
            let first_client = first_client.expect("first client hit session");
            tokio::time::timeout(Duration::from_secs(30), async {
                while parked.load(std::sync::atomic::Ordering::Relaxed) < 1 {
                    tokio::select! {
                        biased;
                        result = &mut run => {
                            panic!("Server loop ended while waiting to park: {result:?}")
                        }
                        _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                    }
                }
            })
            .await
            .expect("the lost hit session parks on its resume wait");
            assert_eq!(
                parked.load(std::sync::atomic::Ordering::Relaxed),
                1,
                "one resume parked"
            );
            // SECOND hit: it owns the freed last slot; the old `parked < limits.sessions`
            // gate left the hit arm disabled here, timing this test out.
            let (second_server_socket, second_server_address) = socket().await;
            let (second_client_socket, second_client_address) = socket().await;
            let (second_delivered, second_client) = driven(&mut run, async {
                tokio::join!(
                    sink.deliver(
                        second_server_socket,
                        second_client_address,
                        HitDirection::AcceptExpected(client_key)
                    ),
                    client_handover.open(
                        second_client_socket,
                        second_server_address,
                        HitDirection::Dial(server_key),
                        Duration::from_secs(15),
                    ),
                )
            })
            .await;
            assert!(
                second_delivered,
                "the second hit is delivered despite the parked resume"
            );
            let second_client = second_client
                .expect("the second client hit session opens; the old parked-gate left it queued");
            let payload = b"parked-resume-still-admits";
            let answer = tokio::select! {
                result = &mut run => panic!("Server loop ended during echo: {result:?}"),
                answer = tokio::time::timeout(Duration::from_secs(10), async {
                    let mut stream = second_client.open_stream().await.unwrap();
                    stream.write_all(payload).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut answer = Vec::new();
                    stream.read_to_end(&mut answer).await.unwrap();
                    answer
                }) => answer.unwrap(),
            };
            assert_eq!(answer, payload, "the second hit serves an exact echo");
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(10), target)
                    .await
                    .expect("target answer arrives within the deadline")
                    .unwrap(),
                payload,
                "the target answered the second hit session"
            );
            assert!(
                parked.load(std::sync::atomic::Ordering::Relaxed) <= limits.sessions,
                "parked resumes stay within their explicit bound"
            );
            let _ = stop.send(());
            tokio::time::timeout(Duration::from_secs(10), &mut run)
                .await
                .expect("run exits on shutdown")
                .expect("run succeeds");
            assert!(
                parked.load(std::sync::atomic::Ordering::Relaxed) <= limits.sessions,
                "parked resumes stay within their explicit bound after close"
            );
            first_client.close();
            second_client.close();
        }
        server.shutdown().await.unwrap();
        transit
            .close()
            .await
            .expect("the owned transit closes explicitly");
    })
    .await
    .expect("parked-resume regression deadline");
}

async fn ordinary_traffic_with_hit_receiver(closed: bool) {
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target_listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = target_listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        bytes
    });
    let (mut server, log, server_identity, client_identity, transit) = server(
        target_address,
        if closed { 0xAA } else { 0xA7 },
        if closed { 0xAB } else { 0xA8 },
        if closed { 0xAC } else { 0xA9 },
        false,
        None,
    )
    .await;
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    if closed {
        server.install_hit_receiver_for_tests(receiver).unwrap();
        drop(sender);
    } else {
        server.remove_hit_receiver_for_tests().unwrap();
    }
    let bound_address = server.native_addr().expect("server native address");
    let server_address = SocketAddr::from(([127, 0, 0, 1], bound_address.port()));
    let server_key = key(&server_identity);
    let client = crate::network::SignaledEndpoint::bind(
        &client_identity,
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        &[key(&server_identity)],
        Limits::new(1).unwrap(),
    )
    .await
    .unwrap();
    let (stop, stop_rx) = oneshot::channel();
    {
        let mut shutdown = std::pin::pin!(async move {
            let _ = stop_rx.await;
        });
        let mut run = std::pin::pin!(server.run(&mut shutdown));
        let request = async {
            let session = client.connect(server_key, server_address).await.unwrap();
            let mut stream = session.open_stream().await.unwrap();
            stream.write_all(b"ordinary-native-echo").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).await.unwrap();
            session.close();
            answer
        };
        let answer = tokio::select! {
            result = &mut run => panic!("Server loop ended during ordinary request: {result:?}"),
            answer = tokio::time::timeout(Duration::from_secs(10), request) => answer.unwrap(),
        };
        assert_eq!(answer, b"ordinary-native-echo");
        assert_eq!(echo.await.unwrap(), b"ordinary-native-echo");
        if closed {
            tokio::time::timeout(
                Duration::from_secs(5),
                log.wait(|event| *event == RoleEvent::BirthdayHitReceiverClosed),
            )
            .await
            .expect("closed receiver event arrives during ordinary request handling");
        }
        let closed_events = log
            .snapshot()
            .iter()
            .filter(|event| **event == RoleEvent::BirthdayHitReceiverClosed)
            .count();
        assert_eq!(closed_events, usize::from(closed));
        if closed {
            tokio::time::timeout(Duration::from_millis(250), &mut run)
                .await
                .expect_err("run remains pending after disabling the closed hit arm");
            let closed_events = log
                .snapshot()
                .iter()
                .filter(|event| **event == RoleEvent::BirthdayHitReceiverClosed)
                .count();
            assert_eq!(
                closed_events, 1,
                "closed receiver is observed exactly once while polling continues"
            );
        }
        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(10), &mut run)
            .await
            .expect("server stops")
            .expect("server run succeeds");
    };
    server.shutdown().await.unwrap();
    client.close().await.unwrap();
    drop((server_identity, client_identity));
    transit
        .close()
        .await
        .expect("the owned transit closes explicitly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absent_hit_receiver_does_not_spin_or_stop_server_loop() {
    ordinary_traffic_with_hit_receiver(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_hit_channel_does_not_spin_or_stop_server_loop() {
    ordinary_traffic_with_hit_receiver(true).await;
}
