//! Fixture seed sets are unique per test because identity claims are process-wide:
//! e2e 0xA1-0xA3, cap 0xA4-0xA6, absent 0xA7-0xA9, closed 0xAA-0xAC, resume 0xAD-0xAF;
//! queued slot 0x30/0x2F/0x40; held-slot 0x6E/0x45/0x6D (in `hit_budget_cases`, 0xB* is the 5b
//! suites').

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

/// The delivered hit is consumed by `ServerRole::run`'s actual hit select arm.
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
            server(target_address, 0xA1, 0xA2, 0xA3, false, None).await;
        // The Server handover shares the role's actual production admission pool (B1).
        let server_slots = server
            .admission_slots_for_tests()
            .expect("the live role exposes its production admission pool");
        let client_key = key(&client_identity);
        let limits = Limits::new(1).unwrap();
        let (sink, hit_rx) = HitSink::channel(Handover::new(
            &server_identity,
            &[client_key],
            limits,
            server_slots,
        ));
        server.install_hit_receiver_for_tests(hit_rx).unwrap();
        let (client_socket, client_address) = socket().await;
        let (server_socket, server_address) = socket().await;
        let client_handover = Handover::new(
            &client_identity,
            &[key(&server_identity)],
            limits,
            Arc::new(Semaphore::new(1)),
        );
        let (delivered, dialed) = tokio::join!(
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
        );
        assert!(delivered, "hit session delivered to Server receiver");
        let client = dialed.expect("client hit session");
        let (stop, stop_rx) = oneshot::channel();
        let (answer, native_admissions) = {
            let mut shutdown = std::pin::pin!(async move {
                let _ = stop_rx.await;
            });
            let mut run = std::pin::pin!(server.run(&mut shutdown));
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
            assert_eq!(target.await.unwrap(), expected);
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
            (answer, native_admissions)
        };
        assert_eq!(answer, b"birthday-trial-native-hit-exact-answer");
        assert_eq!(native_admissions, 1, "admission stays at the cap of one");
        server.shutdown().await.unwrap();
        drop(client);
        drop(transit);
    })
    .await
    .expect("hit receiver integration deadline");
}

/// At the cap of one, the production shared pool refuses a second hit before any delivery, and
/// the admitted session still carries an exact exchange.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hit_receiver_never_exceeds_session_cap() {
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target_listener.local_addr().unwrap();
    let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(2);
    let target = tokio::spawn(async move {
        loop {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            target_tx.send(()).await.unwrap();
            tokio::spawn(async move {
                let mut request = Vec::new();
                if stream.read_to_end(&mut request).await.is_ok() {
                    let _ = stream.write_all(&request).await;
                }
            });
        }
    });
    let (mut server, log, server_identity, client_identity, transit) =
        server(target_address, 0xA4, 0xA5, 0xA6, false, None).await;
    // The Server handover shares the role's actual one-permit production admission pool (B1); the
    // client keeps its own pool.
    let slots = server
        .admission_slots_for_tests()
        .expect("the live role exposes its production admission pool");
    assert_eq!(
        slots.available_permits(),
        1,
        "the live role starts at one free slot"
    );
    let limits = Limits::new(1).unwrap();
    let server_key = key(&server_identity);
    let client_key = key(&client_identity);
    let server_handover = Handover::new(&server_identity, &[client_key], limits, slots.clone());
    let client_handover = Handover::new(
        &client_identity,
        &[server_key],
        limits,
        Arc::new(Semaphore::new(1)),
    );
    let (first_client_socket, first_client_address) = socket().await;
    let (first_server_socket, first_server_address) = socket().await;
    let (first_server, first_client) = tokio::join!(
        server_handover.open(
            first_server_socket,
            first_client_address,
            HitDirection::AcceptExpected(client_key),
            Duration::from_secs(15),
        ),
        client_handover.open(
            first_client_socket,
            first_server_address,
            HitDirection::Dial(server_key),
            Duration::from_secs(15),
        ),
    );
    let first_server = first_server.expect("first Server hit session");
    let first_client = first_client.expect("first client hit session");
    assert_eq!(
        slots.available_permits(),
        0,
        "the accepted hit holds the production pool's one permit"
    );
    let (sender, receiver) = tokio::sync::mpsc::channel(2);
    sender.send(first_server).await.unwrap();
    server.install_hit_receiver_for_tests(receiver).unwrap();

    let (stop, stop_rx) = oneshot::channel();
    {
        let mut shutdown = std::pin::pin!(async move {
            let _ = stop_rx.await;
        });
        let mut run = std::pin::pin!(server.run(&mut shutdown));
        let first_request = async {
            let mut stream = first_client.open_stream().await.unwrap();
            stream.write_all(b"hold-cap").await.unwrap();
            stream
        };
        let (held_stream, first_target_event) = tokio::select! {
            result = &mut run => panic!("Server loop ended before first target: {result:?}"),
            result = async {
                let (stream, target_event) = tokio::join!(first_request, target_rx.recv());
                (stream, target_event)
            } => result,
        };
        assert_eq!(first_target_event, Some(()), "first session reaches target");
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
            Ok(session) => {
                let closed = tokio::time::timeout(Duration::from_secs(5), session.closed()).await;
                assert!(
                    matches!(closed, Ok(NetworkError::AccessDenied)),
                    "the refused dial ends terminal: {closed:?}"
                );
            }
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
        // The negative case ends with a subsequent allowed exact-byte exchange.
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
            target_rx.recv().await,
            Some(()),
            "the exchange reaches target"
        );
        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(10), &mut run)
            .await
            .expect("run exits after shutdown")
            .expect("run succeeds");
        drop((first_client, transit));
    }
    server.shutdown().await.unwrap();
    target.abort();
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
    drop((server_identity, client_identity, transit));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absent_hit_receiver_does_not_spin_or_stop_server_loop() {
    ordinary_traffic_with_hit_receiver(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_hit_channel_does_not_spin_or_stop_server_loop() {
    ordinary_traffic_with_hit_receiver(true).await;
}
