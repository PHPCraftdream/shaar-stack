//! Hit sessions under the program stream budget: one account across sessions, and the resumed
//! hit loop. Seeds: shared budget 0x4D, 0x28, 0x2A; resume 0xAD-0xAF (unique per test, because
//! identity claims are process-wide); held-slot B1 case 0x6E/0x45/0x6D.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};

use crate::identity::PeerKey;
use crate::network::{Allowlist, Handover, HitDirection, HitSink, Limits, NetworkError};
use crate::path::PathKind;
use crate::startup::facade::{ProgramBudget, ServerBudget};
use crate::startup::role::{RoleEvent, RoleEventLog, ServerRole};

use super::super::fixtures::{identity, server_role_config_without_relay, start_listener};
use super::hit_cases::{BUDGET, key, options, server, socket};

/// The same account's stream charge is shared across separate accepted hit sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hit_sessions_share_stream_budget_and_reopening_releases_charge() {
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target_listener.local_addr().unwrap();
    let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(2);
    let (target_done_tx, mut target_done_rx) = tokio::sync::mpsc::channel(2);
    let target = tokio::spawn(async move {
        loop {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            target_tx.send(()).await.unwrap();
            let done = target_done_tx.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                stream.read_to_end(&mut request).await.unwrap();
                done.send(()).await.unwrap();
            });
        }
    });
    let (mut server, log, server_identity, client_identity, transit) =
        server(target_address, 0x4D, 0x28, 0x2A, true, None).await;
    let limits = Limits::new(2).unwrap();
    let server_key = key(&server_identity);
    let client_key = key(&client_identity);
    let server_handover = Handover::new(
        &server_identity,
        &[client_key],
        limits,
        Arc::new(Semaphore::new(2)),
    );
    let client_handover = Handover::new(
        &client_identity,
        &[server_key],
        limits,
        Arc::new(Semaphore::new(2)),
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
    let (sender, receiver) = tokio::sync::mpsc::channel(2);
    sender.send(first_server).await.unwrap();
    server.install_hit_receiver_for_tests(receiver).unwrap();

    let (stop, stop_rx) = oneshot::channel();
    let second_client = {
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
        let (second_client_socket, second_client_address) = socket().await;
        let (second_server_socket, second_server_address) = socket().await;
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
        let second_server = second_server.expect("second hit is queued at the receiver");
        let second_client = second_client.expect("second client hit session");
        sender.send(second_server).await.unwrap();
        let blocked_result = driven(&mut run, second_client.open_stream()).await;
        assert!(
            matches!(
                blocked_result,
                Err(crate::network::ForwardError::LimitReached)
            ),
            "same-account OPEN on another accepted hit session has the typed budget refusal"
        );
        assert!(
            target_rx.try_recv().is_err(),
            "overquota OPEN reaches no target"
        );
        drop(held_stream);
        assert_eq!(
            target_done_rx.recv().await,
            Some(()),
            "first target socket closes"
        );
        // The target pump ends after the target socket closed: poll until the charge returns.
        let reopened = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match driven(&mut run, second_client.open_stream()).await {
                    Err(crate::network::ForwardError::LimitReached) => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    other => break other,
                }
            }
        })
        .await
        .expect("the first stream's teardown returns its charge in time")
        .expect("reopening after the release is admitted");
        assert_eq!(target_rx.recv().await, Some(()), "reopening reaches target");
        drop(reopened);
        assert_eq!(
            target_done_rx.recv().await,
            Some(()),
            "reopened target socket closes"
        );
        assert_eq!(
            log.snapshot()
                .iter()
                .filter(|event| **event == RoleEvent::SessionAdmitted(PathKind::Native))
                .count(),
            2,
            "both sessions were admitted independently of stream budget"
        );
        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(10), &mut run)
            .await
            .expect("run exits after shutdown")
            .expect("run succeeds");
        drop((first_client, transit));
        second_client
    };
    server.shutdown().await.unwrap();
    drop(second_client);
    target.abort();
}

/// Awaits `future` while the Server loop keeps running; the loop ending early fails the test.
async fn driven<T>(
    run: &mut (impl std::future::Future<Output = Result<(), crate::startup::StartupError>> + Unpin),
    future: impl std::future::Future<Output = T>,
) -> T {
    tokio::select! {
        result = run => panic!("Server loop ended early: {result:?}"),
        value = future => value,
    }
}

/// Explicit forced initial path loss exercises the real hit loop, resume handshake, and shared gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hit_resume_replacement_forced_path_loss_keeps_budget_charge_until_escaped_stream_drops() {
    tokio::time::timeout(BUDGET, async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        drop(target);
        let (held_tx, mut held_rx) = tokio::sync::mpsc::channel(1);
        let handler: crate::startup::StreamHandler = Arc::new(move |_, mut stream| {
            let held_tx = held_tx.clone();
            Box::pin(async move {
                let mut request = Vec::new();
                stream.read_to_end(&mut request).await.unwrap();
                if request == b"hold-cap" {
                    held_tx
                        .send(stream)
                        .await
                        .expect("test owns escaped stream receiver");
                } else {
                    stream.write_all(&request).await.unwrap();
                    stream.shutdown().await.unwrap();
                }
            })
        });
        let (transit, transit_port) = start_listener(0xAF).await;
        let dead_bootstrap = {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let SocketAddr::V4(address) = socket.local_addr().unwrap() else {
                unreachable!()
            };
            drop(socket);
            address
        };
        let server_identity = identity(0xAD);
        let client_identity = identity(0xAE);
        let config = server_role_config_without_relay(
            address,
            dead_bootstrap,
            &format!("tcp://127.0.0.1:{transit_port}"),
            "signal",
        );
        let program_budget = ProgramBudget::isolated(NonZeroU32::new(1)).unwrap();
        let registration = ServerBudget::register(
            &program_budget,
            &PeerKey::from_iroh(key(&server_identity)),
            1,
        )
        .unwrap()
        .unwrap();
        let mut server = ServerRole::new(
            config,
            &server_identity,
            Allowlist::new(&[PeerKey::from_iroh(key(&client_identity))]).unwrap(),
            Limits::new(1).unwrap(),
            options(),
        )
        .unwrap()
        .with_handler(handler)
        .with_stream_budget(registration)
        .unwrap();
        server.start().await.unwrap();

        let limits = Limits::new(2).unwrap();
        let server_key = key(&server_identity);
        let client_key = key(&client_identity);
        // Both ends deliver through a sink, as in the product: that makes a hit session resumable.
        // The Server sink uses the role's real one-permit production admission pool (B1); the
        // client keeps its own separate pool.
        let server_slots = server
            .admission_slots_for_tests()
            .expect("the live role exposes its production admission pool");
        let (server_sink, server_rx) = HitSink::channel(Handover::new(
            &server_identity,
            &[client_key],
            limits,
            server_slots,
        ));
        let (client_sink, mut client_rx) = HitSink::channel(Handover::new(
            &client_identity,
            &[server_key],
            limits,
            Arc::new(Semaphore::new(2)),
        ));
        let (client_socket, client_address) = socket().await;
        let (server_socket, server_address) = socket().await;
        let (server_delivered, client_delivered) = tokio::join!(
            server_sink.deliver(
                server_socket,
                client_address,
                HitDirection::AcceptExpected(client_key)
            ),
            client_sink.deliver(
                client_socket,
                server_address,
                HitDirection::Dial(server_key)
            ),
        );
        assert!(
            server_delivered && client_delivered,
            "both hit sessions are delivered"
        );
        let first_client = client_rx.recv().await.expect("the client's hit session");
        let client_resume = first_client
            .hit_resume()
            .expect("the client keeps its hit socket for a resume");
        drop(first_client);
        server.install_hit_receiver_for_tests(server_rx).unwrap();
        server.force_next_hit_path_loss_for_tests().unwrap();

        let (stop, stop_rx) = oneshot::channel();
        let second_client = {
            let mut shutdown = std::pin::pin!(async move {
                let _ = stop_rx.await;
            });
            let mut run = std::pin::pin!(server.run(&mut shutdown));
            let replacement = client_resume.open(
                HitDirection::Dial(key(&server_identity)),
                Duration::from_secs(15),
            );
            let second_client = tokio::select! {
                result = &mut run => panic!("Server loop ended before replacement: {result:?}"),
                session = tokio::time::timeout(Duration::from_secs(15), replacement) =>
                    session.unwrap().expect("client completes real replacement handshake"),
            };
            let mut first_stream = second_client
                .open_stream()
                .await
                .expect("replacement OPEN admitted");
            first_stream.write_all(b"hold-cap").await.unwrap();
            first_stream.shutdown().await.unwrap();
            let held_stream = tokio::time::timeout(Duration::from_secs(10), held_rx.recv())
                .await
                .unwrap()
                .expect("handler escapes the admitted stream");
            drop(first_stream);

            let blocked = second_client.open_stream().await;
            assert!(
                matches!(blocked, Err(crate::network::ForwardError::LimitReached)),
                "replacement OPEN gets typed account budget refusal: {blocked:?}"
            );
            drop(held_stream);
            let mut reopened = second_client
                .open_stream()
                .await
                .expect("dropping escaped stream releases charge");
            let payload = b"resumed-replacement-exact-bytes";
            reopened.write_all(payload).await.unwrap();
            reopened.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            reopened.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload);

            let _ = stop.send(());
            tokio::time::timeout(Duration::from_secs(10), &mut run)
                .await
                .expect("run exits after shutdown")
                .expect("run succeeds");
            second_client
        };
        server.shutdown().await.unwrap();
        drop((second_client, transit));
    })
    .await
    .expect("forced path-loss replacement integration deadline");
}

/// The admitted count of `Native` sessions in the log so far.
fn admitted_native(log: &RoleEventLog) -> usize {
    log.snapshot()
        .iter()
        .filter(|event| **event == RoleEvent::SessionAdmitted(PathKind::Native))
        .count()
}

/// B1 shared capacity at cap one, reverse order: a held native session consumes the role's
/// production pool, a hit is refused before delivery, and the released slot then serves the hit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_native_or_ygg_refuses_hit_before_delivery() {
    tokio::time::timeout(BUDGET, async {
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_address = target_listener.local_addr().unwrap();
        let (native_tx, mut native_rx) = tokio::sync::mpsc::channel(2);
        let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel(2);
        let target = tokio::spawn(async move {
            let (mut held, _) = target_listener.accept().await.unwrap();
            native_tx.send(()).await.unwrap();
            let (mut hit_stream, _) = target_listener.accept().await.unwrap();
            hit_tx.send(()).await.unwrap();
            let mut request = Vec::new();
            hit_stream.read_to_end(&mut request).await.unwrap();
            hit_stream.write_all(&request).await.unwrap();
            drop(held);
            request
        });
        let (mut server, log, server_identity, client_identity, transit) =
            server(target_address, 0x6E, 0x45, 0x6D, false, None).await;
        let slots = server
            .admission_slots_for_tests()
            .expect("the live role exposes its production admission pool");
        assert_eq!(
            slots.available_permits(),
            1,
            "the live role starts at one free slot"
        );
        let server_key = key(&server_identity);
        let client_key = key(&client_identity);
        let server_handover = Handover::new(
            &server_identity,
            &[client_key],
            Limits::new(1).unwrap(),
            slots.clone(),
        );
        let client_handover = Handover::new(
            &client_identity,
            &[server_key],
            Limits::new(1).unwrap(),
            Arc::new(Semaphore::new(1)),
        );
        let server_address = SocketAddr::from((
            [127, 0, 0, 1],
            server.native_addr().expect("server native address").port(),
        ));
        let native_client = crate::network::SignaledEndpoint::bind(
            &client_identity,
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            &[server_key],
            Limits::new(1).unwrap(),
        )
        .await
        .unwrap();
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        server.install_hit_receiver_for_tests(receiver).unwrap();
        let (stop, stop_rx) = oneshot::channel();
        {
            let mut shutdown = std::pin::pin!(async move {
                let _ = stop_rx.await;
            });
            let mut run = std::pin::pin!(server.run(&mut shutdown));
            // Hold one real native session: the holder of the production pool.
            let native_request = async {
                let session = native_client
                    .connect(server_key, server_address)
                    .await
                    .unwrap();
                let mut stream = session.open_stream().await.unwrap();
                stream.write_all(b"hold-cap").await.unwrap();
                (session, stream)
            };
            let ((native_session, held_stream), held_target_event) = tokio::select! {
                result = &mut run => panic!("Server loop ended before the holder: {result:?}"),
                result = async {
                    let (held, held_event) = tokio::join!(native_request, native_rx.recv());
                    (held, held_event)
                } => result,
            };
            assert_eq!(
                held_target_event,
                Some(()),
                "the native holder reached a real listener accept"
            );
            let native_admitted =
                |event: &RoleEvent| matches!(event, RoleEvent::SessionAdmitted(PathKind::Native));
            let event = tokio::select! {
                result = &mut run => panic!("Server loop ended before admission: {result:?}"),
                event = log.wait(&native_admitted) => event,
            };
            assert_eq!(event, RoleEvent::SessionAdmitted(PathKind::Native));
            assert_eq!(
                slots.available_permits(),
                0,
                "the held native session consumes the shared production pool"
            );
            // The hit is refused before any delivery.
            let (hit_server_socket, hit_server_address) = socket().await;
            let (hit_client_socket, hit_client_address) = socket().await;
            let (hit_server, hit_client) = tokio::join!(
                server_handover.open(
                    hit_server_socket,
                    hit_client_address,
                    HitDirection::AcceptExpected(client_key),
                    Duration::from_secs(15),
                ),
                client_handover.open(
                    hit_client_socket,
                    hit_server_address,
                    HitDirection::Dial(server_key),
                    Duration::from_secs(15),
                ),
            );
            assert!(
                matches!(hit_server, Err(NetworkError::Capacity)),
                "the cap-one pool refuses the hit before delivery"
            );
            match hit_client {
                Err(_) => {}
                Ok(session) => {
                    let closed =
                        tokio::time::timeout(Duration::from_secs(5), session.closed()).await;
                    assert!(
                        matches!(closed, Ok(NetworkError::AccessDenied)),
                        "the refused dial ends terminal: {closed:?}"
                    );
                }
            }
            assert!(hit_rx.try_recv().is_err(), "no hit target connection");
            assert_eq!(admitted_native(&log), 1, "only the holder was admitted");
            // Release the holder; the freed slot then serves the hit.
            drop(held_stream);
            drop(native_session);
            native_client.close().await.unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                while slots.available_permits() == 0 {
                    tokio::select! {
                        result = &mut run => panic!("release loop ended: {result:?}"),
                        _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                    }
                }
            })
            .await
            .expect("the ended native session returns its slot");
            let (next_server_socket, next_server_address) = socket().await;
            let (next_client_socket, next_client_address) = socket().await;
            let (next_server, next_client) = tokio::join!(
                server_handover.open(
                    next_server_socket,
                    next_client_address,
                    HitDirection::AcceptExpected(client_key),
                    Duration::from_secs(15),
                ),
                client_handover.open(
                    next_client_socket,
                    next_server_address,
                    HitDirection::Dial(server_key),
                    Duration::from_secs(15),
                ),
            );
            let next_server = next_server.expect("the released slot serves the hit");
            let next_client = next_client.expect("the hit session of the dial side");
            sender.send(next_server).await.unwrap();
            let payload = b"released-slot-hit-echo";
            let answer = tokio::select! {
                result = &mut run => panic!("Server loop ended during echo: {result:?}"),
                answer = tokio::time::timeout(Duration::from_secs(10), async {
                    let mut stream = next_client.open_stream().await.unwrap();
                    stream.write_all(payload).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut answer = Vec::new();
                    stream.read_to_end(&mut answer).await.unwrap();
                    answer
                }) => answer.unwrap(),
            };
            assert_eq!(answer.as_slice(), payload, "the hit echoes exactly");
            assert_eq!(hit_rx.recv().await, Some(()), "the echo reaches target");
            assert_eq!(admitted_native(&log), 2, "the hit was admitted");
            let _ = stop.send(());
            tokio::time::timeout(Duration::from_secs(10), &mut run)
                .await
                .expect("run exits after shutdown")
                .expect("run succeeds");
            drop(next_client);
        }
        server.shutdown().await.unwrap();
        assert_eq!(
            target.await.unwrap(),
            b"released-slot-hit-echo".to_vec(),
            "the target echoed the hit payload"
        );
        drop(transit);
    })
    .await
    .expect("held-slot deadline");
}
