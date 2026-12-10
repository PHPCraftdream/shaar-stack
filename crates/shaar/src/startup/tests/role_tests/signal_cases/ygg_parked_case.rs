//! Case (d) of leaf YGG-ACCEPT-1: a real hit Session is admitted through the
//! unchanged accept loop while a Yggdrasil handshake is parked, then the same
//! Ygg dial completes with a byte-exact stream echo.

use super::super::fixtures::{
    ROLE_BUDGET, bootstrap_v4, echo_target, identity, probe_claim_free, role_logs,
    server_role_config_without_relay, start_listener, tuned_policy,
};
use super::hit_cases::{BUDGET, key, production_sink_while_running, server, socket};
use crate::identity::{Identity, PeerKey};
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::network::{
    Allowlist, Handover, HitDirection, Limits, NetworkError, Session, YggEndpoint,
};
use crate::path::PathKind;
use crate::startup::role::server_close;
use crate::startup::role::{RoleEvent, RoleEventLog, ServerRole};
use iroh_base::PublicKey;
use shaar_ygg::{YggBridge, YggConfig, YggTransport};
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, oneshot};

// Case (d) — YGG-ACCEPT-WRITE: a real hit Session is admitted through the
// UNCHANGED accept loop (drive_loop) while a Yggdrasil handshake is parked,
// then the same Ygg dial completes with a byte-exact stream echo. Cohort
// (seed discipline): server 0x41, transit 0x42, Ygg dial client 0x43, hit
// dial side 0x44; the hit accept side is the ACTUAL Server identity above.
const HIT_YGG_SERVER: u8 = 0x41;
const HIT_YGG_TRANSIT: u8 = 0x42;
const HIT_YGG_CLIENT: u8 = 0x43;
const HIT_DIAL: u8 = 0x44;
const HIT_YGG_BUDGET: Duration = Duration::from_secs(120);

fn hit_key(seed: u8) -> PublicKey {
    identity(seed).transport_key().public()
}

/// One loopback UDP socket for the real hit trial (`hit/handover_tests.rs` pattern).
async fn hit_socket() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("hit socket binds");
    let SocketAddr::V4(address) = socket.local_addr().expect("bound hit address") else {
        unreachable!("the hit socket binds IPv4");
    };
    (socket, address)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hit_session_is_admitted_while_ygg_handshake_parks_then_the_ygg_dial_echoes() {
    tokio::time::timeout(HIT_YGG_BUDGET, async {
        let service_peer = LoopbackPeer::bind().await;
        let (transit, transit_port) = start_listener(HIT_YGG_TRANSIT).await;
        let transit_uri = format!("tcp://127.0.0.1:{transit_port}");
        let (echo, echo_address) = echo_target().await;
        let server_identity: &'static Identity = Box::leak(Box::new(identity(HIT_YGG_SERVER)));
        let ygg_identity: &'static Identity = Box::leak(Box::new(identity(HIT_YGG_CLIENT)));
        let ygg_key = PublicKey::from_bytes(&ygg_identity.public_key_bytes()).expect("fixture key");
        let server_transport_key = hit_key(HIT_YGG_SERVER);
        let server_config = server_role_config_without_relay(
            echo_address,
            bootstrap_v4(&service_peer),
            &transit_uri,
            "standby",
        );

        // Retained relay-less server role over the real transit.
        let (server_log, _drain) = role_logs();
        let (stop_tx, stop_rx) = oneshot::channel();
        // The server allowlist admits the Ygg client AND the hit dial peer.
        let allowlist = Allowlist::new(&[
            PeerKey::from_iroh(ygg_key),
            PeerKey::from_iroh(hit_key(HIT_DIAL)),
        ])
        .expect("fixture allowlist");
        let mut role = ServerRole::with_events(
            server_config,
            server_identity,
            allowlist,
            // One permit: the real Server role keeps its production limit of 1
            // on the shared native/Ygg admission pool, so the hit session must
            // release its slot before the parked Ygg handshake can be admitted.
            Limits::new(1).expect("fixture limits"),
            tuned_policy(),
            server_log.clone(),
        )
        .expect("fixture server role");
        tokio::time::timeout(ROLE_BUDGET, role.start())
            .await
            .expect("server startup deadline")
            .expect("the relay-less composition goes live");

        // Finding 4: NO test receiver is installed — `run` keeps its production
        // hit receiver; the test drives the captured PRODUCTION `HitSink`.
        let mut parked = role
            .ygg_parked_for_tests()
            .expect("the live role holds the Ygg payload pair");

        // Deterministic case gate: handshakes parked AFTER this installation await the
        // release before completion is polled, so the ordering is the gate's, not polling's.
        let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
        role.ygg_install_release_gate_for_tests(gate_rx)
            .expect("the live role installs the Ygg release gate");

        // The role's production admission pool and native port, captured
        // before the single pinned `run` future borrows the role (Finding 6).
        let server_slots = role
            .admission_slots_for_tests()
            .expect("the live role exposes its production admission pool");
        let native_port = role
            .native_addr()
            .expect("the live role holds its native endpoint")
            .port();
        // Request the Finding 4 capture BEFORE the first `run` poll (this case polls
        // `run` before waiting for the sink).
        server_close::request_production_hit_sink_capture_for_tests(native_port);

        // Real Yggdrasil client endpoint over the same real transit.
        let client_transport = YggTransport::start(YggConfig {
            seed: [HIT_YGG_CLIENT; 32],
            listen: vec![],
            peers: vec![transit_uri.clone()],
            allowed_public_keys: Vec::new(),
            group_password: None,
        })
        .await
        .expect("fixture Ygg client transport");
        let client_bridge = YggBridge::new(client_transport, [server_identity.public_key_bytes()]);
        let allowlist =
            Allowlist::new(&[PeerKey::from_iroh(server_transport_key)]).expect("fixture allowlist");
        let (mut client, mut client_pump) = YggEndpoint::bind(
            ygg_identity,
            &client_bridge,
            allowlist,
            Limits::new(2).unwrap(),
        )
        .await
        .expect("fixture Ygg client endpoint");

        // Ygg PENDING gate: the dial and client pump run only until the parked
        // handshake reports, then the release gate keeps it gated through the
        // hit phase; the client answers nothing, so parked == 1 is pending.
        let mut connect = Box::pin(client.connect(server_transport_key));
        // ONE pinned `run` future for the whole case (Finding 6): every phase selects
        // the SAME future, so responders spawn once; it lives in a scoped block.
        {
            let mut stop = std::pin::pin!(async move {
                let _ = stop_rx.await;
            });
            let mut run = std::pin::pin!(role.run(&mut stop));
            tokio::time::timeout(Duration::from_secs(30), async {
                tokio::select! {
                    biased;
                    () = async { let _ = parked.wait_for(|count| *count >= 1).await; } => {}
                    result = &mut connect => {
                        panic!("the dial completed before the server parked it: {result:?}")
                    }
                    result = client_pump.run() => panic!("client writer stopped: {result:?}"),
                    result = &mut run => {
                        panic!("the role ended while parking the Ygg handshake: {result:?}")
                    }
                }
            })
            .await
            .expect("the server parks the Ygg handshake");
            assert_eq!(*parked.borrow(), 1, "one Ygg handshake is parked");
            // The PRODUCTION `HitSink` that `spawn_responders` built on `run`'s
            // first poll, taken from the cfg(test) capture seam (Finding 4).
            let sink = production_sink_while_running(&mut run, native_port).await;
            // Real hit pair over loopback UDP; the accept side is the ACTUAL Server
            // identity via the PRODUCTION `HitSink` bound to the role's shared pool (B1).
            let (accept_socket, accept_address) = hit_socket().await;
            let (dial_socket, dial_address) = hit_socket().await;
            let dial_handover = Handover::new(
                &identity(HIT_DIAL),
                &[server_transport_key],
                Limits::new(1).unwrap(),
                Arc::new(tokio::sync::Semaphore::new(1)),
            );
            let (accepted, hit_dial_session) =
                tokio::time::timeout(Duration::from_secs(30), async {
                    let (accepted, dialed) = tokio::join!(
                        sink.deliver(
                            accept_socket,
                            dial_address,
                            HitDirection::AcceptExpected(hit_key(HIT_DIAL)),
                        ),
                        async {
                            dial_handover
                                .open(
                                    dial_socket,
                                    accept_address,
                                    HitDirection::Dial(server_transport_key),
                                    Duration::from_secs(15),
                                )
                                .await
                                .expect("the hit dial side opens")
                        }
                    );
                    // The real hit dial Session stays alive until AFTER the hit is
                    // admitted: dropping it earlier would send a QUIC close that
                    // could tear down the server-side hit Session before the role
                    // admits it (shared pool limit 1; released after admission).
                    (accepted, dialed)
                })
                .await
                .expect("the real hit pair opens within the deadline");
            assert!(
                accepted,
                "the hit was delivered through the PRODUCTION sink into the production receiver"
            );
            assert_eq!(
                hit_dial_session.peer_id(),
                PeerKey::from_iroh(server_transport_key),
                "real hit peer"
            );
            assert_eq!(*parked.borrow(), 1, "still parked while the hit opens");

            // The Native hit is admitted THROUGH drive_loop while the Ygg
            // handshake stays parked (the role is the only thing driven here).
            let native_admitted =
                |event: &RoleEvent| matches!(event, RoleEvent::SessionAdmitted(PathKind::Native));
            let event = tokio::time::timeout(Duration::from_secs(30), async {
                tokio::select! {
                    event = server_log.wait(&native_admitted) => event,
                    result = &mut run => {
                        panic!("the role ended while admitting the hit: {result:?}")
                    }
                }
            })
            .await
            .expect("the hit session is admitted within the deadline");
            assert_eq!(event, RoleEvent::SessionAdmitted(PathKind::Native));
            assert_eq!(
                *parked.borrow(),
                1,
                "the Ygg handshake stayed parked through the hit admission"
            );

            // The shared production pool has limit 1 and the admitted hit Session holds
            // its permit: release it BEFORE the Ygg gate opens so the SAME permit is taken.
            hit_dial_session.close();
            // Bounded, observable slot-return wait (Finding 6).
            tokio::time::timeout(Duration::from_secs(30), async {
                while server_slots.available_permits() != 1 {
                    tokio::select! {
                        biased;
                        result = &mut run => {
                            panic!("the role ended while the hit slot drains: {result:?}")
                        }
                        _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                    }
                }
            })
            .await
            .expect("the released hit frees the shared admission permit");

            // Only after the observed Native hit event AND the freed permit: release
            // the Ygg gate so the SAME parked handshake can complete on the same dial.
            gate_tx.send_replace(true);

            // The SAME dial then completes against the parked accept, and the Ygg
            // session carries an exact stream echo through the role's real target.
            let ygg_admitted = |event: &RoleEvent| {
                matches!(event, RoleEvent::SessionAdmitted(PathKind::Yggdrasil))
            };
            let payload: Vec<u8> = (0..64 * 1024)
                .map(|i| u8::try_from(i % 251).unwrap())
                .collect();
            tokio::time::timeout(Duration::from_secs(45), async {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut admitted_seen = false;
            let outcome = loop {
                tokio::select! {
                    biased;
                    result = &mut connect => break result,
                    result = client_pump.run() => panic!("client writer stopped: {result:?}"),
                    _ = server_log.wait(&ygg_admitted), if !admitted_seen => admitted_seen = true,
                    result = &mut run => {
                        panic!("the role ended during the Ygg exchange: {result:?}")
                    }
                }
            };
            let connected = outcome.expect("the parked Ygg handshake completes on the same dial");
            assert_eq!(
                connected.peer_id(),
                PeerKey::from_iroh(server_transport_key),
                "Ygg dial peer"
            );
            // The SAME production pool has limit 1: the admitted, still-alive
            // Ygg session now HOLDS the last slot (Finding 4 oracle).
            assert_eq!(
                server_slots.available_permits(),
                0,
                "the admitted real Ygg session holds the production pool's last slot"
            );
            // Finding 4: cross-carrier contention while the REAL Ygg session
            // owns the last slot — a real hit attempt through the SAME
            // production `HitSink` must fail as a capacity delivery, not steal
            // the Ygg permit into a Native admission (production sink handover).
            let native_admissions_before = admitted_native(&server_log);
            let (contention_accept_socket, contention_accept_address) = hit_socket().await;
            let (contention_dial_socket, contention_dial_address) = hit_socket().await;
            let contention_handover = Handover::new(
                &identity(HIT_DIAL),
                &[server_transport_key],
                Limits::new(1).unwrap(),
                Arc::new(tokio::sync::Semaphore::new(1)),
            );
            let (contention_delivered, contention_client) = tokio::time::timeout(
                Duration::from_secs(30),
                tokio::join!(
                    sink.deliver(
                        contention_accept_socket,
                        contention_dial_address,
                        HitDirection::AcceptExpected(hit_key(HIT_DIAL)),
                    ),
                    contention_handover.open(
                        contention_dial_socket,
                        contention_accept_address,
                        HitDirection::Dial(server_transport_key),
                        Duration::from_secs(15),
                    ),
                ),
            )
            .await
            .expect("the contending hit attempt completes within the deadline");
            assert!(
                !contention_delivered,
                "the production sink refuses the hit while the Ygg session holds \
                 the last slot"
            );
            // The client side ends robustly whatever the server's refusal shape.
            match contention_client {
                Err(_) => {}
                Ok(session) => {
                    let closed = tokio::time::timeout(Duration::from_secs(10), session.closed())
                        .await
                        .expect("the contending client session ends within the deadline");
                    assert!(
                        matches!(closed, NetworkError::Closed),
                        "the contending client session is closed: {closed:?}"
                    );
                }
            }
            assert_eq!(
                server_slots.available_permits(),
                0,
                "the Ygg session still holds the production pool's last slot after \
                 the refused hit"
            );
            assert_eq!(
                admitted_native(&server_log),
                native_admissions_before,
                "the contending hit admitted no additional Native session while \
                 Ygg holds the last slot"
            );
            // The pinned connect holds a shared borrow of the client
            // endpoint; release it before the mutable client close below.
            drop(connect);
            // Real loopback app/bridge pair: the app half of the pair writes
            // the payload and half-closes, while `forward` drives the session's
            // public forwarding API against the bridge half — no raw QUIC field
            // access (Session.connection is pub(super) to crate::network::session).
            let app_listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("case (d) app listener binds loopback");
            let app_address = app_listener.local_addr().expect("app listener address");
            let bridge = TcpStream::connect(app_address)
                .await
                .expect("case (d) bridge connects to the app listener");
            let application = async {
                let (mut app, _) = app_listener.accept().await.expect("app accepts the bridge");
                app.write_all(&payload)
                    .await
                    .expect("app writes the payload");
                app.shutdown().await.expect("app half-closes");
                let mut echoed = Vec::new();
                app.read_to_end(&mut echoed)
                    .await
                    .expect("app reads the echo to the end");
                assert_eq!(echoed.as_slice(), payload.as_slice(), "byte-exact Ygg echo");
            };
            let exchange = async {
                let (forwarded, ()) = tokio::join!(connected.forward(bridge), application);
                forwarded.expect("case (d) forwards through the Ygg session")
            };
            let forwarded = tokio::select! {
                forwarded = exchange => forwarded,
                result = client_pump.run() => panic!("client writer stopped: {result:?}"),
                result = &mut run => {
                    panic!("the role ended during the echo: {result:?}")
                }
            };
            // The session is released before the mutable client close below.
            drop(connected);
            let size = u64::try_from(payload.len()).expect("payload length fits u64");
            assert_eq!(forwarded.to_peer, size, "forwarded byte count to the peer");
            assert_eq!(forwarded.from_peer, size, "echoed byte count from the peer");
        })
        .await
        .expect("the Ygg admission and echo complete within the deadline");
            assert!(
                server_log.find(&ygg_admitted).is_some(),
                "the parked handshake was admitted as Yggdrasil"
            );
            assert_eq!(
                echo.count(),
                1,
                "one echo-target connection served the Ygg stream"
            );
            // The test's sink clone dies with the scoped block; the responder holds its own.
        }

        // Joined, truthful shutdowns; the production close aborts and joins the responder.
        let _ = stop_tx.send(());
        tokio::time::timeout(ROLE_BUDGET, async {
            let client_close = async {
                let closed = client.close(&mut client_pump).await;
                client_pump.close().await.ok();
                closed
            };
            let (role_closed, client_closed) = tokio::join!(role.shutdown(), client_close);
            role_closed.expect("the role joined shutdown succeeds");
            client_closed.expect("the client closes truthfully");
        })
        .await
        .expect("close deadline");
        client_bridge
            .close()
            .await
            .expect("the client bridge closes");
        probe_claim_free(HIT_YGG_CLIENT, "hit-ygg client claim released").await;
        transit.close().await.expect("the owned transit closes");
        echo.close().await;
        probe_claim_free(HIT_YGG_SERVER, "hit-ygg server claim released").await;
        probe_claim_free(HIT_YGG_TRANSIT, "hit-ygg transit claim released").await;
    })
    .await
    .expect("case (d) completes within the hit-ygg budget");
}

/// The admitted count of `Native` sessions in the log so far.
fn admitted_native(log: &RoleEventLog) -> usize {
    log.snapshot()
        .iter()
        .filter(|event| **event == RoleEvent::SessionAdmitted(PathKind::Native))
        .count()
}

/// One real hit handshake pair: the Server side accepts over its socket, the client dials the
/// Server key over its own.
async fn open_hit_pair(
    server_handover: &Handover,
    client_handover: &Handover,
    server_key: PublicKey,
    expected_client: PublicKey,
) -> (Result<Session, NetworkError>, Result<Session, NetworkError>) {
    let (server_socket, server_address) = socket().await;
    let (client_socket, client_address) = socket().await;
    tokio::join!(
        server_handover.open(
            server_socket,
            client_address,
            HitDirection::AcceptExpected(expected_client),
            Duration::from_secs(15),
        ),
        client_handover.open(
            client_socket,
            server_address,
            HitDirection::Dial(server_key),
            Duration::from_secs(15),
        ),
    )
}

/// B1 shared capacity at cap one, forward order: the queued hit consumes the role's actual
/// production admission pool before `run` even admits it, a second hit is refused before
/// delivery, and the released slot serves the next properly bound peer with an exact echo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_hit_occupies_the_roles_last_live_slot() {
    tokio::time::timeout(BUDGET, async {
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_address = target_listener.local_addr().unwrap();
        let (target_tx, mut target_rx) = tokio::sync::mpsc::channel(2);
        // The echo children are OWNED by the target task's JoinSet, never detached
        // (Finding 5): the stop oneshot ends the loop; the task aborts and joins them.
        let (target_stop, target_stop_rx) = oneshot::channel::<()>();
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
            // Graceful stop: every owned child is aborted and joined.
            children.abort_all();
            while children.join_next().await.is_some() {}
        });
        let (mut server, log, server_identity, client_identity, transit) =
            server(target_address, 0x30, 0xF5, 0x40, false, None).await;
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
            Arc::new(Semaphore::new(2)),
        );
        let (first_server, first_client) =
            open_hit_pair(&server_handover, &client_handover, server_key, client_key).await;
        let first_server = first_server.expect("first Server hit session");
        let first_client = first_client.expect("first client hit session");
        assert_eq!(
            slots.available_permits(),
            0,
            "the queued hit occupies the role's last live slot before `run` admits it"
        );
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        sender.send(first_server).await.unwrap();
        server.install_hit_receiver_for_tests(receiver).unwrap();
        // Real shared-pool cross-carrier check while the hit is QUEUED, before the
        // loop is ever polled: a real client endpoint dials the role's OWN native
        // address while the SEAM (`native_accept_for_tests`) awaits the production
        // endpoint's accept, which must refuse the genuine native client with
        // `NetworkError::Capacity`; the refused client ends terminal.
        let native_address = SocketAddr::from((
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
        .expect("the native client endpoint binds");
        let (accept_outcome, connect_outcome) =
            tokio::time::timeout(Duration::from_secs(20), async {
                tokio::join!(
                    server.native_accept_for_tests(),
                    native_client.connect(server_key, native_address),
                )
            })
            .await
            .expect("the queued-slot native refusal completes within the deadline");
        assert!(
            matches!(accept_outcome, Err(NetworkError::Capacity)),
            "the production endpoint refuses the native accept while the hit is \
             queued: {accept_outcome:?}"
        );
        match connect_outcome {
            Err(_) => {}
            Ok(session) => session.close(),
        }
        assert!(
            target_rx.try_recv().is_err(),
            "the queued-slot refusal reaches no target"
        );
        assert_eq!(
            slots.available_permits(),
            0,
            "the queued hit still holds the role's pool"
        );
        // The refused native client endpoint is released before `run` admits
        // the queued hit; the role's OWN endpoint (and shared pool) is untouched.
        native_client
            .close()
            .await
            .expect("the native client endpoint closes");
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
            assert_eq!(
                first_target_event,
                Some(()),
                "the queued hit was handled by a real listener accept"
            );
            assert_eq!(
                admitted_native(&log),
                1,
                "the queued hit was admitted with the slot it already held"
            );
            let (second_server, second_client) =
                open_hit_pair(&server_handover, &client_handover, server_key, client_key).await;
            assert!(
                matches!(second_server, Err(NetworkError::Capacity)),
                "the cap-one pool refuses the second hit before delivery"
            );
            match second_client {
                Err(_) => {}
                Ok(session) => session.close(),
            }
            assert!(target_rx.try_recv().is_err(), "no second target connection");
            assert_eq!(admitted_native(&log), 1, "no second admission at cap=1");
            // Release: close the held stream, request the peer close while the
            // client's socket is still attached, and watch the slot return
            // while the loop is driven.
            drop(held_stream);
            first_client.close();
            tokio::time::timeout(Duration::from_secs(10), async {
                while slots.available_permits() == 0 {
                    tokio::select! {
                        result = &mut run => panic!("release loop ended: {result:?}"),
                        _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                    }
                }
            })
            .await
            .expect("the ended hit session returns its slot");
            // The released slot serves the next properly bound peer, not another.
            let (third_server, third_client) =
                open_hit_pair(&server_handover, &client_handover, server_key, client_key).await;
            let third_server = third_server.expect("the released slot serves the next peer");
            let third_client = third_client.expect("the next peer's hit session");
            sender.send(third_server).await.unwrap();
            let payload = b"released-slot-exact-echo";
            let answer = tokio::select! {
                result = &mut run => panic!("Server loop ended during echo: {result:?}"),
                answer = tokio::time::timeout(Duration::from_secs(10), async {
                    let mut stream = third_client.open_stream().await.unwrap();
                    stream.write_all(payload).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut answer = Vec::new();
                    stream.read_to_end(&mut answer).await.unwrap();
                    answer
                }) => answer.unwrap(),
            };
            assert_eq!(answer.as_slice(), payload, "the replacement echoes exactly");
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(10), target_rx.recv())
                    .await
                    .expect("the target event arrives within the deadline"),
                Some(()),
                "the echo reaches target"
            );
            assert_eq!(admitted_native(&log), 2, "the replacement was admitted");
            let _ = stop.send(());
            tokio::time::timeout(Duration::from_secs(10), &mut run)
                .await
                .expect("run exits after shutdown")
                .expect("run succeeds");
            third_client.close();
        }
        server.shutdown().await.unwrap();
        transit
            .close()
            .await
            .expect("the owned transit closes explicitly");
        let _ = target_stop.send(());
        tokio::time::timeout(Duration::from_secs(10), target)
            .await
            .expect("the target listener stops and joins its children in time")
            .expect("the target loop task");
    })
    .await
    .expect("queued-slot deadline");
}
