//! Case (d) of leaf YGG-ACCEPT-1: a real hit Session is admitted through the
//! unchanged accept loop while a Yggdrasil handshake is parked, then the same
//! Ygg dial completes with a byte-exact stream echo.

use super::super::fixtures::{
    ROLE_BUDGET, bootstrap_v4, echo_target, identity, probe_claim_free, role_logs,
    server_role_config_without_relay, start_listener, tuned_policy,
};
use crate::identity::{Identity, PeerKey};
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::network::{Allowlist, Handover, HitDirection, Limits, YggEndpoint};
use crate::path::PathKind;
use crate::startup::role::{RoleEvent, ServerRole};
use iroh_base::PublicKey;
use shaar_ygg::{YggBridge, YggConfig, YggTransport};
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;

// ---------------------------------------------------------------------------
// Case (d) — YGG-ACCEPT-WRITE: a real hit Session is admitted through the
// UNCHANGED accept loop (drive_loop) while a Yggdrasil handshake is parked,
// then the same Ygg dial completes with a byte-exact stream echo. Cohort
// (seed discipline): server 0x41, transit 0x42, Ygg dial client 0x43, hit
// dial side 0x44, hit accept side 0x45.
// ---------------------------------------------------------------------------
const HIT_YGG_SERVER: u8 = 0x41;
const HIT_YGG_TRANSIT: u8 = 0x42;
const HIT_YGG_CLIENT: u8 = 0x43;
const HIT_DIAL: u8 = 0x44;
const HIT_ACCEPT: u8 = 0x45;
const HIT_YGG_BUDGET: Duration = Duration::from_secs(120);

fn hit_key(seed: u8) -> PublicKey {
    identity(seed).transport_key().public()
}

/// One loopback UDP socket for the real hit trial (`hit/handover_tests.rs`
/// fixture pattern; no fake sessions).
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
        // The server allowlist admits the Ygg client AND the hit dial peer,
        // so the injected, real authenticated hit session comes from an
        // allowlisted peer.
        let allowlist = Allowlist::new(&[
            PeerKey::from_iroh(ygg_key),
            PeerKey::from_iroh(hit_key(HIT_DIAL)),
        ])
        .expect("fixture allowlist");
        let mut role = ServerRole::with_events(
            server_config,
            server_identity,
            allowlist,
            Limits::new(4).expect("fixture limits"),
            tuned_policy(),
            server_log.clone(),
        )
        .expect("fixture server role");
        tokio::time::timeout(ROLE_BUDGET, role.start())
            .await
            .expect("server startup deadline")
            .expect("the relay-less composition goes live");

        // SEAM (`server_seams.rs`): the accept loop stays unchanged — only
        // the hit channel's sender is put under test control, and the
        // responder slot is pre-claimed so `run` spawns no second responder.
        let hits = role
            .install_test_hits_for_tests()
            .expect("the live role installs test-controlled hits");
        let mut parked = role
            .ygg_parked_for_tests()
            .expect("the live role holds the Ygg payload pair");

        // Deterministic case gate: handshakes parked AFTER this installation
        // await the release before their completion is polled, so the Native
        // hit admission below is observed BEFORE the same Ygg accept can
        // complete — the gate, not polling discipline, provides the ordering.
        let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
        role.ygg_install_release_gate_for_tests(gate_rx)
            .expect("the live role installs the Ygg release gate");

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

        // Ygg PENDING gate: the dial and the client pump run only until the
        // server's parked mirror reports the parked handshake; the release
        // gate (installed above) then keeps the parked handshake gated
        // through the hit phase regardless of polling. The client answers
        // nothing, so the parked attempt cannot complete: parked == 1 is
        // pending.
        let mut connect = Box::pin(client.connect(server_transport_key));
        let mut stop = Box::pin(async move {
            let _ = stop_rx.await;
        });
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::select! {
                biased;
                () = async { let _ = parked.wait_for(|count| *count >= 1).await; } => {}
                result = &mut connect => {
                    panic!("the dial completed before the server parked it: {result:?}")
                }
                result = client_pump.run() => panic!("client writer stopped: {result:?}"),
                result = async { role.run(&mut stop.as_mut()).await } => {
                    panic!("the role ended while parking the Ygg handshake: {result:?}")
                }
            }
        })
        .await
        .expect("the server parks the Ygg handshake");
        assert_eq!(*parked.borrow(), 1, "one Ygg handshake is parked");
        // Real hit pair over loopback UDP; the accept-side session is
        // delivered through the seam into the unchanged loop.
        let (accept_socket, accept_address) = hit_socket().await;
        let (dial_socket, dial_address) = hit_socket().await;
        let hit_pair = |dial_side: u8, accept_side: u8| {
            Handover::new(
                &identity(dial_side),
                &[hit_key(accept_side)],
                Limits::new(2).unwrap(),
                Arc::new(tokio::sync::Semaphore::new(2)),
            )
        };
        let (hit_session, hit_dial_session) =
            tokio::time::timeout(Duration::from_secs(30), async {
                let accept = hit_pair(HIT_ACCEPT, HIT_DIAL);
                let dial = hit_pair(HIT_DIAL, HIT_ACCEPT);
                let (accepted, dialed) = tokio::join!(
                    async {
                        accept
                            .open(
                                accept_socket,
                                dial_address,
                                HitDirection::Accept,
                                Duration::from_secs(15),
                            )
                            .await
                            .expect("the hit accept side opens")
                    },
                    async {
                        dial.open(
                            dial_socket,
                            accept_address,
                            HitDirection::Dial(hit_key(HIT_ACCEPT)),
                            Duration::from_secs(15),
                        )
                        .await
                        .expect("the hit dial side opens")
                    }
                );
                // The real hit dial Session stays alive through the case: it is
                // returned (not dropped here) so its Drop does not send a QUIC
                // close that could tear down the server-side hit Session before
                // the role admits it.
                (accepted, dialed)
            })
            .await
            .expect("the real hit pair opens within the deadline");
        assert_eq!(
            hit_session.peer_id(),
            PeerKey::from_iroh(hit_key(HIT_DIAL)),
            "real hit peer"
        );
        assert_eq!(*parked.borrow(), 1, "still parked while the hit opens");
        hits.send(hit_session)
            .await
            .expect("the unchanged accept loop takes the hit session");

        // The Native hit is admitted THROUGH drive_loop while the Ygg
        // handshake stays parked (the role is the only thing driven here).
        let native_admitted =
            |event: &RoleEvent| matches!(event, RoleEvent::SessionAdmitted(PathKind::Native));
        let event = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::select! {
                event = server_log.wait(&native_admitted) => event,
                result = async { role.run(&mut stop.as_mut()).await } => {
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

        // Only after the observed Native hit event: release the Ygg gate so
        // the SAME parked handshake can complete on the same dial.
        gate_tx.send_replace(true);

        // The SAME dial then completes against the parked accept, and the Ygg
        // session carries an exact stream echo through the role's real target.
        let ygg_admitted =
            |event: &RoleEvent| matches!(event, RoleEvent::SessionAdmitted(PathKind::Yggdrasil));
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
                    result = async { role.run(&mut stop.as_mut()).await } => {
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
            // The pinned connect holds a shared borrow of the client
            // endpoint; release it before the mutable client close below.
            drop(connect);
            // Real loopback app/bridge pair: the app half of the pair writes
            // the payload and half-closes, while `forward` drives the session's
            // public forwarding API against the bridge half — no raw QUIC
            // field access (Session.connection is pub(super) to
            // crate::network::session, not visible to sibling test modules).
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
                result = async { role.run(&mut stop.as_mut()).await } => {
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

        // The exact Ygg echo is done: now release the dial-side hit Session
        // (kept alive through the case) so its Drop sends the QUIC close
        // before the role shutdowns below.
        hit_dial_session.close();

        // Joined, truthful shutdowns; the hit channel sender drops first, so
        // the loop's hit arm ends with the production close.
        drop(hits);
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
