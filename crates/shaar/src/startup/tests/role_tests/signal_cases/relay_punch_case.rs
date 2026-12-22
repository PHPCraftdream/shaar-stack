//! Leaf L4b acceptance role test: two composed roles with a pinned relay coordinate a NAT punch
//! over the authenticated carrier link's side channel and carry one exact TCP echo over the
//! resulting direct (Native) session.
//!
//! Fake-NAT setup as in the Yggdrasil case: the server's punch seam supplies the mapped endpoint
//! its Answer carries, the exchange and probes stay production code. The Client has no direct
//! candidate and a silent Mainline bootstrap, so its only routes are the relay negotiation and
//! the punch. The punch counter proves which one produced the session: on loopback the relay
//! negotiation would reach a Native route too, so the route event alone proves nothing.
//!
//! The second case changes the allowed keys of such a Server while it runs: which of them its
//! carrier still links. The third removes a key of a live Server and allows it again: the punch
//! channel of that key is silent in between and serves it again afterwards.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use iroh_base::PublicKey;
use shaar_p2p::RelayAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::identity::{Identity, PeerKey};
use crate::network::signaling::punch::{
    CarrierPunch, EndReason, carrier_punched_for_tests, client_attempt_reasoned,
};
use crate::network::{Allowlist, Limits, NetworkError, RelayFixture, Session, SignaledEndpoint};
use crate::path::PathKind;
use crate::startup::role::server_close::set_punch_candidates_for_tests;
use crate::startup::role::{ClientRole, RoleEvent, ServerRole};

use super::super::fixtures::{
    ROLE_BUDGET, client_role_config, echo_target, forward_and_echo, identity, probe_claim_free,
    pub_key_hex, role_logs, server_role_config, start_listener, tuned_policy,
};

// Seeds unused anywhere else in this binary (the key claim is process-wide).
const RELAY_PUNCH_SERVICE: u8 = 0x24;
const RELAY_PUNCH_CLIENT: u8 = 0x25;
const RELAY_PUNCH_TRANSIT: u8 = 0x26;
/// One dial attempt resolves for up to 5 s against the silent bootstrap, punches for half of the
/// rest, and a second attempt (`max_attempts: 2`) is the retry reserve.
const RELAY_PUNCH_BUDGET: Duration = Duration::from_secs(90);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pinned_relay_composition_punches_a_direct_session_over_the_carrier() {
    tokio::time::timeout(RELAY_PUNCH_BUDGET, async {
        let fixture = RelayFixture::start().await;
        let relay_id = fixture.address.peer_id().to_string();
        let relay_address = fixture.address.socket_addr();
        let (transit, transit_port) = start_listener(RELAY_PUNCH_TRANSIT).await;
        let transit_uri = format!("tcp://127.0.0.1:{transit_port}");
        let (echo, echo_address) = echo_target().await;

        // A bound and dropped UDP socket: a bootstrap that never answers.
        let dead_bootstrap = {
            let socket =
                std::net::UdpSocket::bind("127.0.0.1:0").expect("dead bootstrap binds loopback");
            match socket.local_addr().expect("dead bootstrap address") {
                SocketAddr::V4(address) => address,
                SocketAddr::V6(_) => panic!("loopback bootstrap binds IPv4"),
            }
        };

        let server_identity = identity(RELAY_PUNCH_SERVICE);
        let client_identity = identity(RELAY_PUNCH_CLIENT);
        let client_key =
            PublicKey::from_bytes(&client_identity.public_key_bytes()).expect("fixture client key");
        let server_config = server_role_config(
            echo_address,
            dead_bootstrap,
            &relay_id,
            relay_address,
            &transit_uri,
            "signal",
        );
        let client_config = client_role_config(
            &pub_key_hex(&server_identity),
            dead_bootstrap,
            &relay_id,
            relay_address,
            &transit_uri,
            "signal",
            None,
        );

        let (server_log, client_log) = role_logs();
        let mut server_role = ServerRole::with_events(
            server_config,
            &server_identity,
            Allowlist::new(&[PeerKey::from_iroh(client_key)]).expect("fixture allowlist"),
            Limits::new(4).expect("fixture limits"),
            tuned_policy(),
            server_log.clone(),
        )
        .expect("server role builds");
        let (server_stop, server_stop_rx) = oneshot::channel();
        tokio::time::timeout(ROLE_BUDGET, server_role.start())
            .await
            .expect("server start completes within the budget")
            .expect("server role starts");

        // Fake-NAT seam for THIS server: the Answer carries loopback plus the real bound port.
        let server_native = server_role
            .native_addr()
            .expect("started server reports its native bound address");
        set_punch_candidates_for_tests(
            server_native.port(),
            vec![SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                server_native.port(),
            ))],
        );

        let mut client_role = ClientRole::with_events(
            client_config,
            &client_identity,
            Limits::new(4).expect("fixture limits"),
            tuned_policy(),
            client_log.clone(),
        )
        .expect("client role builds");
        let (client_stop, client_stop_rx) = oneshot::channel();
        tokio::time::timeout(ROLE_BUDGET, client_role.start())
            .await
            .expect("client start completes within the budget")
            .expect("client role starts");

        let punched_before = carrier_punched_for_tests();
        {
            let mut server_shutdown = std::pin::pin!(async move {
                let _ = server_stop_rx.await;
            });
            let mut server_run = std::pin::pin!(server_role.run(&mut server_shutdown));
            let mut client_shutdown = std::pin::pin!(async move {
                let _ = client_stop_rx.await;
            });
            let mut client_run = std::pin::pin!(client_role.run(&mut client_shutdown));

            let route_active_native =
                |event: &RoleEvent| matches!(event, RoleEvent::RouteActive(PathKind::Native));
            let route = tokio::time::timeout(ROLE_BUDGET, async {
                tokio::select! {
                    result = &mut server_run => {
                        panic!("server ended awaiting the punch route: {result:?}")
                    }
                    result = &mut client_run => {
                        panic!("client ended awaiting the punch route: {result:?}")
                    }
                    event = client_log.wait(&route_active_native) => event,
                }
            })
            .await
            .expect("the client establishes a native route within the budget");
            assert_eq!(route, RoleEvent::RouteActive(PathKind::Native));
            assert!(
                carrier_punched_for_tests() > punched_before,
                "the native session came from the carrier punch, not from the relay negotiation"
            );

            let listener_ready = |event: &RoleEvent| matches!(event, RoleEvent::ListenerReady(_));
            let listener_address = client_log
                .find(&listener_ready)
                .map(|event| match event {
                    RoleEvent::ListenerReady(address) => address,
                    other => panic!("unexpected listener event: {other:?}"),
                })
                .expect("client listener became ready before dialing");
            tokio::time::timeout(ROLE_BUDGET, async {
                forward_and_echo(
                    listener_address,
                    b"shaar-l4b-punch",
                    &mut server_run,
                    &mut client_run,
                    "relay punch",
                )
                .await;
            })
            .await
            .expect("the forwarded echo completes within the budget");
            assert_eq!(echo.count(), 1, "one exact echo over the punched session");

            let _ = server_stop.send(());
            let _ = client_stop.send(());
            let mut server_done = false;
            let mut client_done = false;
            tokio::time::timeout(ROLE_BUDGET, async {
                while !server_done || !client_done {
                    tokio::select! {
                        result = &mut server_run, if !server_done => {
                            result.expect("server run ends successfully");
                            server_done = true;
                        }
                        result = &mut client_run, if !client_done => {
                            result.expect("client run ends successfully");
                            client_done = true;
                        }
                    }
                }
            })
            .await
            .expect("both role run loops join within the budget");
        }

        {
            let server_close = server_role.shutdown();
            let client_close = client_role.shutdown();
            let (server_result, client_result) = tokio::join!(
                tokio::time::timeout(ROLE_BUDGET, server_close),
                tokio::time::timeout(ROLE_BUDGET, client_close),
            );
            server_result
                .expect("server joined close completes within the budget")
                .expect("server joined close succeeds");
            client_result
                .expect("client joined close completes within the budget")
                .expect("client joined close succeeds");
        }
        assert!(
            server_log
                .snapshot()
                .contains(&RoleEvent::SessionAdmitted(PathKind::Native)),
            "server admitted the punched native session: {:?}",
            server_log.snapshot()
        );

        let closed = tokio::time::timeout(ROLE_BUDGET, transit.close()).await;
        assert!(
            closed.is_ok() && closed.expect("checked").is_ok(),
            "transit closes cleanly after the relay punch case"
        );
        probe_claim_free(RELAY_PUNCH_SERVICE, "service identity claim released").await;
        probe_claim_free(RELAY_PUNCH_CLIENT, "client identity claim released").await;
        probe_claim_free(RELAY_PUNCH_TRANSIT, "transit identity claim released").await;
        set_punch_candidates_for_tests(server_native.port(), Vec::new());
    })
    .await
    .expect("relay punch role acceptance completes within its budget");
}

// The carrier admission case: a transit seed unused elsewhere in this binary.
const CARRIER_TRANSIT: u8 = 0x1D;

/// The identities of the carrier admission cases.
fn carrier_identity(tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"pinr");
    Identity::from_seed(seed)
}

/// A Client endpoint with no link to the Server but those the case brings up.
async fn bare_client(identity: &Identity, server: PublicKey) -> SignaledEndpoint {
    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    SignaledEndpoint::bind(identity, loopback, loopback, &[server], Limits::default())
        .await
        .expect("the client endpoint binds")
}

/// One exchange with the fixed target over `session`.
async fn echoed(session: &Session, pattern: &[u8]) {
    let mut stream = session.open_stream().await.expect("the stream opens");
    stream.write_all(pattern).await.expect("request write");
    let mut reply = vec![0; pattern.len()];
    stream.read_exact(&mut reply).await.expect("echo read");
    assert_eq!(reply, pattern);
}

/// A bound socket that never answers, to serve as the Mainline bootstrap.
fn silent_bootstrap() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("the bootstrap binds");
    let address = match socket.local_addr().expect("its address") {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => panic!("loopback bootstrap binds IPv4"),
    };
    (socket, address)
}

/// A started Server that pins `relay`, forwards to `target` and admits by `allowlist`.
async fn carrier_server(
    identity: &Identity,
    allowlist: Allowlist,
    relay: RelayAddr,
    transit_port: u16,
    target: SocketAddr,
    bootstrap: SocketAddrV4,
) -> ServerRole {
    let config = server_role_config(
        target,
        bootstrap,
        &relay.peer_id().to_string(),
        relay.socket_addr(),
        &format!("tcp://127.0.0.1:{transit_port}"),
        "signal",
    );
    let (server_log, _) = role_logs();
    let mut role = ServerRole::with_events(
        config,
        identity,
        allowlist,
        Limits::new(4).expect("fixture limits"),
        tuned_policy(),
        server_log,
    )
    .expect("server role builds");
    tokio::time::timeout(ROLE_BUDGET, role.start())
        .await
        .expect("server start completes within the budget")
        .expect("server role starts");
    role
}

/// Turns red if the carrier of a running Server no longer links a removed key of its start,
/// does not serve it once allowed again, or links a key added while it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pinned_relay_carrier_links_the_keys_of_the_start_only() {
    tokio::time::timeout(RELAY_PUNCH_BUDGET, async {
        let fixture = RelayFixture::start().await;
        let relay = fixture.address;
        let (transit, transit_port) = start_listener(CARRIER_TRANSIT).await;
        let (echo, echo_address) = echo_target().await;
        let (_bootstrap, bootstrap_address) = silent_bootstrap();
        let server_identity = carrier_identity(1);
        let start_identity = carrier_identity(2);
        let added_identity = carrier_identity(3);
        let server =
            PublicKey::from_bytes(&server_identity.public_key_bytes()).expect("fixture server key");
        let start_key = PeerKey::of(&start_identity);
        let allowlist = Allowlist::new(&[start_key]).expect("fixture allowlist");
        let table = allowlist.clone();
        let mut server_role = carrier_server(
            &server_identity,
            allowlist,
            relay,
            transit_port,
            echo_address,
            bootstrap_address,
        )
        .await;
        let port = server_role.native_addr().expect("a native address").port();
        let native = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        // Removed before it has linked: what links it now was built at the start.
        table.remove(start_key, true).expect("the key is removed");

        let (server_stop, server_stop_rx) = oneshot::channel::<()>();
        {
            let mut server_shutdown = std::pin::pin!(async move {
                let _ = server_stop_rx.await;
            });
            let mut server_run = std::pin::pin!(server_role.run(&mut server_shutdown));
            let case = async {
                let removed = bare_client(&start_identity, server).await;
                removed
                    .link_via(server, relay)
                    .await
                    .expect("a removed key still links");
                // The denial is the Server's answer: the link carried the handshake to it.
                let refused = match removed.connect_linked(server).await {
                    Ok(session) => session.closed().await,
                    Err(error) => error,
                };
                assert_eq!(refused, NetworkError::AccessDenied);
                table.allow(start_key).expect("the key is allowed again");
                let session = removed
                    .connect_linked(server)
                    .await
                    .expect("the key is served again over its link");
                echoed(&session, b"allowed-again").await;
                drop(session);

                table
                    .allow(PeerKey::of(&added_identity))
                    .expect("a key is added");
                let added = bare_client(&added_identity, server).await;
                let linked = match added.link_via(server, relay).await {
                    Ok(()) => added.connect_linked(server).await.map(drop),
                    Err(error) => Err(error),
                };
                assert!(
                    linked.is_err(),
                    "the carrier serves a key added at run time"
                );
                // The direct path serves that key: only the carrier has none for it.
                let session = added
                    .connect(server, native)
                    .await
                    .expect("the added key connects directly");
                echoed(&session, b"added").await;
                drop(session);
                removed.close().await.expect("the first client closes");
                added.close().await.expect("the second client closes");
            };
            tokio::select! {
                result = &mut server_run => panic!("server ended during the case: {result:?}"),
                () = case => {}
            }
            let _ = server_stop.send(());
            tokio::time::timeout(ROLE_BUDGET, &mut server_run)
                .await
                .expect("the server run loop joins within the budget")
                .expect("server run ends successfully");
        }
        tokio::time::timeout(ROLE_BUDGET, server_role.shutdown())
            .await
            .expect("server joined close completes within the budget")
            .expect("server joined close succeeds");
        assert_eq!(echo.count(), 2, "one target connection per served key");
        echo.close().await;
        fixture.close().await;
        tokio::time::timeout(ROLE_BUDGET, transit.close())
            .await
            .expect("transit closes within the budget")
            .expect("transit closes cleanly");
        probe_claim_free(CARRIER_TRANSIT, "carrier transit claim released").await;
    })
    .await
    .expect("the carrier admission case completes within its budget");
}

// The allow-again case: a transit seed unused elsewhere in this binary.
const READMIT_TRANSIT: u8 = 0x18;
/// Deadline of one punch attempt, well past its exchange window.
const PUNCH_ATTEMPT: Duration = Duration::from_secs(10);

/// One punch of `client` over `link`: the direct session, or why there is none.
async fn punch(
    client: &SignaledEndpoint,
    link: &mut CarrierPunch,
    server: PublicKey,
    epoch: u32,
) -> (Option<Session>, EndReason) {
    client_attempt_reasoned(
        link,
        |address| client.connect(server, address),
        vec![client.local_addr()],
        epoch,
        Instant::now() + PUNCH_ATTEMPT,
        "client",
    )
    .await
}

/// Punches until a session stands, in three attempts at most, as the Client's dial retries.
async fn punched(
    client: &SignaledEndpoint,
    link: &mut CarrierPunch,
    server: PublicKey,
    epoch: &mut u32,
) -> Session {
    let mut last = None;
    for _ in 0..3 {
        *epoch += 1;
        match punch(client, link, server, *epoch).await {
            (Some(session), _) => return session,
            (None, reason) => last = Some(reason),
        }
    }
    panic!("no punched session, the last attempt ended with {last:?}");
}

/// Turns red if a removed key of a live Server with a pinned relay gets an Answer to its punch
/// Offer, or does not punch a direct session again once it is allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pinned_relay_carrier_punches_again_for_a_key_allowed_again() {
    tokio::time::timeout(RELAY_PUNCH_BUDGET, async {
        let fixture = RelayFixture::start().await;
        let relay = fixture.address;
        let (transit, transit_port) = start_listener(READMIT_TRANSIT).await;
        let (echo, echo_address) = echo_target().await;
        let (_bootstrap, bootstrap_address) = silent_bootstrap();
        let server_identity = carrier_identity(4);
        let client_identity = carrier_identity(5);
        let server =
            PublicKey::from_bytes(&server_identity.public_key_bytes()).expect("fixture server key");
        let client_key = PeerKey::of(&client_identity);
        let allowlist = Allowlist::new(&[client_key]).expect("fixture allowlist");
        let table = allowlist.clone();
        let mut server_role = carrier_server(
            &server_identity,
            allowlist,
            relay,
            transit_port,
            echo_address,
            bootstrap_address,
        )
        .await;
        let port = server_role.native_addr().expect("a native address").port();
        // Fake-NAT seam, as above: the Answer carries loopback plus the bound port.
        set_punch_candidates_for_tests(port, vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]);

        let (server_stop, server_stop_rx) = oneshot::channel::<()>();
        {
            let mut server_shutdown = std::pin::pin!(async move {
                let _ = server_stop_rx.await;
            });
            let mut server_run = std::pin::pin!(server_role.run(&mut server_shutdown));
            let case = async {
                let client = bare_client(&client_identity, server).await;
                client.link_via(server, relay).await.expect("the key links");
                let channel = client.punch_port().expect("the punch side channel");
                let mut link = CarrierPunch::new(channel, &server).expect("a punch link");
                let mut epoch = 0;
                // The running Server has a punch channel for the key before the removal.
                let session = punched(&client, &mut link, server, &mut epoch).await;
                echoed(&session, b"punched").await;
                drop(session);

                table.remove(client_key, true).expect("the key is removed");
                epoch += 1;
                let (session, reason) = punch(&client, &mut link, server, epoch).await;
                assert!(session.is_none(), "a removed key gets no session");
                assert_eq!(reason, EndReason::NoAnswer, "a removed key gets no Answer");

                // Same Server run and same link, so the silence above was the Server's refusal.
                table.allow(client_key).expect("the key is allowed again");
                let session = punched(&client, &mut link, server, &mut epoch).await;
                echoed(&session, b"punched-again").await;
                drop(session);
                client.close().await.expect("the client closes");
            };
            tokio::select! {
                result = &mut server_run => panic!("server ended during the case: {result:?}"),
                () = case => {}
            }
            let _ = server_stop.send(());
            tokio::time::timeout(ROLE_BUDGET, &mut server_run)
                .await
                .expect("the server run loop joins within the budget")
                .expect("server run ends successfully");
        }
        tokio::time::timeout(ROLE_BUDGET, server_role.shutdown())
            .await
            .expect("server joined close completes within the budget")
            .expect("server joined close succeeds");
        assert_eq!(echo.count(), 2, "one target connection per punched session");
        echo.close().await;
        fixture.close().await;
        tokio::time::timeout(ROLE_BUDGET, transit.close())
            .await
            .expect("transit closes within the budget")
            .expect("transit closes cleanly");
        probe_claim_free(READMIT_TRANSIT, "readmit transit claim released").await;
        set_punch_candidates_for_tests(port, Vec::new());
    })
    .await
    .expect("the allow-again case completes within its budget");
}
