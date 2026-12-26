//! FLEX-L4a control-ALPN contract of the Yggdrasil endpoint: one endpoint
//! serves the control ALPN and the data ALPN at the same time, a control
//! connection holds no session slot, and a data session follows on the same
//! endpoint over the same carrier. A dial-only binding (PDN-6) carries one control
//! request of the dial handle and admits nothing. Real iroh endpoints and real local
//! Yggdrasil transports, no model.

use shaar_ygg::{YggBridge, YggConfig, YggError, YggTransport};
use std::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::*;
use crate::network::{
    AdmissionGate, Answer, ControlSlots, KeyAccess, Request, exchange, serve_control,
};

/// A key of this file only: one process may run a Yggdrasil key once at a time.
fn fixture_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"yctl");
    seed
}

fn fixture_identity(tag: u8) -> Identity {
    Identity::from_seed(fixture_seed(tag))
}

fn fixture_config(seed: u8, listen: Vec<String>, peers: Vec<String>) -> YggConfig {
    YggConfig {
        seed: fixture_seed(seed),
        listen,
        peers,
        allowed_public_keys: Vec::new(),
        group_password: None,
    }
}

async fn fixture_listener(seed: u8) -> (YggTransport, u16) {
    for _ in 0..50 {
        let socket = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        drop(socket);
        match YggTransport::start(fixture_config(
            seed,
            vec![format!("tcp://127.0.0.1:{port}")],
            vec![],
        ))
        .await
        {
            Ok(transport) => return (transport, port),
            Err(YggError::Start { .. }) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(error) => panic!("fixture Ygg listener failed: {error}"),
        }
    }
    panic!("no Ygg listener port available");
}

async fn fixture_dialer(seed: u8, port: u16) -> YggTransport {
    YggTransport::start(fixture_config(
        seed,
        vec![],
        vec![format!("tcp://127.0.0.1:{port}")],
    ))
    .await
    .unwrap()
}

/// One real client/server pair over local Yggdrasil transports; `sessions`
/// is the shared admission pool size AND the pending cap parity value.
struct Fixture {
    client: YggEndpoint,
    server: YggEndpoint,
    client_pump: YggPump,
    server_pump: YggPump,
    client_bridge: YggBridge,
    server_bridge: Arc<YggBridge>,
}

async fn pair(client_seed: u8, server_seed: u8, sessions: usize) -> Fixture {
    let client_identity = fixture_identity(client_seed);
    let server_identity = fixture_identity(server_seed);
    let (server_transport, port) = fixture_listener(server_seed).await;
    let client_transport = fixture_dialer(client_seed, port).await;
    let client_bridge = YggBridge::new(client_transport, [server_identity.public_key_bytes()]);
    let server_bridge = YggBridge::new(server_transport, [client_identity.public_key_bytes()]);
    let client_key = client_identity.transport_key().public();
    let (client, client_pump) = YggEndpoint::bind(
        &client_identity,
        &client_bridge,
        Allowlist::new(&[PeerKey::from_iroh(server_identity.transport_key().public())]).unwrap(),
        Limits::new(sessions).unwrap(),
    )
    .await
    .unwrap();
    let (server, server_pump) = YggEndpoint::bind(
        &server_identity,
        &server_bridge,
        Allowlist::new(&[PeerKey::from_iroh(client_key)]).unwrap(),
        Limits::new(sessions).unwrap(),
    )
    .await
    .unwrap();
    Fixture {
        client,
        server,
        client_pump,
        server_pump,
        client_bridge,
        server_bridge: Arc::new(server_bridge),
    }
}

/// Waits until `done`; the deadline of the test bounds the wait.
async fn until(done: impl Fn() -> bool) {
    while !done() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Keeps the server's bindings in step with its table and claims, as a standby Server does.
fn follow(fix: &Fixture) -> JoinHandle<()> {
    tokio::spawn(fix.server.follow_table(Arc::clone(&fix.server_bridge)))
}

/// [`follow`] with the client removed from the server's table, once its binding is gone.
async fn follow_without_client(fix: &Fixture) -> JoinHandle<()> {
    let client = fix.client.id();
    let key = PeerKey::from_iroh(client);
    fix.server.allowlist.remove(key, false).expect("removed");
    let follower = follow(fix);
    let dial = fix.server.dial_handle();
    until(|| !dial.is_bound(client)).await;
    follower
}

async fn close(mut fix: Fixture, follower: JoinHandle<()>) {
    follower.abort();
    let _ = follower.await;
    let (client_closed, server_closed) = tokio::join!(
        fix.client.close(&mut fix.client_pump),
        fix.server.close(&mut fix.server_pump)
    );
    client_closed.unwrap();
    server_closed.unwrap();
    fix.client_bridge.close().await.unwrap();
    fix.server_bridge.close().await.unwrap();
}

/// The control ALPN is served next to the data ALPN on the same endpoint: one
/// framed exchange completes over a control connection, the data pool stays
/// full, and a data session is then admitted on the very same endpoint.
#[tokio::test]
async fn ygg_endpoint_serves_control_and_data_on_both_alpns() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut fix = pair(0xF2, 0xF1, 2).await;
        let slots = fix.server.slots_for_tests();
        let server_public = fix.server.id();
        let server_key = PeerKey::from_iroh(server_public);
        let client_key = PeerKey::from_iroh(fix.client.id());
        let address = fix
            .client
            .peer_address(&server_public)
            .expect("peer address");
        assert_eq!(
            slots.available_permits(),
            2,
            "the fresh data pool is full"
        );
        fix.server
            .attach_control(ControlContext::new(ControlSlots::of(), AdmissionGate::new()));

        // Control phase: the raw control dial and the accept of the SAME
        // endpoint, with both carrier pumps driven throughout. The serve loop
        // owns the stop receiver; the sender stays alive in this scope until
        // the serve loop has finished, so a dropped channel can never close
        // the connection mid-exchange.
        let (stop_tx, stop_rx) = watch::channel(false);
        let control_branch = async {
            tokio::join!(
                exchange(
                    &fix.client.inner,
                    server_key,
                    TransportAddr::Custom(address),
                    &Request::AskProof,
                ),
                async {
                    let accepted = fix.server.accept_any().await.expect("control accepted");
                    let Accepted::Control(control) = accepted
                    else {
                        panic!("expected a control connection");
                    };
                    serve_control(control, stop_rx).await;
                },
            )
            .0
        };
        let answer = tokio::select! {
            result = control_branch => result,
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
        };
        let answer = answer.expect("the control exchange answers");
        assert_eq!(answer, Answer::NoRotation);
        assert_eq!(
            slots.available_permits(),
            2,
            "a served control connection holds no data slot"
        );

        // Data phase: the same endpoint admits a data session next, over the
        // data ALPN, charging exactly one slot of the untouched pool.
        let (connected, accepted) = tokio::select! {
            result = async { tokio::join!(fix.client.connect(server_public), fix.server.accept()) } => result,
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
        };
        let connected = connected.expect("the data dial completes");
        let accepted = accepted.expect("the data accept completes");
        assert_eq!(accepted.peer_id(), client_key);
        assert_eq!(connected.peer_id(), server_key);
        assert_eq!(connected.connection.alpn(), ALPN);
        assert_eq!(
            slots.available_permits(),
            1,
            "the data session charges exactly one slot"
        );

        drop((connected, accepted));
        drop(stop_tx);
        let (client_closed, server_closed) = tokio::join!(
            fix.client.close(&mut fix.client_pump),
            fix.server.close(&mut fix.server_pump)
        );
        client_closed.unwrap();
        server_closed.unwrap();
        fix.client_bridge.close().await.unwrap();
        fix.server_bridge.close().await.unwrap();
    })
    .await
    .expect("control-and-data deadline");
}

/// Refused before the handshake, so no close code of an authenticated peer arrives.
fn refused_unparked(error: NetworkError) -> bool {
    matches!(
        error,
        NetworkError::Connect { .. } | NetworkError::Handshake { .. }
    )
}

#[tokio::test]
async fn a_dial_only_binding_admits_no_control_and_no_data_from_its_key() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut fix = pair(0xF4, 0xF3, 2).await;
        let (client, server) = (fix.client.id(), fix.server.id());
        let context = ControlContext::new(ControlSlots::of(), AdmissionGate::new());
        fix.server.attach_control(context);
        let address = fix.client.peer_address(&server).expect("peer address");
        let follower = follow_without_client(&fix).await;
        let dial = fix.server.dial_handle();
        let case = async {
            let claim = fix.server.bindings.claim_dial_only(*client.as_bytes());
            until(|| dial.is_bound(client)).await;
            let request = Request::AskProof;
            let transport = TransportAddr::Custom(address);
            let asking = exchange(
                &fix.client.inner,
                PeerKey::from_iroh(server),
                transport,
                &request,
            );
            let asked = tokio::select! {
                asked = asking => asked,
                _ = fix.server.accept_any() => panic!("a dial-only key is not served"),
            };
            assert!(asked.is_err_and(refused_unparked));

            let connected = tokio::select! {
                connected = fix.client.connect(server) => connected,
                _ = fix.server.accept_any() => panic!("a dial-only key is not served"),
            };
            assert!(connected.is_err_and(refused_unparked));
            let dialed = dial.connect(client).await;
            assert!(matches!(dialed, Err(NetworkError::AccessDenied)));

            assert_eq!(fix.server.slots_for_tests().available_permits(), 2);
            assert_eq!(fix.server.allowlist.live_control_count(), 0);
            assert_eq!(fix.server.allowlist.live_session_count(), 0);
            drop(claim);
            until(|| !dial.is_bound(client)).await;
        };
        tokio::select! {
            () = case => {}
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
        }
        drop(dial);
        close(fix, follower).await;
    })
    .await
    .expect("dial-only admission deadline");
}

/// Regression: the handshakes of a key that only a request reaches once filled the pending
/// ones of the admitted keys.
#[tokio::test]
async fn a_dial_only_key_takes_no_pending_place_until_it_is_admitted() {
    tokio::time::timeout(Duration::from_secs(60), async {
        // Four sessions give the key two places: the late half of the refused first flight
        // may hold one until its deadline.
        let mut fix = pair(0xFC, 0xFB, 4).await;
        let (client, server) = (fix.client.id(), fix.server.id());
        let follower = follow_without_client(&fix).await;
        let dial = fix.server.dial_handle();
        let parked = fix.server.parked_for_tests();
        let case = async {
            let claim = fix.server.bindings.claim_dial_only(*client.as_bytes());
            until(|| dial.is_bound(client)).await;
            let connected = tokio::select! {
                connected = fix.client.connect(server) => connected,
                _ = fix.server.accept_any() => panic!("a dial-only key is not served"),
            };
            assert!(connected.is_err_and(refused_unparked));
            assert!(!parked.has_changed().expect("the endpoint lives"), "parked");

            // Admitted, the same key is served while the request still holds its claim.
            fix.server
                .allowlist
                .allow(PeerKey::from_iroh(client))
                .expect("allowed");
            // A rest of the refused attempt may fail on its own first.
            let served = async {
                loop {
                    match fix.server.accept_any().await {
                        Ok(accepted) => break accepted,
                        Err(NetworkError::Handshake { .. }) => {}
                        Err(other) => panic!("the admitted key is served: {other:?}"),
                    }
                }
            };
            let (connected, accepted) = tokio::join!(fix.client.connect(server), served);
            assert!(matches!(accepted, Accepted::Data(_)));
            assert!(connected.is_ok());
            assert!(parked.has_changed().expect("the endpoint lives"), "parked");
            drop(claim);
        };
        tokio::select! {
            () = case => {}
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
        }
        drop(dial);
        close(fix, follower).await;
    })
    .await
    .expect("dial-only pending deadline");
}

#[tokio::test]
async fn a_dial_only_binding_leaves_with_its_exchange() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut fix = pair(0xF6, 0xF5, 2).await;
        let client = fix.client.id();
        let client_key = PeerKey::from_iroh(client);
        let context = ControlContext::new(ControlSlots::of(), AdmissionGate::new());
        fix.client.attach_control(context);
        let follower = follow_without_client(&fix).await;
        let dial = fix.server.dial_handle();
        let (_stop, stopped) = watch::channel(false);
        let case = async {
            let request = Request::AskProof;
            let served = async {
                let Ok(Accepted::Control(control)) = fix.client.accept_any().await else {
                    panic!("expected a control connection");
                };
                serve_control(control, stopped).await;
            };
            let (answer, ()) = tokio::join!(dial.control_exchange(client_key, &request), served);
            assert_eq!(answer, Ok(Answer::NoRotation));
            until(|| !dial.is_bound(client)).await;

            // Cancelled while nobody accepts: the claim goes with the call.
            let mut cut = Box::pin(dial.control_exchange(client_key, &request));
            tokio::select! {
                answer = &mut cut => panic!("nobody accepts: {answer:?}"),
                () = until(|| dial.is_bound(client)) => {}
            }
            drop(cut);
            until(|| !dial.is_bound(client)).await;
        };
        tokio::select! {
            () = case => {}
            result = fix.client_pump.run() => panic!("client writer stopped: {result:?}"),
            result = fix.server_pump.run() => panic!("server writer stopped: {result:?}"),
        }
        drop(dial);
        close(fix, follower).await;
    })
    .await
    .expect("dial-only release deadline");
}

#[tokio::test]
async fn a_refused_key_gets_no_dial_only_binding() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let fix = pair(0xF8, 0xF7, 2).await;
        let client = fix.client.id();
        let client_key = PeerKey::from_iroh(client);
        let follower = follow(&fix);
        let dial = fix.server.dial_handle();
        // A claim that is held when the key is refused loses its binding.
        let claim = fix.server.bindings.claim_dial_only(*client.as_bytes());
        fix.server
            .allowlist
            .set_access(client_key, KeyAccess::Refused)
            .expect("refused");
        until(|| !dial.is_bound(client)).await;
        assert!(!dial.may_ask(client_key));
        // A limit of this side: the destination denied nothing.
        let asked = dial.control_exchange(client_key, &Request::AskProof).await;
        assert_eq!(asked, Err(NetworkError::Capacity));
        assert!(!dial.is_bound(client));
        drop(claim);
        // An absent key is not a refused one.
        fix.server
            .allowlist
            .remove(client_key, false)
            .expect("removed");
        assert!(dial.may_ask(client_key));
        drop(dial);
        close(fix, follower).await;
    })
    .await
    .expect("refused dial-only deadline");
}

#[tokio::test]
async fn a_dial_only_claim_without_a_free_binding_is_told_so() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let fix = pair(0xFA, 0xF9, 2).await;
        let client_key = PeerKey::from_iroh(fix.client.id());
        fix.server
            .allowlist
            .remove(client_key, false)
            .expect("removed");
        let others: Vec<PublicKey> = (0..16)
            .map(|tag| fixture_identity(0x40 + tag).transport_key().public())
            .collect();
        let dial = fix.server.dial_handle();
        let claims: Vec<_> = others
            .iter()
            .map(|other| {
                let key = PeerKey::from_iroh(*other);
                fix.server.allowlist.allow(key).expect("allowed");
                dial.claim(*other)
            })
            .collect();
        let follower = follow(&fix);
        let all_bound = || others.iter().all(|other| dial.is_bound(*other));
        until(all_bound).await;
        let asked = dial.control_exchange(client_key, &Request::AskProof).await;
        assert_eq!(asked, Err(NetworkError::Capacity));
        assert!(all_bound(), "no lane claim is cut for a control request");
        drop(claims);
        drop(dial);
        close(fix, follower).await;
    })
    .await
    .expect("dial-only capacity deadline");
}
