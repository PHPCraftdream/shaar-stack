//! FLEX-L4a control-ALPN contract of the Yggdrasil endpoint: one endpoint
//! serves the control ALPN and the data ALPN at the same time, a control
//! connection holds no session slot, and a data session follows on the same
//! endpoint over the same carrier. Real iroh endpoints and real local
//! Yggdrasil transports, no model.

use shaar_ygg::{YggBridge, YggConfig, YggError, YggTransport};
use std::net::TcpListener;
use tokio::sync::watch;

use super::*;
use crate::network::{AdmissionGate, Answer, ControlSlots, Request, exchange, serve_control};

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
    server_bridge: YggBridge,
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
        server_bridge,
    }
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
