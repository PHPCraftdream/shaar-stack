//! FLEX-L4a control-ALPN contract of the hit endpoint and of the hit
//! handover: the endpoint serves the control ALPN next to the data ALPN with
//! no session slot spent on control, and the handover sink delivers a control
//! connection on its own channel while the session channel stays empty. Real
//! iroh endpoints and loopback UDP sockets, no model.

use std::net::{SocketAddr, SocketAddrV4};

use iroh::endpoint::Connection;
use iroh::{EndpointAddr, TransportAddr};
use shaar_p2p::hit_custom_addr;
use tokio::net::UdpSocket;
use tokio::sync::watch;

use super::handover::{Direction, Handover, HitSink};
use super::*;
use crate::network::{
    AdmissionGate, AdmissionSlots, Answer, ControlSlots, Request, exchange_on, serve_control,
};

fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn key(seed: u8) -> PeerKey {
    PeerKey::from_iroh(identity(seed).transport_key().public())
}

fn never(_: &[u8]) -> bool {
    false
}

async fn socket() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(address) = socket.local_addr().unwrap() else {
        unreachable!("bound to an IPv4 address");
    };
    (socket, address)
}

/// Dials the hit peer's control ALPN straight over the endpoint's attached
/// hit transport: the same path [`crate::network::exchange`] takes on a
/// native endpoint, built here by hand because the hit endpoint has no
/// control dial of its own.
async fn raw_control_connect(
    client: &HitEndpoint,
    server_address: SocketAddrV4,
    server_key: PeerKey,
) -> Result<Connection, NetworkError> {
    let remote = EndpointAddr::from_parts(
        server_key.to_iroh(),
        [TransportAddr::Custom(hit_custom_addr(server_address))],
    );
    let connecting = client
        .inner
        .connect_with_opts(remote, CONTROL_ALPN, Default::default())
        .await
        .map_err(|error| NetworkError::from_connect(error.into()))?;
    connecting.await.map_err(NetworkError::from_handshake)
}

/// The hit endpoint serves both ALPNs: a raw control dial is accepted as a
/// control connection without touching the data pool, one framed exchange
/// completes over it, and a data session follows on the same endpoint.
#[tokio::test]
async fn hit_endpoint_serves_control_and_data_on_both_alpns() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let client_slots = AdmissionSlots::of(2);
        let server_slots = AdmissionSlots::of(2);
        let mut client = HitEndpoint::bind(
            &identity(0xE1),
            Allowlist::new(&[key(0xE2)]).unwrap(),
            Limits::new(2).unwrap(),
            client_slots.clone(),
        )
        .await
        .unwrap();
        let mut server = HitEndpoint::bind(
            &identity(0xE2),
            Allowlist::new(&[key(0xE1)]).unwrap(),
            Limits::new(2).unwrap(),
            server_slots.clone(),
        )
        .await
        .unwrap();
        let (client_socket, client_address) = socket().await;
        let (server_socket, server_address) = socket().await;
        client.attach(client_socket, server_address, never).unwrap();
        server.attach(server_socket, client_address, never).unwrap();
        server.attach_control(ControlContext::new(
            ControlSlots::of(),
            AdmissionGate::new(),
        ));

        // Control phase: the accept returns a control connection while the
        // data pool of the acceptor stays full.
        let server_key = key(0xE2);
        let (accepted, connection) = tokio::join!(
            server.accept_any(),
            raw_control_connect(&client, server_address, server_key),
        );
        let Accepted::Control(control) = accepted.expect("control accepted") else {
            panic!("expected a control connection");
        };
        let connection = connection.expect("the control dial completes");
        assert_eq!(connection.alpn(), CONTROL_ALPN);
        assert_eq!(
            server_slots.available_permits(),
            2,
            "a control connection holds no data slot"
        );

        // One framed exchange over the control connection. The stop sender
        // stays alive until the serve loop has finished.
        let (stop_tx, stop_rx) = watch::channel(false);
        let (answer, ()) = tokio::join!(
            exchange_on(&connection, &Request::AskProof),
            serve_control(control, stop_rx),
        );
        let answer = answer.expect("the control exchange answers");
        assert_eq!(answer, Answer::NoRotation);
        drop(stop_tx);
        drop(connection);

        // Data phase: the same endpoint admits a data session, charging one
        // slot of each side's pool.
        let (connected, accepted) = tokio::join!(client.connect(key(0xE2)), server.accept_any());
        let connected = connected.expect("the data dial completes");
        let Accepted::Data(accepted) = accepted.expect("the data accept completes") else {
            panic!("expected a data session");
        };
        assert_eq!(accepted.peer_id(), key(0xE1));
        assert_eq!(connected.peer_id(), server_key);
        assert_eq!(connected.connection.alpn(), ALPN);
        assert_eq!(
            client_slots.available_permits(),
            1,
            "the data session charges one client slot"
        );
        assert_eq!(
            server_slots.available_permits(),
            1,
            "the data session charges one server slot"
        );

        drop((connected, accepted));
        client.close().await;
        server.close().await;
    })
    .await
    .expect("hit control-and-data deadline");
}

/// The server's hit sink with a control context delivers a hit control
/// handshake on the control channel, and the session channel stays empty.
#[tokio::test]
async fn hit_sink_channel_with_control_delivers_a_control_connection_and_no_session() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let client_identity = identity(0xE3);
        let server_identity = identity(0xE4);
        let client_public = client_identity.transport_key().public();
        let server_key = PeerKey::from_iroh(server_identity.transport_key().public());
        let control_context = ControlContext::new(ControlSlots::of(), AdmissionGate::new());
        let handover = Handover::new(
            &server_identity,
            &[client_public],
            Limits::new(2).unwrap(),
            AdmissionSlots::of(2),
        )
        .with_control(control_context);
        let (sink, mut sessions, mut controls) = HitSink::channel_with_control(handover);

        // The client endpoint is a hit endpoint over its own socket, pointed
        // at the server's socket.
        let mut client = HitEndpoint::bind(
            &client_identity,
            Allowlist::new(&[server_key]).unwrap(),
            Limits::new(2).unwrap(),
            AdmissionSlots::of(2),
        )
        .await
        .unwrap();
        let (client_socket, client_address) = socket().await;
        let (server_socket, server_address) = socket().await;
        client.attach(client_socket, server_address, never).unwrap();

        // The server sink accepts over its socket while the client dials the
        // control ALPN straight through its hit transport.
        let (delivered, connection) = tokio::join!(
            sink.deliver(server_socket, client_address, Direction::Accept),
            raw_control_connect(&client, server_address, server_key),
        );
        assert!(delivered, "the control handshake was delivered");
        let connection = connection.expect("the control dial completes");

        // The control connection reaches the control receiver; the session
        // receiver stays empty.
        let control = tokio::time::timeout(Duration::from_secs(10), controls.recv())
            .await
            .expect("the control connection is delivered in time")
            .expect("the control channel is open");
        assert!(
            sessions.try_recv().is_err(),
            "a control hit delivers no session"
        );

        // One framed exchange over the delivered connection.
        let (stop_tx, stop_rx) = watch::channel(false);
        let (answer, ()) = tokio::join!(
            exchange_on(&connection, &Request::AskProof),
            serve_control(control, stop_rx),
        );
        let answer = answer.expect("the control exchange answers");
        assert_eq!(answer, Answer::NoRotation);
        drop(stop_tx);
        drop(connection);
        client.close().await;
        // The sink's hit endpoint closes in the background when the delivered
        // control connection drops (its owner attach), so only a yield is
        // given here.
        tokio::task::yield_now().await;
    })
    .await
    .expect("hit sink control deadline");
}
