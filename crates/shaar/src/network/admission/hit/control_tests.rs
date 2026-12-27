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

struct Wide(u8, u8);

impl Wide {
    fn identity(self) -> Identity {
        let mut bytes = [0; 32];
        bytes[..2].copy_from_slice(&[self.0, self.1]);
        Identity::from_seed(bytes)
    }
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn only_the_attached_hit_gets_both_socket_buffers() {
    use iroh::endpoint::CustomUdpSocketRef;

    fn sizes(socket: &UdpSocket) -> (usize, usize) {
        let socket = CustomUdpSocketRef::from(socket);
        (
            socket.recv_buffer_size().unwrap(),
            socket.send_buffer_size().unwrap(),
        )
    }

    let mut endpoint = HitEndpoint::bind(
        &Wide(0xF6, 0xB1).identity(),
        Allowlist::new(&[]).unwrap(),
        Limits::new(2).unwrap(),
        AdmissionSlots::of(2),
    )
    .await
    .unwrap();
    let (winner, _) = socket().await;
    let (other, peer) = socket().await;
    let (reference, _) = socket().await;
    // Compare with the same request on this OS, including any kernel cap or doubling.
    for socket in [&winner, &other, &reference] {
        let buffers = CustomUdpSocketRef::from(socket);
        buffers.set_recv_buffer_size(8192).unwrap();
        buffers.set_send_buffer_size(8192).unwrap();
    }
    let before = sizes(&other);
    let buffers = CustomUdpSocketRef::from(&reference);
    buffers.set_recv_buffer_size(1 << 20).unwrap();
    buffers.set_send_buffer_size(1 << 20).unwrap();
    let expected = sizes(&reference);
    assert!(expected.0 > before.0 && expected.1 > before.1);
    let (winner, other) = (Arc::new(winner), Arc::new(other));
    endpoint.attach_shared(winner.clone(), peer, never).unwrap();
    assert_eq!(sizes(&winner), expected);
    assert!(endpoint.attach_shared(other.clone(), peer, never).is_err());
    assert_eq!(sizes(&other), before);
    endpoint.close().await;
}

#[tokio::test]
async fn hit_refusal_survives_the_next_accept_when_capacity_returns() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let client_id = Wide(0xF6, 0xB2).identity();
        let server_id = Wide(0xF6, 0xB3).identity();
        let client_key = PeerKey::from_iroh(client_id.transport_key().public());
        let server_key = PeerKey::from_iroh(server_id.transport_key().public());
        let slots = AdmissionSlots::of(1);
        let mut server = HitEndpoint::bind(
            &server_id,
            Allowlist::new(&[client_key]).unwrap(),
            Limits::new(1).unwrap(),
            slots.clone(),
        )
        .await
        .unwrap();
        let mut client = HitEndpoint::bind(
            &client_id,
            Allowlist::new(&[server_key]).unwrap(),
            Limits::new(1).unwrap(),
            AdmissionSlots::of(1),
        )
        .await
        .unwrap();
        let (relay, relay_addr) = socket().await;
        let (local, server_addr) = socket().await;
        server.attach(local, relay_addr, never).unwrap();
        let (local, client_addr) = socket().await;
        client.attach(local, relay_addr, never).unwrap();

        use iroh::endpoint::{ConnectingError, ConnectionError, TransportErrorCode};

        let remote = EndpointAddr::from_parts(
            server_key.to_iroh(),
            [TransportAddr::Custom(hit_custom_addr(relay_addr))],
        );
        let mut packet = [0; 2048];
        let mut flight = [Vec::new(), Vec::new()];
        let dial = client
            .inner
            .connect_with_opts(remote, ALPN, Default::default())
            .await
            .unwrap();
        tokio::pin!(dial);
        for part in &mut flight {
            tokio::select! {
                _ = &mut dial => panic!("no reply yet"),
                received = relay.recv_from(&mut packet) => {
                    let (len, from) = received.unwrap();
                    assert_eq!(from, SocketAddr::V4(client_addr));
                    *part = packet[..len].to_vec();
                }
            }
        }
        assert_ne!(flight[0], flight[1]);
        let held = slots.try_admit().unwrap();
        relay.send_to(&flight[0], server_addr).await.unwrap();
        assert!(matches!(server.accept().await, Err(NetworkError::Capacity)));
        // Discard the first reply before releasing capacity. Only the second
        // reply can now close the dial; an ACK cannot satisfy the assertion.
        while relay.recv_from(&mut packet).await.unwrap().1 != SocketAddr::V4(server_addr) {}
        drop(held);
        relay.send_to(&flight[1], server_addr).await.unwrap();
        let repeated = async {
            loop {
                let (len, from) = relay.recv_from(&mut packet).await.unwrap();
                if from == SocketAddr::V4(server_addr) {
                    relay.send_to(&packet[..len], client_addr).await.unwrap();
                    break;
                }
            }
            assert!(matches!(
                dial.await,
                Err(ConnectingError::ConnectionError {
                    source: ConnectionError::ConnectionClosed(close),
                    ..
                }) if close.error_code == TransportErrorCode::CONNECTION_REFUSED
            ));
        };
        tokio::select! {
            biased;
            _ = server.accept_any_expected(client_key) => panic!("no fresh dial"),
            () = repeated => {}
        }
        assert_eq!(slots.available_permits(), 1);
        tokio::join!(client.close(), server.close());
    })
    .await
    .expect("hit refusal deadline");
}

/// A bound hit endpoint starts every accept from the configured initial RTT:
/// the client's first datagram is relayed to the hit socket exactly once and
/// no reply is relayed back, so the server never samples an RTT and the
/// estimate on the zero path stays at the transport's 100 ms default.
#[tokio::test]
async fn bound_hit_endpoint_uses_the_configured_initial_rtt() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let client_id = Wide(0xF1, 0x04).identity();
        let server_id = Wide(0xF1, 0x03).identity();
        let client_key = PeerKey::from_iroh(client_id.transport_key().public());
        let server_key = PeerKey::from_iroh(server_id.transport_key().public());
        let mut server = HitEndpoint::bind(
            &server_id,
            Allowlist::new(&[client_key]).unwrap(),
            Limits::new(1).unwrap(),
            AdmissionSlots::of(1),
        )
        .await
        .unwrap();
        let client = crate::network::Endpoint::bind(
            &client_id,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Allowlist::new(&[server_key]).unwrap(),
            Limits::new(1).unwrap(),
        )
        .await
        .unwrap();
        let (relay, relay_addr) = socket().await;
        let (hit_socket, server_addr) = socket().await;
        server.attach(hit_socket, relay_addr, never).unwrap();

        let remote = EndpointAddr::from_parts(
            server_key.to_iroh(),
            [TransportAddr::Ip(SocketAddr::from(relay_addr))],
        );
        let mut dial = Box::pin(
            client
                .raw_endpoint()
                .connect_with_opts(remote, ALPN, Default::default())
                .await
                .unwrap(),
        );
        let mut packet = [0; 2048];
        let (len, from) = tokio::select! {
            _ = &mut dial => panic!("no datagram yet"),
            received = relay.recv_from(&mut packet) => received.unwrap(),
        };
        assert_ne!(from, SocketAddr::V4(server_addr));
        relay.send_to(&packet[..len], server_addr).await.unwrap();
        drop(dial);
        let connection = server
            .inner
            .accept()
            .await
            .unwrap()
            .accept()
            .unwrap()
            .into_0rtt();
        assert_eq!(
            connection.rtt(iroh::endpoint::PathId::ZERO),
            Some(Duration::from_millis(100)),
            "the initial RTT estimate stays at the configured value"
        );
        drop(connection);
        tokio::join!(client.close(), server.close());
    })
    .await
    .expect("hit initial-rtt deadline");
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
