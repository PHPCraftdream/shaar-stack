//! The split-first-flight guarantee of the Yggdrasil accept loop over the
//! production carrier path: a client first flight has two datagrams (the
//! hybrid key does not fit into one), and the second may reach the server
//! after the refusal of the first and after the refused place returned.
//! The accept loop must recognize the attempt it already answered and
//! refuse what is left of it again without letting it take a place, so a
//! legitimate new client keeps admission capacity.
//!
//! The datagrams are genuine engine Initials: the test captures them from a
//! real SDK engine on a loopback relay and injects each half on its own
//! schedule through the production bridge datagram sender of the SAME
//! identity, so the server side is the untouched production path — the real
//! bridge reader, the real carrier receive, the real accept loop and the
//! real carrier writer that carries every answer back. Nothing here exists
//! outside `#[cfg(test)]`.

use std::time::Duration;

use tokio::net::UdpSocket;

use super::fairness::wide_seed;
use super::*;
use crate::network::Endpoint;
use shaar_ygg::PeerDatagrams;

/// One carrier send, comfortably above any local link delay.
const CARRIER_BUDGET: Duration = Duration::from_secs(10);

/// Whether `packet` is a QUIC version 1 long header.
fn is_long_header_v1(packet: &[u8]) -> bool {
    packet.len() >= 5 && packet[0] & 0x80 != 0 && packet[1..5] == [0x00, 0x00, 0x00, 0x01]
}

/// Whether `packet` is a version 1 Initial (long header, type bits clear).
fn is_initial(packet: &[u8]) -> bool {
    is_long_header_v1(packet) && packet[0] & 0xb0 == 0x80
}

/// The destination connection ID of a version 1 long header packet.
fn destination_cid(packet: &[u8]) -> &[u8] {
    let length = usize::from(packet[5]);
    &packet[6..6 + length]
}

/// The next carrier datagram the server addresses to the injected peer. The
/// peer capability is per-remote, so everything it yields is a server answer.
async fn next_answer(capability: &mut PeerDatagrams) -> Vec<u8> {
    capability
        .recv()
        .await
        .expect("the carrier serves the server's answer")
}

/// Captures the two datagrams of a genuine engine first flight: the engine
/// dials a relay socket that answers nothing, so exactly its first flight
/// arrives, one datagram per relay receive, from the engine's own address.
async fn captured_flight(identity: &Identity, server_key: PeerKey) -> [Vec<u8>; 2] {
    let engine = Endpoint::bind(
        identity,
        "127.0.0.1:0".parse().expect("a loopback dial address"),
        Allowlist::new(&[]).expect("an empty allowlist builds"),
        Limits::new(1).expect("limits build"),
    )
    .await
    .expect("the capture engine binds");
    let origin = engine.local_addr();
    let relay = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a relay socket");
    let mut attempt = Box::pin(engine.connect(server_key, relay.local_addr().unwrap()));
    let mut flight = [Vec::new(), Vec::new()];
    for datagram in &mut flight {
        let mut packet = [0_u8; 2048];
        tokio::select! {
            result = &mut attempt => {
                panic!("no server answered the capture engine: {:?}", result.err())
            }
            received = relay.recv_from(&mut packet) => {
                let (size, from) = received.expect("the relay reads the flight");
                assert_eq!(from, origin, "the flight comes from the capture engine");
                *datagram = packet[..size].to_vec();
                assert!(is_initial(datagram), "a genuine engine Initial");
            }
        }
    }
    assert_ne!(flight[0], flight[1], "the flight really has two datagrams");
    assert_eq!(
        destination_cid(&flight[0]),
        destination_cid(&flight[1]),
        "both halves are the same attempt"
    );
    drop(attempt);
    engine.close().await;
    flight
}

/// The late half of a refused first flight takes no place: after the refusal
/// of the first half is observed and the only admission place has returned,
/// the second half is delivered — and the server answers it again without
/// parking it, so a legitimate client still finds the capacity.
#[tokio::test]
async fn the_late_half_of_a_refused_first_flight_takes_no_ygg_place() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let server_identity = Identity::from_seed(wide_seed(0x6074));
        let injected_identity = Identity::from_seed(wide_seed(0x6076));
        let fresh_identity = Identity::from_seed(wide_seed(0x6077));
        let server_key = PeerKey::from_iroh(server_identity.transport_key().public());
        let injected_key = PeerKey::from_iroh(injected_identity.transport_key().public());
        let fresh_key = PeerKey::from_iroh(fresh_identity.transport_key().public());

        let (server_transport, port) = live_listener(wide_seed(0x6074)).await;
        let injected_transport = live_dialer(wide_seed(0x6076), port).await;
        let fresh_transport = live_dialer(wide_seed(0x6077), port).await;

        // The genuine split flight is captured before any endpoint binds.
        let flight = captured_flight(&injected_identity, server_key).await;

        // The server answers the probes of every peer it binds, including the
        // injected one, because the accept loop must see its attempt.
        let server_bridge = YggBridge::new(
            server_transport,
            [
                injected_identity.public_key_bytes(),
                fresh_identity.public_key_bytes(),
            ],
        );
        let injected_bridge =
            YggBridge::new(injected_transport, [server_identity.public_key_bytes()]);
        let fresh_bridge = YggBridge::new(fresh_transport, [server_identity.public_key_bytes()]);

        let server_allow =
            Allowlist::new(&[injected_key, fresh_key]).expect("the server allowlist builds");
        let client_allow = Allowlist::new(&[server_key]).expect("the client allowlist builds");
        let (mut server, mut server_pump) = YggEndpoint::bind(
            &server_identity,
            &server_bridge,
            server_allow,
            Limits::new(1).expect("limits build"),
        )
        .await
        .expect("the server binds");
        let (mut fresh, mut fresh_pump) = YggEndpoint::bind(
            &fresh_identity,
            &fresh_bridge,
            client_allow,
            Limits::new(1).expect("limits build"),
        )
        .await
        .expect("the fresh client binds");

        // The injected peer speaks through the production bridge datagram
        // path only: a real probe-authenticated capability, whose sender is
        // the carrier send boundary and whose receiver yields every answer.
        let mut capability = injected_bridge
            .open_datagrams(server_identity.public_key_bytes(), CARRIER_BUDGET)
            .await
            .expect("the injected peer proves its source");

        let slots = server.slots_for_tests();
        let parked = server.parked_for_tests();
        // The single admission place is held directly (as in the hit tests),
        // so the injected attempt finds the data pool full on arrival.
        let held = slots.try_admit().expect("the single place is held");

        // First half, refused while the place is held. The accept loop
        // returns the typed capacity refusal, and the carrier writer carries
        // the refusal answer (an Initial close) back to the injected peer.
        capability
            .sender()
            .send(&flight[0], CARRIER_BUDGET)
            .await
            .expect("the first half enters the carrier");
        let (first_answer, refusal) = tokio::select! {
            pair = async { tokio::join!(next_answer(&mut capability), server.accept()) } => pair,
            result = server_pump.run() => panic!("the server writer stopped: {result:?}"),
        };
        assert!(
            is_initial(&first_answer),
            "the first half is refused, not retried"
        );
        assert!(
            matches!(refusal, Err(NetworkError::Capacity)),
            "the first-half refusal is observed: {refusal:?}"
        );
        assert_eq!(parked_now(&parked), 0, "the refusal parks nothing");

        // The place returns before the late half is scheduled.
        drop(held);
        assert_eq!(slots.available_permits(), 1, "the place has returned");

        // The late half, processed only now. The release gate is installed
        // first, so whatever parks during this phase can neither complete nor
        // answer — the parked watch is then a deterministic classification
        // oracle: the fixed loop recognizes the answered attempt and refuses
        // its remainder; a loop that treats it as new parks it and is caught.
        let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
        server.install_release_gate_for_tests(gate_rx);
        let _ = &gate_tx;
        capability
            .sender()
            .send(&flight[1], CARRIER_BUDGET)
            .await
            .expect("the late half enters the carrier");
        let late_answer = tokio::select! {
            answer = next_answer(&mut capability) => answer,
            _ = until_parked(&parked, 1) => {
                panic!("the late half of the refused flight took the freed place")
            }
            completed = server.accept() => {
                panic!("the burned attempt must not be admitted: {:?}", completed.err())
            }
            result = server_pump.run() => panic!("the server writer stopped: {result:?}"),
        };
        assert!(is_initial(&late_answer), "the late half is refused again");
        assert_eq!(
            parked_now(&parked),
            0,
            "the answered late half consumed no place"
        );
        assert_eq!(slots.available_permits(), 1, "no place is retained");
        server.gate = None;
        drop(gate_tx);

        // The end-to-end step: the freed capacity admits a legitimate new
        // client, charged exactly once. A legitimate dial may park before it
        // completes, so no parked watch is asserted against this join.
        let mut connect = Box::pin(fresh.connect(server.id()));
        let (accepted, connected) = tokio::select! {
            pair = async { tokio::join!(server.accept(), &mut connect) } => pair,
            result = fresh_pump.run() => panic!("the fresh writer stopped: {result:?}"),
            result = server_pump.run() => panic!("the server writer stopped: {result:?}"),
        };
        let accepted = accepted.expect("the freed capacity admits the fresh client");
        let connected = connected.expect("the fresh dial completes");
        assert_eq!(accepted.peer_id(), fresh_key);
        assert_eq!(
            slots.available_permits(),
            0,
            "admission charges exactly one"
        );

        accepted.close();
        connected.close();
        drop(connect);
        server
            .close(&mut server_pump)
            .await
            .expect("the server closes");
        fresh
            .close(&mut fresh_pump)
            .await
            .expect("the fresh client closes");
        server_bridge
            .close()
            .await
            .expect("the server bridge closes");
        injected_bridge
            .close()
            .await
            .expect("the injected bridge closes");
        fresh_bridge.close().await.expect("the fresh bridge closes");
    })
    .await
    .expect("the late-half deadline");
}
