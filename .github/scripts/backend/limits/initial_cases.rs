use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::vec;
use assert_matches::assert_matches;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use bytes::Bytes;

use super::*;
use crate::transport_parameters::TransportParameters;
use crate::{
    AckFrequencyConfig, ClientConfig, ConnectionError, DatagramEvent, Duration, Endpoint,
    EndpointConfig, Event, Instant, PathId, TokenStore, TransportErrorCode, VarInt,
};

use crate::crypto::rustls::{QuicClientConfig, configured_provider};

// Regression cases for Initial tokens: a cached address-validation token or a Retry
// token is peer-supplied, so the client must either keep the minimum packet, the
// frame reservation, and the ACKs it owes inside the datagram budget, or stop the
// connection with PROTOCOL_VIOLATION instead of building an oversized packet.

const ADDRESS: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4433);

/// Hands a fixed-length token to every lookup, whatever the peer actually issued.
struct FixedTokenStore {
    len: usize,
}

impl TokenStore for FixedTokenStore {
    fn insert(&self, _server_name: &str, _token: Bytes) {}

    fn take(&self, _server_name: &str) -> Option<Bytes> {
        Some(Bytes::from(vec![0xab; self.len]))
    }
}

fn own_cert_key() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = key.cert.der().clone();
    let signing_key =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()));
    (cert, signing_key)
}

fn client_config_trusting(cert: &CertificateDer<'static>) -> ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        configured_provider(),
    )
    .build()
    .unwrap();
    let inner: QuicClientConfig = QuicClientConfig::inner(verifier).try_into().unwrap();
    ClientConfig::new(Arc::new(inner))
}

fn seeded_endpoint() -> Endpoint {
    let mut endpoint_config = EndpointConfig::default();
    endpoint_config.rng_seed(Some([0x5e; 32]));
    Endpoint::new(Arc::new(endpoint_config), None, true)
}

#[test]
fn an_oversized_cached_token_stops_the_connection() {
    let (cert, _) = own_cert_key();
    let mut config = client_config_trusting(&cert);
    config.token_store(Arc::new(FixedTokenStore { len: 1200 }));
    let mut endpoint = seeded_endpoint();
    let (_ch, mut conn) = endpoint
        .connect(Instant::now(), config, ADDRESS, "localhost")
        .unwrap();
    let mut buf = Vec::new();
    assert!(
        conn.poll_transmit(Instant::now(), NonZeroUsize::MIN, &mut buf)
            .is_none()
    );
    assert!(buf.is_empty());
    assert_matches!(
        conn.poll(),
        Some(Event::ConnectionLost {
            reason: ConnectionError::TransportError(error)
        }) if error.code == TransportErrorCode::PROTOCOL_VIOLATION
    );
}

#[test]
fn a_fitting_cached_token_leaves_a_normal_initial() {
    let (cert, _) = own_cert_key();
    let mut config = client_config_trusting(&cert);
    config.token_store(Arc::new(FixedTokenStore { len: 8 }));
    let mut endpoint = seeded_endpoint();
    let (_ch, mut conn) = endpoint
        .connect(Instant::now(), config, ADDRESS, "localhost")
        .unwrap();
    let mut buf = Vec::new();
    assert!(
        conn.poll_transmit(Instant::now(), NonZeroUsize::MIN, &mut buf)
            .is_some()
    );
    assert!(buf.len() <= 1200);
    assert!(conn.stats().frame_tx.crypto > 0);
    assert!(conn.poll().is_none());
}

#[test]
fn retry_token_state_stays_inside_the_initial_budget() {
    // A Retry token reaches the same client-side state as a cached token: the
    // Retry handler stores it in `ConnectionSide::Client::token`, and every
    // later Initial must carry it. This case writes that state directly through
    // the same field the Retry handler writes and drives a real Initial build,
    // so a regression that lets the builder emit an oversized Retry-token
    // Initial, or skips the preflight for this path, fails here.
    const MAX_SIZE: usize = 1200 - 16;
    // The same reserved CONNECTION_CLOSE room the exact-close case below uses.
    const RESERVE: usize = 25;
    assert_eq!(crate::frame::Crypto::SIZE_BOUND, 17);
    let (cert, _) = own_cert_key();
    // Probe the local CID length on a seeded endpoint: both connections use the
    // same generator, and the remote Initial CID length is pinned below.
    let mut probe_config = client_config_trusting(&cert);
    probe_config
        .initial_dst_cid_provider(Arc::new(|| crate::ConnectionId::new(&[0x44; MAX_CID_SIZE])));
    let mut endpoint = seeded_endpoint();
    let (_probe_ch, probe_conn) = endpoint
        .connect(Instant::now(), probe_config, ADDRESS, "localhost")
        .unwrap();
    // Header bytes beside the two CID lengths and the token, as in the exact
    // close case: flags, version, two length bytes, token width, payload
    // length, packet number.
    let overhead = 12 + MAX_CID_SIZE + probe_conn.handshake_cid.len();
    // One byte past the fit boundary leaves less than the reserved room, so the
    // preflight must reject it.
    let over_token_len = MAX_SIZE - RESERVE - overhead + 1;

    for (token_len, expect_packet) in [(16usize, true), (over_token_len, false)] {
        let mut config = client_config_trusting(&cert);
        config
            .initial_dst_cid_provider(Arc::new(|| crate::ConnectionId::new(&[0x44; MAX_CID_SIZE])));
        let mut endpoint = seeded_endpoint();
        let (_ch, mut conn) = endpoint
            .connect(Instant::now(), config, ADDRESS, "localhost")
            .unwrap();
        assert_eq!(conn.initial_dst_cid.len(), MAX_CID_SIZE);
        assert_eq!(conn.handshake_cid.len(), probe_conn.handshake_cid.len());
        // Exactly the write the Retry handler performs once a valid Retry is
        // accepted, so the builder sees the post-Retry token state.
        let ConnectionSide::Client { token, .. } = &mut conn.side else {
            unreachable!("the client side carries the Retry token state");
        };
        *token = Bytes::from(vec![0xcd; token_len]);

        let mut buf = Vec::new();
        assert_eq!(
            conn.poll_transmit(Instant::now(), NonZeroUsize::MIN, &mut buf)
                .is_some(),
            expect_packet,
            "token length {token_len}"
        );
        if expect_packet {
            // The ClientHello fits beside the token, so the pending Crypto
            // frame must actually be on the wire, and the client Initial is
            // padded to the minimum datagram size inside the budget.
            assert!(conn.stats().frame_tx.crypto > 0);
            assert_eq!(buf.len(), 1200);
            assert!(conn.poll().is_none());
        } else {
            assert!(buf.is_empty());
            assert_matches!(
                conn.poll(),
                Some(Event::ConnectionLost {
                    reason: ConnectionError::TransportError(error)
                }) if error.code == TransportErrorCode::PROTOCOL_VIOLATION
            );
        }
    }
}
#[test]
fn closing_with_a_pending_ack_leaves_exact_close_room() {
    // Long-header budget: flags, version, two CID length bytes, the token width
    // (two bytes for these token lengths), the 2-byte payload length and the
    // 1-byte packet number 0 add up to 12 bytes beside the two CID lengths and
    // the token itself; the datagram budget minus the 16-byte tag is 1184. An
    // ACK of one received packet number without ECN encodes to exactly 5 bytes,
    // so a reservation of ConnectionClose::SIZE_BOUND (25) makes 30 remaining
    // the exact fit for both frames, while 29 and 25 must skip the ACK and send
    // only the close. The token length pins the remaining space after the header.
    const MAX_SIZE: usize = 1200 - 16;
    for (remaining, acks_expected) in [(25usize, 0u64), (29, 0), (30, 1)] {
        let (cert, _) = own_cert_key();
        // Probe the local CID length on a seeded endpoint: both connections use
        // the same generator, and the remote Initial CID length is pinned below.
        let mut probe_config = client_config_trusting(&cert);
        probe_config
            .initial_dst_cid_provider(Arc::new(|| crate::ConnectionId::new(&[0x44; MAX_CID_SIZE])));
        let mut endpoint = seeded_endpoint();
        let (_probe_ch, probe_conn) = endpoint
            .connect(Instant::now(), probe_config, ADDRESS, "localhost")
            .unwrap();
        let overhead = 12 + MAX_CID_SIZE + probe_conn.handshake_cid.len();
        let token_len = MAX_SIZE - overhead - remaining;

        let mut config = client_config_trusting(&cert);
        config
            .initial_dst_cid_provider(Arc::new(|| crate::ConnectionId::new(&[0x44; MAX_CID_SIZE])));
        config.token_store(Arc::new(FixedTokenStore { len: token_len }));
        let mut endpoint = seeded_endpoint();
        let (_ch, mut conn) = endpoint
            .connect(Instant::now(), config, ADDRESS, "localhost")
            .unwrap();
        assert_eq!(conn.initial_dst_cid.len(), MAX_CID_SIZE);
        assert_eq!(conn.handshake_cid.len(), probe_conn.handshake_cid.len());

        let now = Instant::now();
        conn.spaces[SpaceId::Initial]
            .for_path(PathId::ZERO)
            .pending_acks
            .insert_one(0, now);
        conn.close(now, 0u32.into(), Bytes::new());

        let mut buf = Vec::new();
        conn.poll_transmit(now, NonZeroUsize::MIN, &mut buf)
            .expect("the close packet must fit");
        assert!(buf.len() <= 1200);
        let stats = conn.stats();
        assert_eq!(stats.frame_tx.connection_close, 1);
        assert_eq!(stats.frame_tx.acks, acks_expected, "remaining {remaining}");
    }
}

#[test]
fn a_peer_min_ack_delay_above_the_rtt_ceiling_stays_ordered() {
    use super::ack_frequency::AckFrequencyState;

    let mut peer = TransportParameters::default();
    for (min_us, rtt_ms, configured, expected_ms) in [
        (90_000, 3, None, 90),
        (90_000, 3, Some(40), 90),
        (10_000, 7, None, 25),
        (10_000, 7, Some(40), 25),
        (50_000, 60, None, 50),
        (50_000, 60, Some(10), 50),
    ] {
        peer.min_ack_delay = Some(VarInt::from_u32(min_us));
        let mut config = AckFrequencyConfig::default();
        config.max_ack_delay = configured.map(Duration::from_millis);
        let state = AckFrequencyState::new(Duration::from_millis(30));
        assert_eq!(
            state.candidate_max_ack_delay(Duration::from_millis(rtt_ms), &config, &peer),
            Duration::from_millis(expected_ms),
            "min {min_us} us, rtt {rtt_ms} ms, configured {configured:?}"
        );
    }
}

// A connection closed by the very first packet drains on its close timer, not on
// the idle timeout. The exchange carries no token at all, which is the ordinary
// unvalidated first contact.
#[test]
fn a_close_in_the_first_packet_drains_on_the_close_timer() {
    let (cert, key) = own_cert_key();
    let server = Arc::new(ServerConfig::with_single_cert(vec![cert.clone()], key).unwrap());
    let mut server_endpoint =
        Endpoint::new(Arc::new(EndpointConfig::default()), Some(server), true);
    let config = client_config_trusting(&cert);
    let mut client_endpoint = seeded_endpoint();
    let (_ch, mut client) = client_endpoint
        .connect(Instant::now(), config, ADDRESS, "localhost")
        .unwrap();
    let now = Instant::now();
    client.close(now, VarInt::from_u32(0), Bytes::new());
    let mut buf = Vec::new();
    client
        .poll_transmit(now, NonZeroUsize::MIN, &mut buf)
        .expect("the close leaves in the first Initial");

    let from = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5000);
    let Some(DatagramEvent::NewConnection(incoming)) = server_endpoint.handle(
        now,
        FourTuple::new(from, None),
        None,
        BytesMut::from(&buf[..]),
        &mut Vec::new(),
    ) else {
        panic!("the first Initial must open an incoming connection");
    };
    let Ok((_ch, mut conn)) = server_endpoint.accept(incoming, now, &mut Vec::new(), None) else {
        panic!("a close in the first Initial is accepted");
    };
    assert!(conn.is_closed());
    let deadline = conn.poll_timeout().expect("the close timer");
    assert!(deadline > now, "a real timer, not an immediate expiry");
    // The close timer is min(3 * PTO, MAX_THREE_PTO) (connection/mod.rs
    // set_close_timer). Before any RTT sample the Initial-space PTO is
    // pto_base() = initial_rtt + 4 * (initial_rtt / 2) = 3 * initial_rtt, and
    // the default transport initial_rtt is 333 ms (config/transport.rs), so the
    // deadline is 3 * 999 ms from `now` — far below any idle timeout.
    assert!(
        deadline <= now + Duration::from_millis(3_000),
        "three deterministic Initial-space PTOs, not the idle timeout: {:?}",
        deadline - now
    );
    conn.handle_timeout(deadline);
    assert!(conn.is_drained());
}

// The peer decides how long three PTO are: its answers make the RTT, and its transport
// parameters the acknowledgement delay. The closing period has a bound of its own.
#[test]
fn a_slow_peer_does_not_prolong_the_closing_period() {
    let (cert, key) = own_cert_key();
    let mut config = ServerConfig::with_single_cert(vec![cert.clone()], key).unwrap();
    let mut transport = crate::TransportConfig::default();
    transport.initial_rtt(Duration::from_secs(5));
    config.transport_config(Arc::new(transport));
    let mut server_endpoint = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(config)),
        true,
    );
    let (_ch, mut client) = seeded_endpoint()
        .connect(
            Instant::now(),
            client_config_trusting(&cert),
            ADDRESS,
            "localhost",
        )
        .unwrap();
    let now = Instant::now();
    let mut buf = Vec::new();
    client
        .poll_transmit(now, NonZeroUsize::MIN, &mut buf)
        .expect("the first Initial");
    let from = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5001);
    let Some(DatagramEvent::NewConnection(incoming)) = server_endpoint.handle(
        now,
        FourTuple::new(from, None),
        None,
        BytesMut::from(&buf[..]),
        &mut Vec::new(),
    ) else {
        panic!("the first Initial must open an incoming connection");
    };
    let Ok((_ch, mut conn)) = server_endpoint.accept(incoming, now, &mut Vec::new(), None) else {
        panic!("an ordinary first Initial is accepted");
    };
    conn.ack_frequency.peer_max_ack_delay = Duration::from_millis((1 << 14) - 1);
    conn.close(now, VarInt::from_u32(1), Bytes::new());
    let deadline = conn.poll_timeout().expect("the close timer");
    assert_eq!(deadline - now, Duration::from_secs(3));
    conn.handle_timeout(deadline);
    assert!(conn.is_drained());
}

// A server Retry, issued through the real `Endpoint::retry` path, hands the
// client a Retry token that the client stores and carries on every later
// Initial. A fitting token must leave a normal, fully padded Initial with the
// ClientHello on the wire, and the preflight must stay in place for it.
#[test]
fn a_fitting_retry_token_leaves_a_normal_initial() {
    let (cert, key) = own_cert_key();
    let server = Arc::new(ServerConfig::with_single_cert(vec![cert.clone()], key).unwrap());
    let mut server_endpoint =
        Endpoint::new(Arc::new(EndpointConfig::default()), Some(server), true);
    let config = client_config_trusting(&cert);
    let mut client_endpoint = seeded_endpoint();
    let (_ch, mut conn) = client_endpoint
        .connect(Instant::now(), config, ADDRESS, "localhost")
        .unwrap();

    let now = Instant::now();
    let mut buf = Vec::new();
    conn.poll_transmit(now, NonZeroUsize::MIN, &mut buf)
        .expect("the first Initial");
    assert!(buf.len() <= 1200);
    let from = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5000);
    let Some(DatagramEvent::NewConnection(incoming)) = server_endpoint.handle(
        now,
        FourTuple::new(from, None),
        None,
        BytesMut::from(&buf[..]),
        &mut Vec::new(),
    ) else {
        panic!("the first Initial must open an incoming connection");
    };
    assert!(incoming.may_retry(), "a fresh incoming may be retried");
    let mut retry_buf = Vec::new();
    let retry = server_endpoint
        .retry(incoming, &mut retry_buf)
        .expect("the server issues one Retry");
    assert_eq!(retry.destination, from);
    assert!(!retry_buf.is_empty());

    // The Retry carries the client's source CID as its destination, so the
    // client endpoint routes it to the live connection.
    let Some(DatagramEvent::ConnectionEvent(_, event)) = client_endpoint.handle(
        now,
        FourTuple::new(ADDRESS, None),
        None,
        BytesMut::from(&retry_buf[..]),
        &mut Vec::new(),
    ) else {
        panic!("the Retry must reach the client connection");
    };
    let crypto_before = conn.stats().frame_tx.crypto;
    conn.handle_event(event);
    let ConnectionSide::Client { token, .. } = &conn.side else {
        unreachable!("the client side carries the Retry token state");
    };
    assert!(!token.is_empty(), "the Retry token is stored for resending");

    // The retransmission may be pacing-delayed: advance to the next armed
    // timer as virtual time, bounded, never sleeping.
    let mut now = now;
    let mut buf = Vec::new();
    if conn
        .poll_transmit(now, NonZeroUsize::MIN, &mut buf)
        .is_none()
    {
        // The retransmission is pacing-delayed: advance virtual time to the
        // armed timer, bounded, and drive it once — never sleeping.
        assert!(buf.is_empty(), "a pacing hold emits no bytes");
        let deadline = conn.poll_timeout().expect("the retransmission timer");
        assert!(deadline >= now);
        assert!(
            deadline - now <= Duration::from_secs(1),
            "a bounded pacing delay, not a long backoff: {:?}",
            deadline - now
        );
        conn.handle_timeout(deadline);
        now = deadline;
        assert!(
            conn.poll_transmit(now, NonZeroUsize::MIN, &mut buf)
                .is_some(),
            "the token-bearing Initial is retransmitted"
        );
    }
    assert!(!buf.is_empty());
    assert_eq!(
        buf.len(),
        1200,
        "the fitting Retry token keeps the minimum packet inside the budget"
    );
    assert!(
        conn.stats().frame_tx.crypto > crypto_before,
        "the ClientHello rides on the retransmitted Initial"
    );
    assert!(conn.poll().is_none());

    // The retransmitted Initial carries the Retry token, so the server accepts
    // it as address-validated.
    let Some(DatagramEvent::NewConnection(incoming)) = server_endpoint.handle(
        now,
        FourTuple::new(from, None),
        None,
        BytesMut::from(&buf[..]),
        &mut Vec::new(),
    ) else {
        panic!("the token-bearing Initial must open an incoming connection");
    };
    assert!(
        incoming.remote_address_validated(),
        "the emitted Retry token validates the client address"
    );
    assert!(!incoming.may_retry(), "the Retry token is spent");
    server_endpoint
        .accept(incoming, now, &mut Vec::new(), None)
        .expect("the validated incoming is accepted");
}
