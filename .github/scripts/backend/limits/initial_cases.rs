use std::io::Cursor;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use assert_matches::assert_matches;
use bytes::{Bytes, BytesMut};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use super::*;

use crate::{
    ClientConfig, Connection, ConnectionError, DEFAULT_SUPPORTED_VERSIONS, DatagramEvent, Endpoint,
    EndpointConfig, Event, FourTuple, Instant, MAX_CID_SIZE, PathId, ServerConfig, TokenStore,
    TransportErrorCode, VarInt,
};

use crate::crypto::ServerConfig as _;
use crate::crypto::rustls::{QuicClientConfig, configured_provider};
use crate::packet::{FixedLengthConnectionIdParser, Header, ProtectedHeader, SpaceId};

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

/// Answers a client Initial with a hand-built Retry whose token is `token` bytes.
/// Returns an instant at which the pacer has let the next flight go.
fn answer_with_retry(
    endpoint: &mut Endpoint,
    conn: &mut Connection,
    server: &ServerConfig,
    now: Instant,
    token: &[u8],
) -> Instant {
    let mut buf = Vec::new();
    let transmit = conn
        .poll_transmit(now, NonZeroUsize::MIN, &mut buf)
        .expect("the first Initial must fit");
    assert_eq!(transmit.destination, ADDRESS);
    let decoded = ProtectedHeader::decode(
        &mut Cursor::new(&buf),
        &FixedLengthConnectionIdParser::new(0),
        DEFAULT_SUPPORTED_VERSIONS,
        true,
    )
    .unwrap();
    let ProtectedHeader::Initial(initial) = decoded else {
        panic!("expected an Initial packet");
    };
    let mut retry = Vec::new();
    Header::Retry {
        dst_cid: initial.src_cid,
        src_cid: crate::ConnectionId::new(&[0x07; 20]),
        version: initial.version,
    }
    .encode(&mut retry);
    retry.extend_from_slice(token);
    let tag = server
        .crypto
        .retry_tag(initial.version, initial.dst_cid, &retry);
    retry.extend_from_slice(&tag);
    match endpoint.handle(
        now,
        FourTuple::new(ADDRESS, None),
        None,
        BytesMut::from(&retry[..]),
        &mut Vec::new(),
    ) {
        Some(DatagramEvent::ConnectionEvent(_, event)) => conn.handle_event(event),
        _ => panic!("a Retry must be routed to the client connection"),
    }
    assert_eq!(
        conn.total_authed_packets, 1,
        "the Retry reached the packet handler"
    );
    assert!(conn.retry_src_cid.is_some(), "the Retry was accepted");
    assert!(
        !conn.spaces[SpaceId::Initial].pending.crypto.is_empty(),
        "the ClientHello is queued again"
    );
    // The conditions of sending it, one by one.
    assert!(
        conn.crypto_state.has_keys(EncryptionLevel::Initial),
        "Initial keys are installed"
    );
    assert!(
        conn.space_can_send(SpaceId::Initial, PathId::ZERO, 1200, false)
            .other,
        "the space has something to send"
    );
    assert!(
        conn.scheduling_info(PathId::ZERO).may_send_data,
        "the path may carry it"
    );
    let path = conn.path_data(PathId::ZERO);
    let (in_flight, window) = (path.in_flight.bytes, path.congestion.window());
    assert!(
        in_flight + 1200 < window,
        "no room: {in_flight} of {window}"
    );
    // The pacer spaces the second flight out: it waits, it does not refuse.
    let later = now + Duration::from_secs(1);
    assert_eq!(
        conn.path_data_mut(PathId::ZERO).pacing_delay(1200, later),
        None,
        "the pacer lets it go"
    );
    later
}

fn retry_client(cert: &CertificateDer<'static>) -> (Endpoint, Connection) {
    let mut config = client_config_trusting(cert);
    config.token_store(Arc::new(FixedTokenStore { len: 0 }));
    let mut endpoint = seeded_endpoint();
    let (_ch, conn) = endpoint
        .connect(Instant::now(), config, ADDRESS, "localhost")
        .unwrap();
    (endpoint, conn)
}

#[test]
fn an_oversized_retry_token_stops_the_connection() {
    let (cert, key) = own_cert_key();
    let server = ServerConfig::with_single_cert(vec![cert.clone()], key).unwrap();
    let (mut endpoint, mut conn) = retry_client(&cert);
    let later = answer_with_retry(
        &mut endpoint,
        &mut conn,
        &server,
        Instant::now(),
        &[0xcd; 1200],
    );
    let mut buf = Vec::new();
    assert!(
        conn.poll_transmit(later, NonZeroUsize::MIN, &mut buf)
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
fn a_fitting_retry_token_leaves_a_normal_initial() {
    let (cert, key) = own_cert_key();
    let server = ServerConfig::with_single_cert(vec![cert.clone()], key).unwrap();
    let (mut endpoint, mut conn) = retry_client(&cert);
    let crypto_before = conn.stats().frame_tx.crypto;
    let later = answer_with_retry(
        &mut endpoint,
        &mut conn,
        &server,
        Instant::now(),
        &[0xcd; 64],
    );
    let mut buf = Vec::new();
    assert!(
        conn.poll_transmit(later, NonZeroUsize::MIN, &mut buf)
            .is_some()
    );
    assert!(buf.len() <= 1200);
    assert!(conn.stats().frame_tx.crypto > crypto_before);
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
        let transmit = conn
            .poll_transmit(now, NonZeroUsize::MIN, &mut buf)
            .expect("the close packet must fit");
        assert!(buf.len() <= 1200);
        let stats = conn.stats();
        assert_eq!(stats.frame_tx.connection_close, 1);
        assert_eq!(stats.frame_tx.acks, acks_expected, "remaining {remaining}");
    }
}

// A connection closed by the very first packet drains on its close timer, not on
// the idle timeout.
#[test]
fn a_close_in_the_first_packet_drains_on_the_close_timer() {
    let (cert, key) = own_cert_key();
    let server = Arc::new(ServerConfig::with_single_cert(vec![cert.clone()], key).unwrap());
    let mut server_endpoint =
        Endpoint::new(Arc::new(EndpointConfig::default()), Some(server), true);
    let (_client_endpoint, mut client) = retry_client(&cert);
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
    assert!(
        deadline <= now + Duration::from_secs(10),
        "a close timer, not the idle timeout: {:?}",
        deadline - now
    );
    conn.handle_timeout(deadline);
    assert!(conn.is_drained());
}
