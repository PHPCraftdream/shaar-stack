//! In-memory test fixtures: a throwaway rcgen CA and leaf, plus loopback-only
//! rustls DoT and h2 DoH servers on `127.0.0.1:0` that record every DNS
//! question they receive and count every open socket. Certificates are
//! generated fresh per server; no port or identity is shared between tests.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use rcgen::{BasicConstraints, Certificate, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// The catalog TLS name every well-behaved fixture presents.
pub(in crate::startup::preflight::secure) const TLS_NAME: &str = "resolver.dns-wire-tls.test";

/// The DoH path the good fixture serves.
pub(in crate::startup::preflight::secure) const DOH_PATH: &str = "/dns-query";

/// Behavior knobs of the loopback DoT fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DotMode {
    /// Answer the recorded question with valid A records.
    Answer,
    /// Answer but push every response byte separately (split frames).
    SplitFrame,
    /// Accept TCP but never start or finish the TLS handshake.
    StallTls,
    /// Complete TLS, read the question, and then never answer.
    StallAfterQuestion,
    /// Declare 65535-byte frames forever: an overlength frame the client must
    /// reject on its declared length (the flood also opens a 48 KiB gap the
    /// single-frame read path never reaches).
    Flood,
    /// Present a valid chain whose SAN is a different name.
    WrongSan,
    /// Present a long-expired leaf certificate.
    Expired,
    /// Present a chain signed by a CA the client does not trust.
    Untrusted,
}

/// Behavior knobs of the loopback DoH fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::startup::preflight::secure) enum DohMode {
    /// Answer with valid A records.
    Answer,
    /// Reply with an HTTP 302 redirect.
    Redirect,
    /// Reply with an HTTP 429 rate limit.
    RateLimited,
    /// Reply 200 with a wrong content type.
    WrongContentType,
    /// Reply with an oversized h2 decoded header list.
    HugeHeaders,
    /// Reply with a body over the 4096-byte DNS bound.
    HugeBody,
    /// Answer only a well-formed GET to the exact DoH path.
    GetAnswer,
    /// Require POST and reject other methods.
    ExpectPost,
    /// Answer the GET with one valid A record holding a loopback address the
    /// production wire filter must drop.
    LoopbackAnswer,
}

/// Recorded HTTP/2 request details from the DoH fixture.
#[derive(Clone)]
pub(in crate::startup::preflight::secure) struct DohRequestRecord {
    /// The HTTP method.
    pub(in crate::startup::preflight::secure) method: String,
    /// The request URI, including its query string.
    pub(in crate::startup::preflight::secure) uri: String,
    /// Every raw accept header value, including duplicates.
    pub(super) accept: Vec<Vec<u8>>,
    /// The request body bytes after the stream ends.
    pub(super) body: Vec<u8>,
    /// Whether the request body stream ended with the initial headers.
    pub(super) ended_at_headers: bool,
}

/// A running loopback fixture: its address, its recorded questions, and the
/// number of currently open accepted sockets.
pub(in crate::startup::preflight::secure) struct FixtureServer {
    /// The numeric loopback dial address.
    pub(in crate::startup::preflight::secure) addr: SocketAddrV4,
    /// The CA a well-behaved client trusts; the certificate this server
    /// actually presents chains to it, except under `DotMode::Untrusted`, where
    /// the presented leaf is signed by a different stranger CA.
    pub(in crate::startup::preflight::secure) ca: CertificateDer<'static>,
    /// Every DNS question the server received, in order.
    pub(in crate::startup::preflight::secure) questions: Arc<Mutex<Vec<Vec<u8>>>>,
    /// The count of accepted sockets that have not closed yet.
    pub(super) opens: Arc<AtomicUsize>,
    /// The full request URI seen by the DoH fixture (authority + path).
    pub(in crate::startup::preflight::secure) requests: Arc<Mutex<Vec<String>>>,
    /// Method, URI, accept header, and body bytes of every DoH request.
    pub(in crate::startup::preflight::secure)
    request_details: Arc<Mutex<Vec<DohRequestRecord>>>,
    /// The TLS SNI name seen at handshake on every accepted connection.
    pub(in crate::startup::preflight::secure) sni: Arc<Mutex<Vec<String>>>,
    /// The accept-loop task; aborted on drop so no listener task survives
    /// fixture teardown.
    pub(super) listener: tokio::task::JoinHandle<()>,
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

/// Decrements `opens` when the accepted socket's serving task ends.
struct OpenGuard(Arc<AtomicUsize>);

impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Generate a fresh self-signed throwaway CA.
pub(super) fn generate_ca() -> (Certificate, KeyPair) {
    let key_pair = KeyPair::generate().expect("fixture CA key generation succeeds");
    let mut params =
        CertificateParams::new(vec!["fixture ca".to_owned()]).expect("fixture CA parameters");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
    ];
    let certificate = params
        .self_signed(&key_pair)
        .expect("fixture CA signs itself");
    (certificate, key_pair)
}

/// Generate a fresh leaf for `san`, signed by `ca`; `expired` pins an old
/// validity window via `rcgen::date_time_ymd` (no time dependency added).
pub(super) fn generate_leaf(
    ca: &Certificate,
    ca_key: &KeyPair,
    san: &str,
    expired: bool,
) -> (Certificate, KeyPair) {
    let key_pair = KeyPair::generate().expect("fixture leaf key generation succeeds");
    let mut params = CertificateParams::new(vec![san.to_owned()]).expect("fixture leaf parameters");
    if expired {
        params.not_before = rcgen::date_time_ymd(2019, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 1, 1);
    }
    let certificate = params
        .signed_by(&key_pair, ca, ca_key)
        .expect("fixture CA signs leaf");
    (certificate, key_pair)
}

/// The client-side root store trusting exactly the fixture CA.
pub(in crate::startup::preflight::secure) fn fixture_roots(
    ca: &CertificateDer<'static>,
) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).expect("fixture CA is a valid root");
    roots
}

/// The IPv4 form of a loopback listener address.
fn loopback_v4(addr: SocketAddr) -> SocketAddrV4 {
    match addr {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => unreachable!("the fixtures bind 127.0.0.1"),
    }
}

/// The rustls server config presenting `leaf` with its chain.
fn server_config(leaf: &Certificate, ca: &Certificate, leaf_key: &KeyPair) -> TlsAcceptor {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone(), ca.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .expect("fixture server certificate");
    TlsAcceptor::from(Arc::new(config))
}

/// Choose the presented identity and the CA a well-behaved client trusts.
/// Under `DotMode::Untrusted` the presented chain is signed by a stranger CA,
/// so a client trusting the returned CA must reject it.
fn dot_identity(
    mode: DotMode,
) -> (
    Certificate,
    KeyPair,
    Certificate,
    KeyPair,
    CertificateDer<'static>,
) {
    let (ca, ca_key) = generate_ca();
    let (leaf, leaf_key) = match mode {
        DotMode::WrongSan => generate_leaf(&ca, &ca_key, "other.host.test", false),
        DotMode::Expired => generate_leaf(&ca, &ca_key, TLS_NAME, true),
        DotMode::Untrusted => {
            let (stranger, stranger_key) = generate_ca();
            let (leaf, leaf_key) = generate_leaf(&stranger, &stranger_key, TLS_NAME, false);
            return (stranger, stranger_key, leaf, leaf_key, ca.der().clone());
        }
        _ => generate_leaf(&ca, &ca_key, TLS_NAME, false),
    };
    let trusted = ca.der().clone();
    (ca, ca_key, leaf, leaf_key, trusted)
}

/// Start the loopback DoT fixture; behavior per `mode`.
pub(super) async fn start_dot(mode: DotMode) -> FixtureServer {
    let (ca, _ca_key, leaf, leaf_key, trusted) = dot_identity(mode);
    let acceptor = server_config(&leaf, &ca, &leaf_key);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback bind");
    let addr = loopback_v4(listener.local_addr().expect("local addr"));
    let questions = Arc::new(Mutex::new(Vec::new()));
    let opens = Arc::new(AtomicUsize::new(0));
    let sni = Arc::new(Mutex::new(Vec::new()));
    let listener_task = tokio::spawn(serve_dot(
        listener,
        acceptor,
        mode,
        questions.clone(),
        opens.clone(),
        sni.clone(),
    ));
    FixtureServer {
        addr,
        ca: trusted,
        questions,
        opens,
        requests: Arc::new(Mutex::new(Vec::new())),
        request_details: Arc::new(Mutex::new(Vec::new())),
        sni,
        listener: listener_task,
    }
}

/// The accept loop of the DoT fixture.
#[allow(clippy::too_many_arguments)]
async fn serve_dot(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    mode: DotMode,
    questions: Arc<Mutex<Vec<Vec<u8>>>>,
    opens: Arc<AtomicUsize>,
    sni: Arc<Mutex<Vec<String>>>,
) {
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => return,
        };
        opens.fetch_add(1, Ordering::SeqCst);
        let guard = OpenGuard(opens.clone());
        let acceptor = acceptor.clone();
        let questions = questions.clone();
        let sni = sni.clone();
        tokio::spawn(async move {
            let _guard = guard;
            handle_dot(tcp, acceptor, mode, questions, sni).await;
        });
    }
}

/// Serve one DoT connection; a quiet end just drops the guard.
async fn handle_dot(
    mut tcp: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    mode: DotMode,
    questions: Arc<Mutex<Vec<Vec<u8>>>>,
    sni: Arc<Mutex<Vec<String>>>,
) {
    if mode == DotMode::StallTls {
        // Never handshake: keep reading until the client side disappears.
        let mut sink = [0u8; 512];
        while tcp.read(&mut sink).await.unwrap_or(0) > 0 {}
        return;
    }
    let mut tls = match acceptor.accept(tcp).await {
        Ok(stream) => stream,
        Err(_) => return,
    };
    if let Some(name) = tls.get_ref().1.server_name() {
        sni.lock().expect("fixture lock").push(name.to_owned());
    }
    let question = match read_frame(&mut tls).await {
        Some(frame) => frame,
        None => return,
    };
    questions.lock().expect("fixture lock").push(question);
    let reply = build_reply(&questions, 1, 2, 3, 4, 120);
    match mode {
        DotMode::Answer => {
            push_frame(&mut tls, &reply).await;
        }
        DotMode::SplitFrame => {
            // One RFC 7858 frame for the full reply, but the payload is
            // written one byte at a time so the client sees fragmented
            // underlying reads of a single valid response frame.
            use tokio::io::AsyncWriteExt;
            let length = (reply.len() as u16).to_be_bytes();
            if tls.write_all(&length).await.is_err() {
                return;
            }
            for byte in &reply {
                if tls.write_all(std::slice::from_ref(byte)).await.is_err() {
                    return;
                }
            }
            let _ = tls.flush().await;
        }
        DotMode::StallAfterQuestion => {
            // Never answer, but keep draining so a client drop is noticed.
            loop {
                let mut sink = [0u8; 512];
                if tls.read(&mut sink).await.unwrap_or(0) == 0 {
                    return;
                }
            }
        }
        DotMode::Flood => {
            use tokio::io::AsyncWriteExt;
            let chunk = [0u8; 16 * 1024];
            // A declared 65535-byte frame followed by endless payload: the
            // client must cut the stream on the oversized declared frame
            // length instead of trusting a byte of the flood.
            loop {
                if tls.write_all(&0xFFFF_u16.to_be_bytes()).await.is_err() {
                    return;
                }
                if tls.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        }
        _ => return,
    }
    let mut sink = [0u8; 512];
    while tls.read(&mut sink).await.unwrap_or(0) > 0 {}
}

/// Read one RFC 7858 frame from the fixture's TLS stream.
async fn read_frame(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> Option<Vec<u8>> {
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await.ok()?;
    let length = usize::from(u16::from_be_bytes(length));
    let mut frame = vec![0u8; length];
    stream.read_exact(&mut frame).await.ok()?;
    Some(frame)
}

/// Write one RFC 7858 frame to the fixture's TLS stream.
async fn push_frame(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    payload: &[u8],
) {
    use tokio::io::AsyncWriteExt;
    let length = (payload.len() as u16).to_be_bytes();
    if stream.write_all(&length).await.is_err() {
        return;
    }
    let _ = stream.write_all(payload).await;
    let _ = stream.flush().await;
}

/// Start the loopback DoH fixture; behavior per `mode`.
pub(super) async fn start_doh(mode: DohMode) -> FixtureServer {
    start_doh_on(Ipv4Addr::LOCALHOST, TLS_NAME, mode).await
}

/// Start the DoH fixture bound to `host` presenting `tls_name`; the A3
/// witnesses bind distinct 127/8 hosts. Behavior per `mode`.
pub(in crate::startup::preflight::secure) async fn start_doh_on(
    host: Ipv4Addr,
    tls_name: &str,
    mode: DohMode,
) -> FixtureServer {
    // This fixture must never bind publicly; both 127/8 witnesses are fine.
    assert!(
        host.is_loopback(),
        "start_doh_on binds loopback addresses only"
    );
    let (ca, ca_key) = generate_ca();
    let (leaf, leaf_key) = generate_leaf(&ca, &ca_key, tls_name, false);
    let acceptor = server_config(&leaf, &ca, &leaf_key);
    let listener = TcpListener::bind((host, 0))
        .await
        .expect("loopback bind");
    let addr = loopback_v4(listener.local_addr().expect("local addr"));
    let questions = Arc::new(Mutex::new(Vec::new()));
    let opens = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let request_details = Arc::new(Mutex::new(Vec::new()));
    let sni = Arc::new(Mutex::new(Vec::new()));
    let listener_task = tokio::spawn(serve_doh(
        listener,
        acceptor,
        mode,
        questions.clone(),
        opens.clone(),
        requests.clone(),
        request_details.clone(),
        sni.clone(),
    ));
    FixtureServer {
        addr,
        ca: ca.der().clone(),
        questions,
        opens,
        requests,
        request_details,
        sni,
        listener: listener_task,
    }
}

/// The accept loop of the DoH fixture.
#[allow(clippy::too_many_arguments)]
async fn serve_doh(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    mode: DohMode,
    questions: Arc<Mutex<Vec<Vec<u8>>>>,
    opens: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
    request_details: Arc<Mutex<Vec<DohRequestRecord>>>,
    sni: Arc<Mutex<Vec<String>>>,
) {
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => return,
        };
        opens.fetch_add(1, Ordering::SeqCst);
        let guard = OpenGuard(opens.clone());
        let acceptor = acceptor.clone();
        let questions = questions.clone();
        let requests = requests.clone();
        let request_details = request_details.clone();
        let sni = sni.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let _ = handle_doh(
                tcp,
                acceptor,
                mode,
                questions,
                requests,
                request_details,
                sni,
            )
            .await;
        });
    }
}

/// Serve one DoH connection with h2; a client drop ends it quietly.
async fn handle_doh(
    tcp: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    mode: DohMode,
    questions: Arc<Mutex<Vec<Vec<u8>>>>,
    requests: Arc<Mutex<Vec<String>>>,
    request_details: Arc<Mutex<Vec<DohRequestRecord>>>,
    sni: Arc<Mutex<Vec<String>>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tls = acceptor.accept(tcp).await?;
    if let Some(name) = tls.get_ref().1.server_name() {
        sni.lock().expect("fixture lock").push(name.to_owned());
    }
    let mut connection = h2::server::handshake(tls).await?;
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        let (request, mut body) = request.into_parts();
        let method = request.method.to_string();
        let uri = request.uri.to_string();
        let accept_values = request
            .headers
            .get_all(http::header::ACCEPT)
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect::<Vec<_>>();
        let ended_at_headers = body.is_end_stream();
        requests.lock().expect("fixture lock").push(uri.clone());
        let mut body_bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            body.flow_control().release_capacity(chunk.len())?;
            body_bytes.extend_from_slice(&chunk);
        }
        request_details
            .lock()
            .expect("fixture lock")
            .push(DohRequestRecord {
                method: method.clone(),
                uri: uri.clone(),
                accept: accept_values.clone(),
                body: body_bytes.clone(),
                ended_at_headers,
            });
        let get_mode = matches!(mode, DohMode::GetAnswer | DohMode::LoopbackAnswer);
        let get_question = if get_mode
            && method == "GET"
            && request.uri.path() == DOH_PATH
            && accept_values.len() == 1
            && accept_values[0].as_slice() == b"application/dns-message"
            && body_bytes.is_empty()
        {
            request
                .uri
                .query()
                .and_then(|query| query.strip_prefix("dns="))
                .and_then(decode_base64url_no_pad)
        } else {
            None
        };
        let rejection = if get_mode && method != "GET" {
            Some(http::StatusCode::METHOD_NOT_ALLOWED)
        } else if get_mode && get_question.is_none() {
            Some(http::StatusCode::BAD_REQUEST)
        } else if mode == DohMode::ExpectPost && method != "POST" {
            Some(http::StatusCode::METHOD_NOT_ALLOWED)
        } else {
            None
        };
        let question = if get_mode {
            get_question.unwrap_or_default()
        } else {
            body_bytes
        };
        if rejection.is_none() {
            questions.lock().expect("fixture lock").push(question);
        }
        // The answer octets: `LoopbackAnswer` serves a loopback address the
        // production wire filter must refuse; every other good mode serves
        // the fixed public address.
        let (a, b, c, d) = if mode == DohMode::LoopbackAnswer {
            (127, 0, 0, 1)
        } else {
            (1, 2, 3, 4)
        };
        let reply = if rejection.is_none() {
            build_reply(&questions, a, b, c, d, 120)
        } else {
            Vec::new()
        };
        let response = if let Some(status) = rejection {
            // A valid content type, so only the status check can turn this into an error.
            http::Response::builder()
                .status(status)
                .header("content-type", "application/dns-message")
                .body(())
        } else {
            match mode {
                DohMode::Redirect => http::Response::builder()
                    .status(302)
                    .header("location", "https://elsewhere.test/dns-query")
                    .body(()),
                DohMode::RateLimited => http::Response::builder().status(429).body(()),
                DohMode::WrongContentType => http::Response::builder()
                    .status(200)
                    .header("content-type", "text/plain")
                    .body(()),
                DohMode::HugeHeaders => {
                    let padding = "x".repeat(16 * 1024);
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/dns-message")
                        .header("x-padding", padding)
                        .body(())
                }
                _ => http::Response::builder()
                    .status(200)
                    .header("content-type", "application/dns-message")
                    .body(()),
            }
        }?;
        let mut send_stream = respond.send_response(response, false)?;
        match mode {
            DohMode::Answer
            | DohMode::WrongContentType
            | DohMode::GetAnswer
            | DohMode::LoopbackAnswer
            | DohMode::ExpectPost => {
                send_stream.send_data(tokio_util::bytes::Bytes::from(reply), true)?;
            }
            DohMode::HugeBody => {
                let mut huge = reply;
                huge.resize(5 * 1024, 0);
                send_stream.send_data(tokio_util::bytes::Bytes::from(huge), true)?;
            }
            _ => {
                send_stream.send_data(tokio_util::bytes::Bytes::new(), true)?;
            }
        }
    }
    Ok(())
}

/// Decode exactly one canonical, unpadded RFC 4648 base64url query value.
fn decode_base64url_no_pad(query: &str) -> Option<Vec<u8>> {
    if query.is_empty() || query.len() > 683 || query.contains('&') || query.contains('=') {
        return None;
    }
    let mut decoded = Vec::with_capacity(query.len() * 3 / 4);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in query.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            decoded.push(((accumulator >> bits) & 0xff) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    if bits == 6 || (bits != 0 && accumulator != 0) {
        return None;
    }
    if decoded.len() < 12 || decoded.len() > 512 {
        return None;
    }
    Some(decoded)
}

/// Hand-encode a DNS response: id/flags, echoed question, and the given answer
/// records (QNAME wire bytes, TTL, and A octets each).
pub(super) fn encode_response(
    id: u16,
    flags: u16,
    question: &[u8],
    answers: &[(&[u8], u32, [u8; 4])],
) -> Vec<u8> {
    let mut response = Vec::with_capacity(12 + question.len() + 16 * answers.len());
    response.extend_from_slice(&id.to_be_bytes());
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    response.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    response.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    response.extend_from_slice(&question[12..]);
    for (owner, ttl, octets) in answers {
        response.extend_from_slice(owner);
        response.extend_from_slice(&1u16.to_be_bytes()); // TYPE: A
        response.extend_from_slice(&1u16.to_be_bytes()); // CLASS: IN
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        response.extend_from_slice(octets);
    }
    response
}

/// Build the fixture's good answer for the most recent recorded question.
fn build_reply(
    questions: &Arc<Mutex<Vec<Vec<u8>>>>,
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    ttl: u32,
) -> Vec<u8> {
    let guard = questions.lock().expect("fixture lock");
    let question = guard.last().cloned().unwrap_or_default();
    drop(guard);
    let id = if question.len() >= 2 {
        u16::from_be_bytes([question[0], question[1]])
    } else {
        0
    };
    // The answer owner is the question's own QNAME wire bytes.
    let owner_end = question.len().saturating_sub(4);
    let owner = if owner_end > 12 {
        &question[12..owner_end]
    } else {
        &question[12..12]
    };
    encode_response(id, 0x8180, &question, &[(owner, ttl, [a, b, c, d])])
}
