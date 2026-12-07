//! The composed shape end to end: two independent Servers over one loopback Ygg
//! transit, with keys, allowlists and lifetimes kept fully separate.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

use super::identity;
use crate::config::{ConfigError, Fallback, PublishAddress, ValidationKind};
use crate::network::{ForwardError, NetworkError, ServiceStream};
use crate::startup::facade::{
    AllowList, Client, Network, NetworkSpec, PeerKey, RunningClient, RunningServer, SdkError,
    Server, Service, StreamPath,
};
use crate::startup::{StartupError, YggStartFailure};
use shaar_ygg::{YggConfig, YggError, YggTransport};

const WAIT: Duration = Duration::from_secs(20);

/// The facade source chain over Network, Forward and Startup transports
/// must disclose no upstream transport error text: the chain renders only
/// fixed redacted messages and the underlying sentinel never survives.
#[test]
fn transport_sdk_errors_render_fixed_text_and_disclose_no_upstream_sentinel() {
    use std::error::Error;
    use std::io;
    const SENTINEL: &str = "sentinel-secret-c0ffee";
    let errors = [
        SdkError::Network(NetworkError::signaling(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            SENTINEL,
        ))),
        SdkError::Forward(crate::network::ForwardError::Io(io::ErrorKind::Other)),
        SdkError::Startup(StartupError::from_ygg(YggError::Io(SENTINEL.to_string()))),
    ];
    for error in &errors {
        let mut chain = vec![error.to_string()];
        let mut current = error.source();
        while let Some(source) = current {
            chain.push(source.to_string());
            current = source.source();
        }
        let mut rendered = chain.join(" | ");
        // The Debug contract must be as redacted as Display.
        rendered.push_str(" | ");
        rendered.push_str(&format!("{error:?}"));
        assert!(
            !rendered.contains(SENTINEL),
            "leaked upstream text: {rendered}"
        );
    }
    assert_eq!(
        errors[0].to_string(),
        "network: signaling carrier initialization failed"
    );
    assert_eq!(errors[1].to_string(), "stream: forwarding I/O failed");
    assert_eq!(
        errors[2].to_string(),
        "startup: Yggdrasil start failed: core I/O error (details withheld)"
    );
    for error in &errors {
        // The facade error wraps one owned error, which has no source of its own.
        let inner = error.source().expect("the facade wraps the owned error");
        assert!(inner.source().is_none(), "unexpected source in {error:?}");
    }
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn key(seed: u8) -> PeerKey {
    PeerKey::of(&identity(seed))
}

async fn client_of(seed: u8, server: &RunningServer) -> Result<RunningClient, SdkError> {
    let address = server
        .local_addr()
        .expect("a started Server has an address");
    let address = if address.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
    } else {
        address
    };
    Client::builder(identity(seed), server.address())
        .server_address(address)
        .build()
        .expect("client builds")
        .start()
        .await
}

/// One request/response on a fresh stream: write and finish while reading to the end,
/// so a reply larger than the flow-control window cannot deadlock the exchange.
async fn exchange(client: &RunningClient, request: &[u8]) -> Vec<u8> {
    let stream = timeout(WAIT, client.connect())
        .await
        .expect("stream opens in time")
        .expect("stream opens");
    let (mut read, mut write) = tokio::io::split(stream);
    let writing = async {
        write.write_all(request).await.unwrap();
        write.shutdown().await.unwrap();
    };
    let reading = async {
        let mut reply = Vec::new();
        read.read_to_end(&mut reply).await.unwrap();
        reply
    };
    let ((), reply) = timeout(WAIT, async { tokio::join!(writing, reading) })
        .await
        .expect("exchange in time");
    reply
}

// Reserved seeds for this acceptance case; none is used elsewhere in this file.
// Seed discipline: every byte here is globally unique across the whole unit
// test binary (process-wide Ygg key claims are excluded by seed). Unique
// cohorts in this file: 0xF8/0xFB-0xFE, 0x9A-0x9E, 0xEE, 0xEF, 0xF0, 0xB7, 0xB8,
// 0xB9-0xBB.
const COMPOSED_SERVER_A: u8 = 0xF8;
const COMPOSED_CLIENT_A: u8 = 0xFB;
const COMPOSED_SERVER_B: u8 = 0xFC;
const COMPOSED_CLIENT_B: u8 = 0xFD;
const COMPOSED_TRANSIT: u8 = 0xFE;
// Distinct seeds for the opposite shutdown-order regression case.
const REVERSE_SERVER_A: u8 = 0x9A;
const REVERSE_CLIENT_A: u8 = 0x9B;
const REVERSE_SERVER_B: u8 = 0x9C;
const REVERSE_CLIENT_B: u8 = 0x9D;
const REVERSE_TRANSIT: u8 = 0x9E;
// Distinct seeds for the target-replacement acceptance case.
const REPLACE_SERVER: u8 = 0xB9;
const REPLACE_CLIENT: u8 = 0xBA;
const REPLACE_TRANSIT: u8 = 0xBB;
// Distinct seeds for the tracked-open failure/recovery and channel cases.
const TRACKED_SERVER: u8 = 0xEE;
const TRACKED_CLIENT: u8 = 0xEF;
const TRACKED_TRANSIT: u8 = 0xF0;

async fn local_transit_listener(seed: u8) -> (YggTransport, u16) {
    for _ in 0..50 {
        let reservation = TcpListener::bind(loopback()).await.unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let config = YggConfig {
            seed: [seed; 32],
            listen: vec![format!("tcp://127.0.0.1:{port}")],
            peers: Vec::new(),
            allowed_public_keys: Vec::new(),
            group_password: None,
        };
        match YggTransport::start(config).await {
            Ok(transit) => return (transit, port),
            Err(YggError::Start { .. }) => {}
            Err(error) => panic!("loopback Ygg listener failed: {error}"),
        }
    }
    panic!("could not bind the loopback Ygg listener");
}

fn composed_server(
    server_seed: u8,
    client_seed: u8,
    reply: &'static [u8],
    calls: Arc<AtomicUsize>,
    bootstrap: SocketAddrV4,
    transit_port: u16,
) -> Server {
    Server::builder(identity(server_seed))
        .allow(AllowList::new([key(client_seed)]).unwrap())
        .handler(move |_peer, mut stream: ServiceStream| {
            let calls = Arc::clone(&calls);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let mut request = Vec::new();
                if !matches!(
                    timeout(WAIT, stream.read_to_end(&mut request)).await,
                    Ok(Ok(_))
                ) {
                    return;
                }
                if !matches!(timeout(WAIT, stream.write_all(reply)).await, Ok(Ok(()))) {
                    return;
                }
                let _ = timeout(WAIT, stream.shutdown()).await;
            }
        })
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
            relay: None,
        }))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
        .build()
        .unwrap()
}

async fn crossed_client_is_refused(
    client_seed: u8,
    server: &RunningServer,
    handler_calls: &AtomicUsize,
    expected_calls: usize,
) {
    let client = match timeout(WAIT, client_of(client_seed, server))
        .await
        .expect("crossed client start resolves")
    {
        Err(error) if is_refusal(&error) => {
            assert_eq!(handler_calls.load(Ordering::SeqCst), expected_calls);
            return;
        }
        Err(error) => panic!("crossed client failed for an unexpected reason: {error}"),
        Ok(client) => client,
    };

    match timeout(WAIT, client.connect())
        .await
        .expect("crossed stream attempt resolves")
    {
        Err(error) if is_refusal(&error) => {}
        Err(error) => panic!("crossed stream failed for an unexpected reason: {error}"),
        Ok(mut stream) => {
            let exchange = async {
                stream.write_all(b"crossed").await?;
                stream.shutdown().await?;
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await?;
                Ok::<_, std::io::Error>(reply)
            };
            let result = timeout(WAIT, exchange)
                .await
                .expect("crossed stream I/O completes");
            // The Server writes nothing to a client it does not allow: an error or an empty
            // end of stream both mean refusal; the handler count below is the real oracle.
            if let Ok(reply) = result {
                assert!(reply.is_empty(), "a crossed stream got a reply: {reply:?}");
            }
        }
    }
    assert_eq!(handler_calls.load(Ordering::SeqCst), expected_calls);
    // A refused client reports its stored denial when it closes.
    match client.shutdown().await {
        Ok(()) => {}
        Err(error) if is_refusal(&error) => {}
        Err(error) => panic!("crossed client closed with an unexpected error: {error}"),
    }
}

/// The ways a refused client reports its refusal: the denial itself, or the end of the role
/// that the denial caused, whichever the Client observes first.
fn is_refusal(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Network(NetworkError::AccessDenied)
            | SdkError::Forward(crate::network::ForwardError::AccessDenied)
            | SdkError::Closed
    )
}

/// A TCP service that answers every request with one fixed reply and counts
/// accepted connections; distinct replies distinguish two targets.
async fn reply_target(reply: &'static [u8]) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = timeout(WAIT, TcpListener::bind(loopback()))
        .await
        .expect("listener binds in time")
        .unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok(Ok((stream, _))) = timeout(WAIT, listener.accept()).await {
            count.fetch_add(1, Ordering::SeqCst);
            let (mut read, mut write) = stream.into_split();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let _ = timeout(WAIT, read.read_to_end(&mut request)).await;
                let _ = timeout(WAIT, write.write_all(reply)).await;
                let _ = timeout(WAIT, write.shutdown()).await;
            });
        }
    });
    (address, accepted)
}

/// A composed fixture that forwards to one fixed TCP target instead of a handler.
fn composed_forward_server(
    server_seed: u8,
    client_seed: u8,
    target: SocketAddr,
    bootstrap: SocketAddrV4,
    transit_port: u16,
) -> Server {
    Server::builder(identity(server_seed))
        .allow(AllowList::new([key(client_seed)]).unwrap())
        .forward_to(target)
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
            relay: None,
        }))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
        .build()
        .unwrap()
}

/// Asserts that a start failure is the config validation error for `target`.
fn assert_target_validation(error: SdkError, kind: ValidationKind) {
    match error {
        SdkError::Config(ConfigError::Validation { field, kind: got }) => {
            assert_eq!(field, "target");
            assert_eq!(got, kind);
        }
        other => panic!("expected a target validation error, got {other:?}"),
    }
}

#[tokio::test]
async fn a_composed_target_replacement_serves_only_the_new_target() {
    let bootstrap = timeout(WAIT, UdpSocket::bind(loopback()))
        .await
        .expect("the bootstrap socket binds in time")
        .unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = timeout(WAIT, local_transit_listener(REPLACE_TRANSIT))
        .await
        .expect("the transit listener starts in time");
    let (original, original_accepted) = reply_target(b"reply from target A").await;
    let (replacement, replacement_accepted) = reply_target(b"reply from target B").await;
    let server = timeout(
        WAIT,
        composed_forward_server(
            REPLACE_SERVER,
            REPLACE_CLIENT,
            original,
            bootstrap_address,
            transit_port,
        )
        .with_service(Service::Target(replacement))
        .start(),
    )
    .await
    .expect("composed replacement Server starts in time")
    .unwrap();
    let client = timeout(WAIT, client_of(REPLACE_CLIENT, &server))
        .await
        .expect("client starts in time")
        .unwrap();
    assert_eq!(exchange(&client, b"request").await, b"reply from target B");
    assert_eq!(replacement_accepted.load(Ordering::SeqCst), 1);
    assert_eq!(original_accepted.load(Ordering::SeqCst), 0);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client shuts down in time")
        .unwrap();
    timeout(WAIT, server.shutdown())
        .await
        .expect("server shuts down in time")
        .unwrap();
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .unwrap();
    drop(bootstrap);
}

#[tokio::test]
async fn a_composed_invalid_target_replacement_fails_the_start_with_the_config_rules() {
    let bootstrap = timeout(WAIT, UdpSocket::bind(loopback()))
        .await
        .expect("the bootstrap socket binds in time")
        .unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    // No transit is started: the invalid replacement must fail before any
    // networking, so this placeholder port is never dialed.
    let (original, _) = reply_target(b"reply from target A").await;
    let cases = [
        ("192.0.2.1:80".parse().unwrap(), ValidationKind::NotLoopback),
        (loopback(), ValidationKind::InvalidPort),
    ];
    for (target, kind) in cases {
        let error = timeout(
            WAIT,
            composed_forward_server(
                REPLACE_SERVER,
                REPLACE_CLIENT,
                original,
                bootstrap_address,
                1,
            )
            .with_service(Service::Target(target))
            .start(),
        )
        .await
        .expect("an invalid replacement start resolves in time")
        .expect_err("an invalid replacement target must fail the start");
        assert_target_validation(error, kind);
    }
}

#[tokio::test]
async fn two_composed_servers_keep_keys_allowlists_and_lifetimes_independent() {
    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener(COMPOSED_TRANSIT).await;

    let calls_a = Arc::new(AtomicUsize::new(0));
    let calls_b = Arc::new(AtomicUsize::new(0));
    let server_a = timeout(
        WAIT,
        composed_server(
            COMPOSED_SERVER_A,
            COMPOSED_CLIENT_A,
            b"reply from composed A",
            Arc::clone(&calls_a),
            bootstrap_address,
            transit_port,
        )
        .start(),
    )
    .await
    .expect("composed Server A starts in time")
    .unwrap();
    let client_a = client_of(COMPOSED_CLIENT_A, &server_a).await.unwrap();
    assert_eq!(
        exchange(&client_a, b"request A").await,
        b"reply from composed A"
    );
    assert_eq!(calls_a.load(Ordering::SeqCst), 1);

    let server_b = timeout(
        WAIT,
        composed_server(
            COMPOSED_SERVER_B,
            COMPOSED_CLIENT_B,
            b"reply from composed B",
            Arc::clone(&calls_b),
            bootstrap_address,
            transit_port,
        )
        .start(),
    )
    .await
    .expect("composed Server B starts in time")
    .unwrap();
    let client_b = client_of(COMPOSED_CLIENT_B, &server_b).await.unwrap();
    assert_eq!(
        exchange(&client_b, b"request B").await,
        b"reply from composed B"
    );
    assert_eq!(calls_b.load(Ordering::SeqCst), 1);

    crossed_client_is_refused(COMPOSED_CLIENT_B, &server_a, &calls_a, 1).await;
    crossed_client_is_refused(COMPOSED_CLIENT_A, &server_b, &calls_b, 1).await;
    assert_eq!(calls_a.load(Ordering::SeqCst), 1);
    assert_eq!(calls_b.load(Ordering::SeqCst), 1);

    client_a.shutdown().await.unwrap();
    server_a.shutdown().await.unwrap();
    assert_eq!(
        exchange(&client_b, b"B after A closes").await,
        b"reply from composed B"
    );
    assert_eq!(calls_b.load(Ordering::SeqCst), 2);

    let duplicate_error = timeout(
        WAIT,
        composed_server(
            COMPOSED_SERVER_B,
            COMPOSED_CLIENT_B,
            b"duplicate must not serve",
            Arc::clone(&calls_b),
            bootstrap_address,
            transit_port,
        )
        .start(),
    )
    .await
    .expect("same-key start failure resolves");
    assert!(
        matches!(
            duplicate_error,
            Err(SdkError::Startup(StartupError::Ygg(
                YggStartFailure::KeyInUse
            )))
        ),
        "expected a clean Ygg KeyInUse failure, got {duplicate_error:?}"
    );
    assert_eq!(
        exchange(&client_b, b"B after duplicate start").await,
        b"reply from composed B"
    );
    assert_eq!(calls_b.load(Ordering::SeqCst), 3);

    client_b.shutdown().await.unwrap();
    server_b.shutdown().await.unwrap();
    transit.close().await.unwrap();
    drop(bootstrap);
}

#[tokio::test]
async fn two_composed_servers_keep_the_second_alive_when_the_first_shuts_down() {
    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = local_transit_listener(REVERSE_TRANSIT).await;

    let calls_b = Arc::new(AtomicUsize::new(0));
    let server_b = timeout(
        WAIT,
        composed_server(
            REVERSE_SERVER_B,
            REVERSE_CLIENT_B,
            b"reverse-order reply from B",
            Arc::clone(&calls_b),
            bootstrap_address,
            transit_port,
        )
        .start(),
    )
    .await
    .expect("composed Server B starts in time")
    .unwrap();
    let client_b = client_of(REVERSE_CLIENT_B, &server_b).await.unwrap();
    assert_eq!(
        exchange(&client_b, b"B before A starts").await,
        b"reverse-order reply from B"
    );
    assert_eq!(calls_b.load(Ordering::SeqCst), 1);

    let calls_a = Arc::new(AtomicUsize::new(0));
    let server_a = timeout(
        WAIT,
        composed_server(
            REVERSE_SERVER_A,
            REVERSE_CLIENT_A,
            b"reverse-order reply from A",
            Arc::clone(&calls_a),
            bootstrap_address,
            transit_port,
        )
        .start(),
    )
    .await
    .expect("composed Server A starts in time")
    .unwrap();
    let client_a = client_of(REVERSE_CLIENT_A, &server_a).await.unwrap();
    assert_eq!(
        exchange(&client_a, b"A before B shutdown").await,
        b"reverse-order reply from A"
    );
    assert_eq!(calls_a.load(Ordering::SeqCst), 1);

    client_b.shutdown().await.unwrap();
    server_b.shutdown().await.unwrap();
    assert_eq!(
        exchange(&client_a, b"A after B shutdown").await,
        b"reverse-order reply from A"
    );
    assert_eq!(calls_a.load(Ordering::SeqCst), 2);

    client_a.shutdown().await.unwrap();
    server_a.shutdown().await.unwrap();
    transit.close().await.unwrap();
    drop(bootstrap);
}

/// A composed Client over the owned loopback bootstrap and transit with the
/// Server's native address as an explicit hint. Unlike `client_of` above,
/// which builds a Direct Client, this is the real composed SDK shape that
/// `connect_with_path` exercises.
fn composed_client_of(
    client_seed: u8,
    server: &RunningServer,
    bootstrap: SocketAddrV4,
    transit_port: u16,
) -> Client {
    let address = server
        .local_addr()
        .expect("a started Server has an address");
    let address = if address.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
    } else {
        address
    };
    Client::builder(identity(client_seed), server.address())
        .server_address(address)
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
            relay: None,
        }))
        .fallback(Fallback::Standby)
        .build()
        .expect("composed client builds")
}

#[tokio::test]
async fn connect_with_path_composed_target_failure_returns_no_path() {
    let bootstrap = timeout(WAIT, UdpSocket::bind(loopback()))
        .await
        .expect("the bootstrap socket binds in time")
        .unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let (transit, transit_port) = timeout(WAIT, local_transit_listener(TRACKED_TRANSIT))
        .await
        .expect("the transit listener starts in time");
    // A bound, non-listening target: the Server's connect fails (target unavailable).
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind(loopback()).unwrap();
    let held_address = held.local_addr().unwrap();
    let server = composed_forward_server(
        TRACKED_SERVER,
        TRACKED_CLIENT,
        held_address,
        bootstrap_address,
        transit_port,
    );
    let server = timeout(WAIT, server.start())
        .await
        .expect("composed Server starts in time")
        .unwrap();
    let builder = composed_client_of(TRACKED_CLIENT, &server, bootstrap_address, transit_port);
    let client = timeout(WAIT, builder.start())
        .await
        .expect("composed Client starts in time")
        .unwrap();
    // A failed target must fail the tracked open exactly, never `Ok` + EOF.
    let tracked = timeout(WAIT, client.connect_with_path())
        .await
        .expect("tracked open answers in time");
    assert!(
        matches!(
            &tracked,
            Err(SdkError::Forward(ForwardError::TargetUnavailable))
        ),
        "a failed target must fail the tracked open: {tracked:?}"
    );
    // The reserved port starts listening and serves a distinctive reply; a
    // fresh tracked open then reports Native and exchanges it.
    let listener = held
        .listen(128)
        .expect("the reserved socket starts listening");
    tokio::spawn(async move {
        while let Ok(Ok((stream, _))) = timeout(WAIT, listener.accept()).await {
            let (mut read, mut write) = stream.into_split();
            tokio::spawn(async move {
                // Reply only to the exact request followed by end-of-file.
                let mut request = Vec::new();
                let read_ok = matches!(
                    timeout(WAIT, read.read_to_end(&mut request)).await,
                    Ok(Ok(_))
                );
                if read_ok && request == b"fresh" {
                    let _ = timeout(WAIT, write.write_all(b"reply after listening")).await;
                    let _ = timeout(WAIT, write.shutdown()).await;
                }
            });
        }
    });
    let opened = timeout(WAIT, client.connect_with_path())
        .await
        .expect("tracked open answers in time")
        .expect("tracked open succeeds after the target listens");
    assert_eq!(opened.path(), StreamPath::Native);
    assert_eq!(opened.path().to_string(), "native");
    let (mut read, mut write) = tokio::io::split(opened.into_stream());
    let exchange = async {
        write.write_all(b"fresh").await.unwrap();
        write.shutdown().await.unwrap();
        let mut served = Vec::new();
        read.read_to_end(&mut served).await.unwrap();
        served
    };
    let served = timeout(WAIT, exchange).await.expect("exchange in time");
    assert_eq!(served, b"reply after listening");
    let closing = async {
        client.shutdown().await.expect("joined client close");
        server.shutdown().await.expect("joined server close");
        transit.close().await.unwrap();
    };
    timeout(WAIT, closing).await.expect("joined close in time");
    drop(bootstrap);
}
