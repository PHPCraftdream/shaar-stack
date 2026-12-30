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
use crate::startup::StartupError;
use crate::startup::facade::{
    AddressError, AllowList, Client, Network, NetworkSpec, PeerKey, RunningClient, RunningServer,
    SdkError, Server, Service, StreamPath,
};
use shaar_ygg::{YggConfig, YggError, YggTransport};

const WAIT: Duration = Duration::from_secs(20);

/// Turns red if a wrong setting is said to pass, or a condition that ends by itself to stay.
#[test]
fn an_error_says_whether_the_same_call_may_succeed_later() {
    use crate::identity::IdentityError;
    use crate::startup::YggStartFailure as Ygg;
    use crate::startup::facade::{AllowListError, BudgetError, PeerError, RotationFailure};

    let parsing = ConfigError::Parsing {
        kind: "schema",
        line: None,
        offset: None,
        field: None,
    };
    let field = "peers";
    let lasting: Vec<SdkError> = vec![
        SdkError::Config(parsing),
        SdkError::AllowList(AllowListError::TooMany),
        SdkError::Setup("missing service"),
        SdkError::Identity(IdentityError::InvalidFormat),
        SdkError::Identity(IdentityError::WrongPassword),
        SdkError::Budget(BudgetError::ConflictingProgramThreads),
        SdkError::Startup(StartupError::NetworkRequired),
        SdkError::Startup(StartupError::ServiceRequired),
        SdkError::Startup(StartupError::TooManyAppPeers { count: 257 }),
        SdkError::Startup(StartupError::IdentityConflict { role: "relay" }),
        SdkError::Startup(StartupError::InvalidPolicy),
        SdkError::Startup(StartupError::InvalidConnectionSetting("connection.idle_ms")),
        SdkError::Startup(StartupError::AddressKey),
        SdkError::Startup(StartupError::Budget(BudgetError::ZeroWeight)),
        SdkError::Startup(StartupError::Ygg(Ygg::InvalidConfig { field })),
        SdkError::Network(NetworkError::InvalidLimits),
        SdkError::Network(NetworkError::AllowlistTooLarge),
        SdkError::Network(NetworkError::InvalidAddress),
        SdkError::Network(NetworkError::InvalidConnectionSetting { field }),
        SdkError::Forward(ForwardError::InvalidTarget),
        SdkError::Address(AddressError::UnknownId),
        SdkError::Address(AddressError::InvalidLimit { limit: 0 }),
        SdkError::Address(AddressError::RegistryClosed),
        SdkError::Peer(PeerError::NotComposed),
        SdkError::Rotation(RotationFailure::OtherKeys),
        SdkError::Rotation(RotationFailure::Stale),
        SdkError::Rotation(RotationFailure::WindowClosed),
    ];
    for error in lasting {
        assert!(!error.may_pass(), "{error}");
    }
    let passing: Vec<SdkError> = vec![
        SdkError::AccessDenied,
        SdkError::Closed,
        SdkError::RolePanicked,
        SdkError::Io(std::io::ErrorKind::Other.into()),
        SdkError::Identity(IdentityError::Io(std::io::ErrorKind::Other.into())),
        SdkError::Budget(BudgetError::WorkAccountCapacity),
        SdkError::Startup(StartupError::NativeBind),
        SdkError::Startup(StartupError::MainlineStart),
        SdkError::Startup(StartupError::BootstrapUnresolved),
        SdkError::Startup(StartupError::Exhausted),
        SdkError::Startup(StartupError::Ygg(Ygg::Io)),
        SdkError::Network(NetworkError::Capacity),
        SdkError::Network(NetworkError::Deadline),
        SdkError::Forward(ForwardError::TargetUnavailable),
        SdkError::Forward(ForwardError::LimitReached),
        SdkError::Address(AddressError::KeyInUse),
        SdkError::Address(AddressError::LiveLimit { limit: 8 }),
        SdkError::Peer(PeerError::NotFound),
        SdkError::Peer(PeerError::PeerDown),
        SdkError::Peer(PeerError::ContactPaused),
        SdkError::Peer(PeerError::LimitReached { limit: 16 }),
        SdkError::Rotation(RotationFailure::TargetUnreachable),
        SdkError::Rotation(RotationFailure::Refused),
    ];
    for error in passing {
        assert!(error.may_pass(), "{error}");
    }
}

/// Turns red if a layer's denial reaches a caller in any form but the facade's one.
#[test]
fn every_layer_denial_is_the_one_facade_variant() {
    for denial in [
        SdkError::from(NetworkError::AccessDenied),
        SdkError::from(ForwardError::AccessDenied),
        SdkError::from(StartupError::AccessDenied),
    ] {
        assert!(matches!(denial, SdkError::AccessDenied), "{denial:?}");
    }
    let other = SdkError::from(ForwardError::Capacity);
    assert!(
        matches!(other, SdkError::Forward(ForwardError::Capacity)),
        "{other:?}"
    );
}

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
    let started = Client::builder(identity(seed), server.key())
        .server_address(address)
        .build()
        .expect("client builds")
        .start()
        .await;
    if started.is_err() {
        // FLAKE-WEIGHTED-QUOTA: the redacted `Connect` kind withholds the cause; print it.
        eprintln!(
            "client_of: raw connect trail {:?}",
            crate::network::raw_connect_trail::take()
        );
    }
    started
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
// 0xB9-0xBB, (weighted.rs, child-process budget case) 0x2C, 0x2E, 0x3A — its
// Server key files are freshly generated, so only clients and transit take
// seeds.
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
// Distinct seeds for the invalid-target replacement refusal case.
const REPLACE_INVALID_SERVER: u8 = 0xB7;
const REPLACE_INVALID_CLIENT: u8 = 0xB8;
// Distinct seeds for the tracked-open failure/recovery and channel cases.
const TRACKED_SERVER: u8 = 0xEE;
const TRACKED_CLIENT: u8 = 0xEF;
const TRACKED_TRANSIT: u8 = 0xF0;

async fn local_transit_listener(seed: u8) -> (YggTransport, u16) {
    local_transit_listener_seed([seed; 32]).await
}

pub(crate) async fn local_transit_listener_seed(seed: [u8; 32]) -> (YggTransport, u16) {
    for _ in 0..50 {
        let reservation = TcpListener::bind(loopback()).await.unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let config = YggConfig {
            seed,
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
    composed_server_builder(
        server_seed,
        client_seed,
        reply,
        calls,
        bootstrap,
        transit_port,
    )
    .build()
    .unwrap()
}

fn composed_server_builder(
    server_seed: u8,
    client_seed: u8,
    reply: &'static [u8],
    calls: Arc<AtomicUsize>,
    bootstrap: SocketAddrV4,
    transit_port: u16,
) -> crate::startup::facade::ServerBuilder {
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
            ygg_listen: None,
            ygg_listen_keys: None,
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
            relay: None,
        }))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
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
    matches!(error, SdkError::AccessDenied | SdkError::Closed)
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
            ygg_listen: None,
            ygg_listen_keys: None,
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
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
async fn empty_server_allowlist_rejects_omitted_ygg_listener_keys_at_startup() {
    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let SocketAddr::V4(bootstrap_address) = bootstrap.local_addr().unwrap() else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let listen_address = TcpListener::bind(loopback())
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let server = Server::builder(identity(0xA2))
        .allow(AllowList::empty())
        .handler(|_peer, _stream| async {})
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap_address.to_string()],
            ygg_peers: Vec::new(),
            ygg_listen: Some(vec![format!("tcp://{listen_address}")]),
            ygg_listen_keys: None,
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
            relay: None,
        }))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
        .build()
        .unwrap();
    let error = timeout(WAIT, server.start())
        .await
        .expect("Server startup rejects empty inferred listener keys")
        .expect_err("an empty app allowlist cannot authorize a Ygg listener");
    assert!(
        matches!(
            error,
            SdkError::Startup(StartupError::Ygg(
                crate::startup::YggStartFailure::InvalidConfig {
                    field: "network.ygg.listen_keys"
                }
            ))
        ),
        "wrong startup error: {error:?}"
    );
}

#[tokio::test]
async fn off_publishes_direct_snapshot_without_configured_listener() {
    use super::Flake959Guard;
    use crate::native_discovery::runtime::owner::LoopbackPeer;

    let mut guard = Flake959Guard::new("listener_setup", || "publish=off".to_owned());
    timeout(Duration::from_secs(90), async {
        let mut peer = LoopbackPeer::bind().await;
        let reservation = TcpListener::bind(loopback()).await.unwrap();
        let listener = format!("tcp://{}", reservation.local_addr().unwrap());
        let server = Server::builder(identity(0xD3))
            .allow(AllowList::new([key(0xD4)]).unwrap())
            .handler(|_peer, _stream| async {})
            .network(Network::Custom(NetworkSpec {
                bootstrap: vec![peer.address.to_string()],
                ygg_listen: Some(vec![listener.clone()]),
                ygg_advertise: Some(vec![listener.clone()]),
                ..NetworkSpec::default()
            }))
            .fallback(Fallback::Standby)
            .publish_address(PublishAddress::Off)
            .build()
            .unwrap();
        drop(reservation);
        guard.mark("server_start");
        let server = server.start().await.unwrap();
        guard.mark("initial_put");
        let (source, transaction, _, item) = peer.capture_put_record().await;
        peer.acknowledge(source, &transaction).await;
        // Inspect the DNS payload itself: a direct-address decoder can ignore extra TXT.
        let contains = |field: &[u8]| item.value().windows(field.len()).any(|part| part == field);
        assert!(contains(b"addr="));
        assert!(!contains(b"ygg="));
        assert!(!contains(b"user-data="));
        assert!(!contains(listener.as_bytes()));
        guard.mark("server_shutdown");
        server.shutdown().await.unwrap();
    })
    .await
    .expect("Off publication finishes");
}

mod gate;
mod instances;
pub(crate) mod messenger;
mod messenger_composed;
mod tracked_open;
mod weighted;
