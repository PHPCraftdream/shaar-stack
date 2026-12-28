//! Controlled transports and counted oracles shared by the dispatch case
//! files: real loopback QUIC endpoints, a real handover hit, a real budget
//! account, a real TCP listener and counted handlers. Every oracle is an
//! observable outcome of the dispatched service, never an implementation
//! detail.

use std::future::Future;
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::identity::{Identity, PeerKey};
use crate::network::{
    AdmissionSlots, Allowlist, Endpoint, ForwardError, Limits, ServeReport, Session,
    SignaledEndpoint,
};
use crate::startup::role::StreamHandler;
use crate::startup::role::server::dispatch::{
    Dispatcher, admit_or_reject, serve::serve_streams_of,
};

pub(super) const WAIT: Duration = Duration::from_secs(20);

/// A unique cohort for the raw-transport fixtures: the marker bytes keep the
/// derived keys distinct from every single-byte seed suite in the crate.
pub(super) fn marked(seed: u8) -> Identity {
    let mut seed_bytes = [0_u8; 32];
    seed_bytes[0] = 0xB3;
    seed_bytes[1] = 0x10;
    seed_bytes[2] = seed;
    Identity::from_seed(seed_bytes)
}

/// The address key of one fixture identity.
pub(super) fn key_of(identity: &Identity) -> PeerKey {
    PeerKey::of(identity)
}

pub(super) fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback bind address")
}

pub(super) async fn udp_socket() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("loopback bind");
    let address = socket.local_addr().expect("local addr");
    let SocketAddr::V4(address) = address else {
        unreachable!("bound to an IPv4 address");
    };
    (socket, address)
}

/// One real native endpoint bound for `identity`, allowing `allowed`.
pub(super) async fn bound(identity: &Identity, allowed: &[PeerKey], limits: Limits) -> Endpoint {
    Endpoint::bind(
        identity,
        loopback(),
        Allowlist::new(allowed).expect("allowlist builds"),
        limits,
    )
    .await
    .expect("the endpoint binds")
}

/// One real native endpoint sharing an existing admission pool.
pub(super) async fn bound_shared(
    identity: &Identity,
    allowed: &[PeerKey],
    limits: Limits,
    slots: AdmissionSlots,
) -> SignaledEndpoint {
    SignaledEndpoint::bind_native_for_tests_with_allowlist(
        identity,
        loopback(),
        Some(loopback()),
        Allowlist::new(allowed).expect("allowlist builds"),
        limits,
        Some(slots),
        crate::ConnectionSettings::default(),
    )
    .await
    .expect("the shared endpoint binds")
}

/// One dial/accept pair over real loopback QUIC: the client dials `server`,
/// the server accepts the handshake, both sessions come back owned.
pub(super) async fn dialed(
    server: &mut Endpoint,
    client: &Endpoint,
    server_key: PeerKey,
) -> (Session, Session) {
    let (client_session, server_session) = tokio::join!(
        client.connect(server_key, server.local_addr()),
        server.accept()
    );
    (
        client_session.expect("the client session opens"),
        server_session.expect("the server session is accepted"),
    )
}

pub(super) async fn dialed_shared(
    server: &mut SignaledEndpoint,
    client: &Endpoint,
    server_key: PeerKey,
) -> (Session, Session) {
    let (client_session, server_session) = tokio::join!(
        client.connect(server_key, server.local_addr()),
        server.accept()
    );
    (
        client_session.expect("the client session opens"),
        server_session.expect("the shared server session is accepted"),
    )
}

/// A TCP echo service; the counter records accepted connections.
pub(super) async fn echo_target() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(loopback()).await.expect("listener binds");
    let address = listener.local_addr().expect("listener address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let (mut read, mut write) = stream.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    (address, accepted)
}

/// A counting handler that answers `pong:<request>`.
pub(super) fn pong_handler(calls: Arc<AtomicUsize>) -> StreamHandler {
    Arc::new(move |_peer: PeerKey, mut stream| {
        let calls = Arc::clone(&calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let mut request = Vec::new();
            stream
                .read_to_end(&mut request)
                .await
                .expect("handler reads");
            let mut reply = b"pong:".to_vec();
            reply.extend(request);
            stream.write_all(&reply).await.expect("handler writes");
            stream.shutdown().await.expect("handler shuts down");
        }) as Pin<Box<dyn Future<Output = ()> + Send>>
    })
}

/// The stop future of one dispatched session task.
pub(super) async fn stop_watch(mut stop: watch::Receiver<bool>) {
    if !*stop.borrow_and_update() {
        let _ = stop.changed().await;
    }
}

/// One request over one stream of a raw client session, half-closed, then the
/// whole reply read to the end. Every step is typed, so a failed stream is
/// distinguishable from a completed exchange.
pub(super) async fn session_exchange(
    client: &mut Session,
    request: &[u8],
) -> Result<Vec<u8>, ForwardError> {
    let io = |error: std::io::Error| ForwardError::Io(error.kind());
    let mut stream = client.open_stream().await?;
    stream.write_all(request).await.map_err(io)?;
    stream.shutdown().await.map_err(io)?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.map_err(io)?;
    Ok(reply)
}

/// Spawns one session into `serving` through the dispatcher's ingress, plan
/// and gate, as both Server shapes dispatch their sessions.
pub(super) fn dispatch_one(
    serving: &mut JoinSet<Result<ServeReport, ForwardError>>,
    dispatcher: &Dispatcher,
    session: Session,
    stop: watch::Receiver<bool>,
) {
    let admitted =
        admit_or_reject(dispatcher, session).expect("the ingress admits the allowed session");
    let plan = dispatcher.plan().clone();
    let gate = dispatcher.gate();
    let mut session = admitted.into_inner();
    serving
        .spawn(async move { serve_streams_of(&mut session, &plan, gate, stop_watch(stop)).await });
}

/// Polls `condition` on a fixed cadence until it holds or `bound` elapses.
pub(super) async fn wait_until(bound: Duration, mut condition: impl FnMut() -> bool) {
    let began = Instant::now();
    while !condition() {
        assert!(
            began.elapsed() < bound,
            "the condition never held within the bound"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
