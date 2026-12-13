// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Controlled fixtures of the overlay ingress cases: a unique identity
//! cohort, scripted adapters, shared-pool loopback endpoints, a counted
//! handler, the detached `ServerParts` harness for the unit-only cases, and
//! the real live-role fixtures (`standby_role_config`, `transit_listener`,
//! `echo_target`) used by the role-path cases.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use shaar_ygg::{YggConfig, YggError, YggTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::{Instant, timeout};

use crate::config::{ServerConfig, ServerOverrides};
use crate::identity::{Identity, PeerKey};
use crate::network::{Allowlist, Endpoint, Limits, NetworkError, Session, SignaledEndpoint};
use crate::path::{
    AdapterError, AdapterRegistry, AdapterRegistryBuilder, AdmissionSlots, BackupId, Bearer,
    OverlayAdapter, QuicHandshake, QuicPath,
};
use crate::startup::resources::SharedResources;
use crate::startup::role::server::ServerParts;
use crate::startup::role::server::ServerRole;
use crate::startup::role::{RoleEventLog, RoleOptions, StreamHandler};

use super::{AcceptorMessage, spawn_acceptors};

/// Bounded wait for one fixture step.
pub(super) const WAIT: Duration = Duration::from_secs(20);

/// A unique cohort for the overlay fixtures (crate-wide seed discipline):
/// identities are `from_seed([0xB4, 0x20, seed, 0, ..])`.
pub(super) fn marked(seed: u8) -> Identity {
    let mut seed_bytes = [0_u8; 32];
    seed_bytes[0] = 0xB4;
    seed_bytes[1] = 0x20;
    seed_bytes[2] = seed;
    Identity::from_seed(seed_bytes)
}

/// One real endpoint sharing the caller's admission pool.
pub(super) async fn shared_endpoint(
    identity: &Identity,
    allowed: &[PeerKey],
    limits: Limits,
    slots: Arc<Semaphore>,
) -> SignaledEndpoint {
    SignaledEndpoint::bind_native_for_tests_with_allowlist(
        identity,
        "127.0.0.1:0".parse().expect("the loopback bind address"),
        "127.0.0.1:0"
            .parse()
            .expect("the loopback signaling address"),
        Allowlist::new(allowed).expect("the allowlist builds"),
        limits,
        Some(slots),
    )
    .await
    .expect("the shared endpoint binds")
}

/// One plain client endpoint for the fixture dials.
pub(super) async fn client_endpoint(
    identity: &Identity,
    allowed: &[PeerKey],
    limits: Limits,
) -> Endpoint {
    Endpoint::bind(
        identity,
        "127.0.0.1:0".parse().expect("the loopback bind address"),
        Allowlist::new(allowed).expect("the allowlist builds"),
        limits,
    )
    .await
    .expect("the client endpoint binds")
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

/// One request over one stream of a client session, reported as a `Result`
/// instead of panicking: the refusal oracles assert that a REAL `open_stream`
/// plus a bounded service exchange cannot reach any service.
pub(super) async fn try_exchange(client: &Session, request: &[u8]) -> Result<Vec<u8>, String> {
    let mut stream = match client.open_stream().await {
        Ok(stream) => stream,
        Err(error) => return Err(format!("the OPEN failed: {error:?}")),
    };
    if stream.write_all(request).await.is_err() {
        return Err("the request write failed".to_owned());
    }
    if stream.shutdown().await.is_err() {
        return Err("the half-close failed".to_owned());
    }
    let mut reply = Vec::new();
    match stream.read_to_end(&mut reply).await {
        Ok(_) => Ok(reply),
        Err(error) => Err(format!("the reply read failed: {error}")),
    }
}

/// One request over one session, answered to the end; the positive cases
/// assert the exact reply, so any failure is a panic.
pub(super) async fn exchange(client: &mut Session, request: &[u8]) -> Vec<u8> {
    let mut stream = client
        .open_stream()
        .await
        .expect("the client opens a stream");
    stream.write_all(request).await.expect("the client writes");
    stream.shutdown().await.expect("the client half-closes");
    let mut reply = Vec::new();
    stream
        .read_to_end(&mut reply)
        .await
        .expect("the client reads");
    reply
}

/// One handshake that answers from `receiver`: the scripted carrier yields
/// exactly one authenticated `Session`.
pub(super) fn yielding_handshake(receiver: mpsc::Receiver<Session>) -> QuicHandshake {
    Box::new(move |_deadline: Instant, _slots: AdmissionSlots| {
        let mut receiver = receiver;
        Box::pin(async move { receiver.recv().await.ok_or(AdapterError::Closed) })
    })
}

/// One handshake that never completes.
pub(super) fn pending_handshake() -> QuicHandshake {
    Box::new(|_deadline: Instant, _slots: AdmissionSlots| {
        Box::pin(std::future::pending::<Result<Session, AdapterError>>())
    })
}

/// One handshake that positively signals its start through `started` (sent
/// from INSIDE the spawned carrier future) and then never completes: the
/// live-role interleaving case uses the signal to observe that the QUIC
/// child handshake has started and stays pending BEFORE any other arm is
/// exercised.
pub(super) fn signaling_pending_handshake(started: oneshot::Sender<()>) -> QuicHandshake {
    Box::new(move |_deadline: Instant, _slots: AdmissionSlots| {
        Box::pin(async move {
            let _ = started.send(());
            std::future::pending::<Result<Session, AdapterError>>().await
        })
    })
}

/// One carrier handshake that binds its OWN endpoint over the pool the Server
/// HANDED to it (`slots`), then dials and accepts over that endpoint: over a
/// saturated pool the incoming attempt answers capacity, over a free pool it
/// yields a real session of that pool. This is the oracle that the role pool
/// actually crosses the acceptance/handshake boundary.
pub(super) fn probing_handshake(
    probe_identity: Identity,
    dialer_identity: Identity,
    probe_key: PeerKey,
    limits: Limits,
) -> QuicHandshake {
    Box::new(move |_deadline: Instant, slots: AdmissionSlots| {
        let dialer_key = PeerKey::of(&dialer_identity);
        Box::pin(async move {
            let mut endpoint = shared_endpoint(&probe_identity, &[dialer_key], limits, slots).await;
            let address = endpoint.local_addr();
            let mut dialer = client_endpoint(&dialer_identity, &[probe_key], limits).await;
            let (accepted, _dialed) =
                tokio::join!(endpoint.accept(), dialer.connect(probe_key, address),);
            match accepted {
                Ok(session) => Ok(session),
                Err(NetworkError::Capacity) => Err(AdapterError::Capacity),
                Err(_) => Err(AdapterError::Closed),
            }
        })
    })
}

/// The detached `ServerParts` harness of the unit-only cases (the shared-slot
/// competition and the joined adapter close). The live-role cases go through
/// `ServerRole::with_events(..).with_overlay_adapter(..).start()` instead.
pub(super) fn fixture_parts(
    events: RoleEventLog,
    endpoint: Option<SignaledEndpoint>,
    overlay: AdapterRegistry,
    stop: (watch::Sender<bool>, watch::Receiver<bool>),
) -> ServerParts {
    let mut parts = ServerParts::new(
        SharedResources::detached_start_for_tests(),
        SharedResources::detached_for_tests(),
        None,
        crate::network::signaling::spray::remember_nodes(&[]),
        Some(events),
    );
    parts.endpoint = endpoint;
    parts.overlay = overlay;
    parts.stop = Some(stop);
    parts
}

/// A scripted adapter: its acceptance yields one stored bearer (after its
/// release gate, if any) and its close counts once per call.
pub(super) struct ScriptedAdapter {
    id: BackupId,
    bearer: Option<Bearer>,
    closes: Arc<AtomicUsize>,
    release: watch::Receiver<bool>,
}

impl ScriptedAdapter {
    /// One adapter that yields one `Quic` bearer of `handshake` at once.
    pub(super) fn quic(id: u8, handshake: QuicHandshake) -> (Self, Arc<AtomicUsize>) {
        Self::gated_quic(id, handshake, watch::channel(true).1)
    }

    /// One adapter whose acceptance waits until `release` holds before it
    /// yields the one `Quic` bearer of `handshake`.
    pub(super) fn gated_quic(
        id: u8,
        handshake: QuicHandshake,
        release: watch::Receiver<bool>,
    ) -> (Self, Arc<AtomicUsize>) {
        let closes = Arc::new(AtomicUsize::new(0));
        (
            Self {
                id: BackupId::new(id).expect("a valid fixture id"),
                bearer: Some(Bearer::Quic(QuicPath::new(handshake))),
                closes: Arc::clone(&closes),
                release,
            },
            closes,
        )
    }

    /// One adapter that yields one `Bytes` bearer of `payload` at once.
    pub(super) fn bytes(id: u8, payload: &[u8]) -> (Self, Arc<AtomicUsize>) {
        Self::gated_stream(
            id,
            std::io::Cursor::new(payload.to_vec()),
            watch::channel(true).1,
        )
    }

    /// One adapter that yields one `Bytes` bearer carrying `stream` at once.
    pub(super) fn stream(
        id: u8,
        stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    ) -> (Self, Arc<AtomicUsize>) {
        Self::gated_stream(id, stream, watch::channel(true).1)
    }

    /// One adapter that yields one `Bytes` bearer carrying `stream` only
    /// after `release` holds.
    pub(super) fn gated_stream(
        id: u8,
        stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        release: watch::Receiver<bool>,
    ) -> (Self, Arc<AtomicUsize>) {
        let closes = Arc::new(AtomicUsize::new(0));
        (
            Self {
                id: BackupId::new(id).expect("a valid fixture id"),
                bearer: Some(Bearer::Bytes(Box::new(stream))),
                closes: Arc::clone(&closes),
                release,
            },
            closes,
        )
    }
}

/// A deterministically ALWAYS-ready adapter: every acceptance attempt
/// completes at once with a fresh `Bytes` bearer (the duplex halves are
/// dropped immediately, so the bearer reads EOF), counting each attempt in
/// `sweeps`. It is the starvation pressure of the acceptor fairness
/// oracle: a lower rank that stays ready across every sweep.
pub(super) struct AlwaysReadyAdapter {
    id: BackupId,
    sweeps: Arc<AtomicUsize>,
}

impl AlwaysReadyAdapter {
    /// One always-ready adapter under `id`; the sweep counter is returned
    /// for the oracle's observation.
    pub(super) fn new(id: u8) -> (Self, Arc<AtomicUsize>) {
        let sweeps = Arc::new(AtomicUsize::new(0));
        (
            Self {
                id: BackupId::new(id).expect("a valid fixture id"),
                sweeps: Arc::clone(&sweeps),
            },
            sweeps,
        )
    }
}

impl OverlayAdapter for AlwaysReadyAdapter {
    fn id(&self) -> BackupId {
        self.id
    }

    fn dial(
        &mut self,
        _expected: PeerKey,
        _deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + '_>> {
        Box::pin(async { Err(AdapterError::Closed) })
    }

    fn accept(
        &mut self,
        _deadline: Instant,
        _slots: AdmissionSlots,
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + '_>> {
        self.sweeps.fetch_add(1, Ordering::SeqCst);
        let (_peer, served) = tokio::io::duplex(8);
        Box::pin(async move { Ok(Bearer::Bytes(Box::new(served))) })
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = Result<(), AdapterError>> + '_>> {
        Box::pin(async { Ok(()) })
    }
}

impl OverlayAdapter for ScriptedAdapter {
    fn id(&self) -> BackupId {
        self.id
    }

    fn dial(
        &mut self,
        _expected: PeerKey,
        _deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + '_>> {
        Box::pin(async { Err(AdapterError::Closed) })
    }

    fn accept(
        &mut self,
        _deadline: Instant,
        _slots: AdmissionSlots,
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + '_>> {
        Box::pin(async move {
            let mut release = self.release.clone();
            while !*release.borrow_and_update() {
                release.changed().await.ok_or(AdapterError::Closed)?;
            }
            self.bearer.take().ok_or(AdapterError::Closed)
        })
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = Result<(), AdapterError>> + '_>> {
        let closes = Arc::clone(&self.closes);
        Box::pin(async move {
            closes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

// The live-role fixtures. Yggdrasil transit key claims are process-wide, so
// this module owns the disjoint listener seeds 0xF4..=0xF8 (role_cases) and
// 0xD3/0x19 (acceptor_cases), all unused as fixture seeds elsewhere in the
// crate; the role identities come from the disjoint 0xB4/0x20/0x4x marked
// cohort (acceptor_cases marks 0xB4/0x20/0x6x).

/// A currently free loopback TCP port for the signaling bind.
pub(super) fn reserve_tcp_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the signaling probe binds");
    listener
        .local_addr()
        .expect("the signaling probe address")
        .port()
}

/// A currently free loopback UDP port for the mainline bind.
pub(super) fn reserve_udp_port() -> u16 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("the mainline probe binds");
    match socket.local_addr().expect("the mainline probe address") {
        SocketAddr::V4(address) => address.port(),
        SocketAddr::V6(_) => unreachable!("the v4 loopback probe"),
    }
}

/// A mainline bootstrap address that is never answered: the publisher only
/// binds and never dials it, so a dropped probe socket is a dead seed.
pub(super) fn dead_bootstrap_v4() -> SocketAddrV4 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("the bootstrap probe binds");
    match socket.local_addr().expect("the bootstrap probe address") {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => unreachable!("the v4 loopback probe"),
    }
}

/// One real loopback Yggdrasil transit core on a free reserved port (the
/// `ygg_start_tests` listener pattern, retrying on a lost bind race). The
/// caller RETAINS the transport for the whole role's life: dropping it closes
/// the listener the role's Yggdrasil core dials. Nothing dials any public peer.
pub(super) async fn transit_listener(seed: u8) -> (YggTransport, u16) {
    for _ in 0..50 {
        let port = reserve_tcp_port();
        let uri = format!("tcp://127.0.0.1:{port}");
        let config = YggConfig {
            seed: [seed; 32],
            listen: vec![uri],
            peers: Vec::new(),
            allowed_public_keys: Vec::new(),
            group_password: None,
        };
        match YggTransport::start(config).await {
            Ok(transport) => return (transport, port),
            Err(YggError::Start { .. }) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(other) => panic!("the transit listener start failed: {other}"),
        }
    }
    panic!("no reserved loopback port could be bound");
}

/// The full `Fallback::Standby` role configuration of the live-role fixtures:
/// the given fixed loopback `target`, a dead mainline bootstrap, a reserved
/// signaling bind and one real loopback Yggdrasil transit peer, so
/// `ServerRole::start` completes the real relay-less composition.
pub(super) fn standby_role_config(target: SocketAddr, transit_port: u16) -> ServerConfig {
    let mainline_bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, reserve_udp_port());
    let signaling_bind: SocketAddr = format!("127.0.0.1:{}", reserve_tcp_port())
        .parse()
        .expect("the reserved signaling bind");
    let bootstrap = dead_bootstrap_v4();
    let text = format!(
        "target: {target}\nfallback: standby\nnetwork: {{\n    mainline: {{\n        \
         bind: {mainline_bind}\n        bootstrap: [\n            {bootstrap}\n        ]\n    \
         }}\n    signaling: {{\n        bind: {signaling_bind}\n    }}\n    ygg: {{\n        \
         peers: [\n            tcp://127.0.0.1:{transit_port}\n        ]\n    }}\n}}\n",
    );
    ServerConfig::from_text(&text, &ServerOverrides::default())
        .expect("the standby role config parses")
}

/// One echo TCP target: every accepted connection is counted once and answered
/// with exactly the bytes it sent before its half-close (the same pattern the
/// role fixtures use). Returns the bound address and the acceptance counter.
pub(super) async fn echo_target() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the echo target binds");
    let address = listener.local_addr().expect("the echo target address");
    let accepts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut request = Vec::new();
                if stream.read_to_end(&mut request).await.is_ok() {
                    let _ = stream.write_all(&request).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    (address, accepts)
}

/// The deterministic fairness oracle of the per-adapter tracked acceptor
/// tasks: adapter 3 stays IMMEDIATELY ready across every sweep while adapter
/// 4 becomes ready only once (its bearer is gated). Both ids must be serviced
/// through the ONE bounded result channel despite the always-ready lower
/// rank — no fixed sleeps, only bounded timeouts and event state. The stop
/// sender and a bounded join close every acceptor task at the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptor_tasks_service_both_ranks_despite_an_always_ready_lower() {
    timeout(WAIT, acceptor_fairness_oracle())
        .await
        .expect("the fairness oracle finishes in time");
}

async fn acceptor_fairness_oracle() {
    let slots: AdmissionSlots = Arc::new(Semaphore::new(4));
    let (adapter3, sweeps3) = AlwaysReadyAdapter::new(3);
    let (gate_tx, gate_rx) = watch::channel(false);
    let (bytes4, _bytes_peer) = tokio::io::duplex(8);
    let (adapter4, _closes4) = ScriptedAdapter::gated_stream(4, bytes4, gate_rx);
    let mut builder = AdapterRegistryBuilder::new();
    builder
        .register(Box::new(adapter3))
        .expect("the lower rank 3 registers");
    builder
        .register(Box::new(adapter4))
        .expect("the higher rank 4 registers");
    let mut overlay = builder.build();
    let (mut receiver, stop, tasks) = spawn_acceptors(&mut overlay, &slots);
    let mut serviced3 = 0_usize;
    let mut serviced4 = 0_usize;
    let mut gate_open = false;
    timeout(WAIT, async {
        while serviced4 < 1 {
            let message = receiver
                .recv()
                .await
                .expect("the acceptor channel stays open");
            let id = match message {
                AcceptorMessage::Refused(id) => id,
                other => panic!("only the no-provenance refusal is expected here: {other:?}"),
            };
            if id.raw() == 3 {
                serviced3 += 1;
                // Once-ready adapter 4 opens only after rank 3 was served:
                // its readiness must still win against the always-ready 3.
                if !gate_open && serviced3 >= 2 {
                    gate_tx.send_replace(true);
                    gate_open = true;
                }
            } else if id.raw() == 4 {
                serviced4 += 1;
            }
        }
    })
    .await
    .expect("the fairness drain finishes in time");
    assert!(
        serviced3 >= 2,
        "the always-ready lower rank was serviced across sweeps: {serviced3}"
    );
    assert!(
        serviced4 >= 1,
        "the once-ready higher rank was serviced despite the always-ready lower rank"
    );
    // Close and JOIN every tracked acceptor task: stop first, then a bounded
    // join — each acceptor must end with its own adapter close success.
    stop.send_replace(true);
    for task in tasks {
        let result = timeout(WAIT, task)
            .await
            .expect("every acceptor task joins in time")
            .expect("no acceptor task panicked");
        assert!(result.is_ok(), "the adapter close failed: {result:?}");
    }
    assert!(
        sweeps3.load(Ordering::SeqCst) >= serviced3,
        "the always-ready adapter really attempted every serviced sweep"
    );
}

/// Turns red if the role accepted adapters on a signal composition, if a
/// carrier-reserved backup id (Yggdrasil 1 or relay 2) registered, or if a
/// non-reserved id failed to register on a standby composition.
#[test]
fn adapters_require_standby_and_reject_reserved_ids() {
    let identity = marked(0x04);
    let role_with = |fallback: &str| {
        ServerRole::new(
            ServerConfig::from_text(
                &format!("target: 127.0.0.1:9\nfallback: {fallback}\n"),
                &ServerOverrides::default(),
            )
            .expect("the role config parses"),
            &identity,
            Allowlist::new(&[PeerKey::of(&identity)]).expect("the allowlist builds"),
            Limits::new(1).expect("the limits build"),
            RoleOptions::default(),
        )
        .expect("the role builds")
    };
    let error = role_with("signal")
        .with_overlay_adapter(Box::new(ScriptedAdapter::bytes(5, b"x").0))
        .err()
        .expect("the signal fallback refuses adapters");
    assert!(matches!(error, AdapterError::InvalidConfig(_)), "{error:?}");
    for raw in [BackupId::YGGDRASIL.raw(), 2_u8] {
        let error = role_with("standby")
            .with_overlay_adapter(Box::new(ScriptedAdapter::bytes(raw, b"x").0))
            .err()
            .expect("the reserved backup id is refused");
        assert!(matches!(error, AdapterError::InvalidConfig(_)), "{error:?}");
    }
    assert!(
        role_with("standby")
            .with_overlay_adapter(Box::new(ScriptedAdapter::bytes(5, b"x").0))
            .is_ok(),
        "a non-reserved id registers on a standby role"
    );
}
