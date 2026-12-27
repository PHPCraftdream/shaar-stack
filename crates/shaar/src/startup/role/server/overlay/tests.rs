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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use shaar_ygg::{YggConfig, YggError, YggTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

use crate::config::{ServerConfig, ServerOverrides};
use crate::identity::{Identity, PeerKey};
use crate::network::{
    Allowlist, Endpoint, ForwardError, Limits, NetworkError, Session, SignaledEndpoint,
};
use crate::path::{
    AdapterError, AdapterRegistry, AdmissionSlots, BackupId, Bearer, OverlayAdapter, QuicHandshake,
    QuicPath,
};
use crate::startup::resources::SharedResources;
use crate::startup::role::server::ServerParts;
use crate::startup::role::server::ServerRole;
use crate::startup::role::{RoleEventLog, RoleOptions, StreamHandler};
use crate::startup::tests::resources::{reserve_tcp_port, reserve_udp_port};

/// Bounded wait for one fixture step.
pub(super) const WAIT: Duration = Duration::from_secs(20);

/// Short per-accept bound while draining the echo target's listener backlog
/// after the stop signal: a timeout means the backlog is currently drained.
const BACKLOG_DRAIN: Duration = Duration::from_millis(50);

/// A unique cohort for the overlay fixtures (crate-wide seed discipline):
/// identities are `from_seed([0xB4, 0x20, seed, 0, ..])`.
pub(super) fn marked(seed: u8) -> Identity {
    let mut seed_bytes = [0_u8; 32];
    seed_bytes[0] = 0xB4;
    seed_bytes[1] = 0x20;
    seed_bytes[2] = seed;
    Identity::from_seed(seed_bytes)
}

/// One real endpoint sharing the caller's admission pool. The pool is the
/// encapsulated [`AdmissionSlots`] handle, never the raw semaphore.
pub(super) async fn shared_endpoint(
    identity: &Identity,
    allowed: &[PeerKey],
    limits: Limits,
    slots: AdmissionSlots,
) -> SignaledEndpoint {
    SignaledEndpoint::bind_native_for_tests_with_allowlist(
        identity,
        "127.0.0.1:0".parse().expect("the loopback bind address"),
        Some(
            "127.0.0.1:0"
                .parse()
                .expect("the loopback signaling address"),
        ),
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

/// The classified outcome of one OPEN attempt against a session that must be
/// refused. `Session::open_stream` can fail at the `open_bi`, at the OPEN
/// write, or at the status read, and `ForwardError` does NOT distinguish
/// which stage failed; only the decoded wire status `3` is a typed refusal
/// (`ForwardError::LimitReached`, preserved by the client API even when the
/// peer closes right after refusing). A clean successful `open_stream` means
/// the server answered READY, so the request REACHED the service: that can
/// never be a refusal and the caller must fail the test — no application
/// write is issued and no "no reply" is called a refusal.
#[derive(Debug)]
pub(super) enum ExchangeAttempt {
    /// `open_stream` answered the typed `ForwardError::LimitReached` (wire
    /// status 3): the peer's stream budget refused the OPEN. This alone is
    /// the positive typed refusal receipt.
    TypedLimitRefusal,
    /// `open_stream` answered any other error. The failing stage is
    /// unobservable, so this is NOT a refusal proof by itself; refusal is
    /// proven server-side: zero handler entries, zero target accepts, plus
    /// the terminal close of the dialed session.
    AmbiguousOpenFailure,
    /// `open_stream` SUCCEEDED (the server sent READY): the request reached
    /// the service, so this is a failed oracle. The caller must panic.
    OpenedReady,
}

/// One OPEN attempt over one session, classified as the explicit
/// [`ExchangeAttempt`] receipt above. No application bytes are written: the
/// OPEN exchange is entirely inside `open_stream`. Ambiguous failures: the
/// client cannot distinguish `open_bi`, OPEN-write, and status-read failures — only a typed status 3 refusal is distinguishable.
pub(super) async fn refusal_receipt(client: &Session) -> ExchangeAttempt {
    match client.open_stream().await {
        Ok(_stream) => ExchangeAttempt::OpenedReady,
        Err(ForwardError::LimitReached) => ExchangeAttempt::TypedLimitRefusal,
        Err(_) => ExchangeAttempt::AmbiguousOpenFailure,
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

/// A shared drop flag of one pending-handshake gate: set exactly when the
/// gated future is dropped, observed by the shutdown/cancel oracle under a
/// bounded wait — never a fixed sleep, so the case cannot hang.
#[derive(Clone)]
pub(super) struct GateFlag(Arc<AtomicBool>);

impl GateFlag {
    pub(super) fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    /// Positive cleanup observation: the gated future was dropped.
    pub(super) fn released(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// The gate owned INSIDE the pending future: dropping it (shutdown or cancel
/// of the acceptor's handshake select arm) releases the flag.
struct Gate(GateFlag);

impl Drop for Gate {
    fn drop(&mut self) {
        self.0.0.store(true, Ordering::SeqCst);
    }
}

/// One handshake that never completes and OWNS an explicit gate that releases
/// on drop, so a cancelled pending carrier future is provably cleaned up.
pub(super) fn gated_pending_handshake(flag: GateFlag) -> QuicHandshake {
    Box::new(move |_deadline: Instant, _slots: AdmissionSlots| {
        Box::pin(async move {
            let _gate = Gate(flag);
            std::future::pending::<Result<Session, AdapterError>>().await
        })
    })
}

/// [`gated_pending_handshake`] plus the start signal sent from INSIDE the
/// spawned carrier future, with a controlled, test-injected
/// deadline: the future stays gated-pending until the EXACT `deadline`
/// passed here (not the acceptor's fixed five-second handshake window), so
/// a role case whose stop-arm removal is under test cannot pass because the
/// deadline merely expired. On expiry it answers `Deadline` like any
/// bounded handshake would.
pub(super) fn signaling_pending_handshake_until(
    started: oneshot::Sender<()>,
    flag: GateFlag,
    deadline: Instant,
) -> QuicHandshake {
    Box::new(move |_passed: Instant, _slots: AdmissionSlots| {
        Box::pin(async move {
            let _gate = Gate(flag);
            let _ = started.send(());
            tokio::time::sleep_until(deadline).await;
            let expired: Result<Session, AdapterError> = Err(AdapterError::Deadline);
            expired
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
            let dialer = client_endpoint(&dialer_identity, &[probe_key], limits).await;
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

/// The pause of one acceptance of [`AlwaysReadyAdapter`]. A real adapter always waits
/// for I/O; an unpaced producer monopolised the workers on a loaded runner (a run with
/// six million rejected sessions and a 389 MB captured log) and starved the QUIC
/// handshake of the case under test, so the pressure stays continuous but cooperative.
const PRODUCER_PERIOD: Duration = Duration::from_millis(1);

/// A continuously ready adapter: every acceptance attempt completes after one
/// [`PRODUCER_PERIOD`] with a fresh `Bytes` bearer (the duplex halves are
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
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + Send + '_>> {
        Box::pin(async { Err(AdapterError::Closed) })
    }

    fn accept(
        &mut self,
        _deadline: Instant,
        _slots: AdmissionSlots,
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + Send + '_>> {
        self.sweeps.fetch_add(1, Ordering::SeqCst);
        let (_peer, served) = tokio::io::duplex(8);
        Box::pin(async move {
            tokio::time::sleep(PRODUCER_PERIOD).await;
            Ok(Bearer::Bytes(Box::new(served)))
        })
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = Result<(), AdapterError>> + Send + '_>> {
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
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + Send + '_>> {
        Box::pin(async { Err(AdapterError::Closed) })
    }

    fn accept(
        &mut self,
        _deadline: Instant,
        _slots: AdmissionSlots,
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + Send + '_>> {
        Box::pin(async move {
            let mut release = self.release.clone();
            while !*release.borrow_and_update() {
                // The watch sender is dropped only when the whole case ends;
                // a dropped sender therefore means the bearer can never be
                // armed, so the acceptance answers `Closed` explicitly.
                release.changed().await.map_err(|_| AdapterError::Closed)?;
            }
            self.bearer.take().ok_or(AdapterError::Closed)
        })
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = Result<(), AdapterError>> + Send + '_>> {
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

/// A mainline bootstrap address that is never answered: the publisher only
/// binds and never dials it, so a dropped probe socket is a dead seed.
pub(super) fn dead_bootstrap_v4() -> SocketAddrV4 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("the bootstrap probe binds");
    match socket.local_addr().expect("the bootstrap probe address") {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => unreachable!("the v4 loopback probe"),
    }
}

/// The `ovTr` prefix plus `tag`: a transport claims its key process-wide.
fn transit_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"ovTr");
    seed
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
            seed: transit_seed(seed),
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
/// role fixtures use). The accept loop owns its connection handlers in a
/// [`tokio::task::JoinSet`] (never detached tasks) and exits when the stop
/// watch flips — draining the listener backlog first (drained sockets count
/// as accepts, unserved); [`stop_echo_target`] closes acceptance, joins the
/// loop and drains every handler, so a case that reads the counter afterwards
/// observes a final, frozen count with no pending accept or handler left.
pub(super) struct EchoTarget {
    /// The stop signal: flipping it to `true` breaks the accept loop.
    stop: watch::Sender<bool>,
    /// The accept loop's join handle; it returns the handler `JoinSet` so
    /// the stopper can drain exactly the handlers this loop spawned.
    accept_loop: JoinHandle<tokio::task::JoinSet<()>>,
}

pub(super) async fn echo_target() -> (SocketAddr, Arc<AtomicUsize>, EchoTarget) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the echo target binds");
    let address = listener.local_addr().expect("the echo target address");
    let accepts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    let (stop, mut stop_rx) = watch::channel(false);
    let accept_loop = tokio::spawn(async move {
        let mut handlers = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    // On stop, drain the listener BACKLOG without serving it:
                    // each drained socket counts as a target accept and is
                    // dropped unopened, so the frozen counter is honest; a
                    // drain timeout means the backlog is currently empty
                    // (late kernel arrivals after it stay uncounted, so the
                    // exact drained count is a floor, never an overclaim).
                    while let Ok(Ok((stream, _))) =
                        timeout(BACKLOG_DRAIN, listener.accept()).await
                    {
                        counted.fetch_add(1, Ordering::SeqCst);
                        drop(stream);
                    }
                    break;
                }
                accepted = listener.accept() => match accepted {
                    Ok((mut stream, _)) => {
                        counted.fetch_add(1, Ordering::SeqCst);
                        handlers.spawn(async move {
                            let mut request = Vec::new();
                            if stream.read_to_end(&mut request).await.is_ok() {
                                let _ = stream.write_all(&request).await;
                                let _ = stream.shutdown().await;
                            }
                        });
                    }
                    Err(_) => break,
                },
            }
        }
        handlers
    });
    (address, accepts, EchoTarget { stop, accept_loop })
}

/// Stops the echo target: signals the accept loop, joins it, then drains the
/// owned handler `JoinSet`, so the acceptance counter is final and frozen
/// and no connection handler is left running before the case reads it.
pub(super) async fn stop_echo_target(target: EchoTarget) {
    let _ = target.stop.send(true);
    let mut handlers = target
        .accept_loop
        .await
        .expect("the echo accept loop joins");
    while let Some(handler) = handlers.join_next().await {
        handler.expect("the echo connection handler joins");
    }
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
    let error = {
        let mut role = role_with("signal");
        role.with_overlay_adapter(Box::new(ScriptedAdapter::bytes(5, b"x").0))
            .expect_err("the signal fallback refuses adapters")
    };
    assert!(matches!(error, AdapterError::InvalidConfig(_)), "{error:?}");
    for raw in [BackupId::YGGDRASIL.raw(), 2_u8] {
        let error = {
            let mut role = role_with("standby");
            role.with_overlay_adapter(Box::new(ScriptedAdapter::bytes(raw, b"x").0))
                .expect_err("the reserved backup id is refused")
        };
        assert!(matches!(error, AdapterError::InvalidConfig(_)), "{error:?}");
    }
    let mut role = role_with("standby");
    assert!(
        role.with_overlay_adapter(Box::new(ScriptedAdapter::bytes(5, b"x").0))
            .is_ok(),
        "a non-reserved id registers on a standby role"
    );
}

const TICKER_PERIOD: Duration = Duration::from_millis(50);
/// `(last wake, first-tick delay, largest gap, ticks)`; `None` delay = not scheduled yet.
type TickerState = Arc<std::sync::Mutex<(Instant, Option<Duration>, Duration, usize)>>;
/// Scheduling-gap gauge for failure reports (task #959); dropping it aborts the ticker.
pub(super) struct RuntimeTicker {
    state: TickerState,
    handle: JoinHandle<()>,
}

impl RuntimeTicker {
    pub(super) fn start() -> Self {
        let state: TickerState = Arc::new(std::sync::Mutex::new((
            Instant::now(),
            None,
            Duration::ZERO,
            0,
        )));
        let handle = tokio::spawn({
            let state = Arc::clone(&state);
            async move {
                {
                    let now = Instant::now();
                    let mut stats = state.lock().expect("the ticker state locks");
                    stats.1 = Some(now - stats.0);
                    stats.2 = now - stats.0; // the largest gap starts as this one
                    stats.0 = now;
                }
                let mut ticker = tokio::time::interval(TICKER_PERIOD);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker.tick().await; // the immediate first tick
                loop {
                    ticker.tick().await;
                    let now = Instant::now();
                    let mut stats = state.lock().expect("the ticker state locks");
                    stats.2 = stats.2.max(now - stats.0);
                    stats.0 = now;
                    stats.3 += 1;
                }
            }
        });
        Self { state, handle }
    }

    /// `(elapsed, initial, max_gap, ticks)` since `start`; the unfinished gap counts too.
    pub(super) fn snapshot(&self, start: Instant) -> (Duration, Option<Duration>, Duration, usize) {
        let stats = self.state.lock().expect("the ticker state locks");
        let now = Instant::now(); // stamped after the lock: never precedes a committed tick
        (now - start, stats.1, stats.2.max(now - stats.0), stats.3)
    }
}
impl Drop for RuntimeTicker {
    fn drop(&mut self) {
        self.handle.abort();
    }
}
