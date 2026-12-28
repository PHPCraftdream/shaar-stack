//! The Client facade: build a Client from typed values or from a configuration
//! file, run it through the shared generation and open streams to the Server.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use super::runtime::{self, Ready, Running};
use super::{Network, SdkLog, network_file};
use super::{OpenedStream, StreamPath};
use super::{PeerKey, SdkError, WorkLane, WorkRole};
pub(super) use super::{answer_open, direct_open, finish_session};
#[cfg(test)]
pub(super) use super::{finish_direct, keep_denial};
use crate::config::{ClientConfig, ClientOverrides, ClientParts, Fallback, load_client};
use crate::identity::{AddressKey, Identity};
use crate::network::observe::{LogSink, SinkContext, SinkHandle};
use crate::network::{
    Allowlist, Endpoint, ForwardError, Limits, NetworkError, ServiceStream, Session,
};
use crate::startup::role::client::run_loop::PacedAccept;
use crate::startup::{ClientRole, OpenReply, RoleOptions};

/// Most local TCP connections forwarded at once (the same bound as the binary).
const MAX_FORWARDS: usize = 16;
const MAX_ATTEMPTS: u32 = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const BACKOFF: Duration = Duration::from_millis(250);
/// Queued `connect` calls waiting for the role.
pub(super) const OPEN_QUEUE: usize = 8;

/// Collects the settings of a [`Client`]; every value is validated by
/// [`ClientBuilder::build`] with the same rules as a configuration file.
#[derive(Debug)]
pub struct ClientBuilder {
    identity: Identity,
    server: PeerKey,
    server_address: Option<SocketAddr>,
    network: Network,
    fallback: Fallback,
    listen: Option<SocketAddr>,
    address_key_file: Option<PathBuf>,
    address_key: Option<AddressKey>,
    log_sink: Option<SinkHandle>,
}

impl ClientBuilder {
    fn new(identity: Identity, server: PeerKey) -> Self {
        Self {
            identity,
            server,
            server_address: None,
            network: Network::Direct,
            fallback: Fallback::default(),
            listen: None,
            address_key_file: None,
            address_key: None,
            log_sink: None,
        }
    }

    /// The Server's reachable `ip:port`: required for [`Network::Direct`], an
    /// optional first candidate otherwise.
    pub fn server_address(mut self, address: SocketAddr) -> Self {
        self.server_address = Some(address);
        self
    }

    /// The network shape; see [`Network`].
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Fallback mode of the composed shape (default `standby`).
    pub fn fallback(mut self, fallback: Fallback) -> Self {
        self.fallback = fallback;
        self
    }

    /// Also listens on this loopback address and forwards every accepted TCP
    /// connection to the Server. Without this call the Client opens no local
    /// port, in either shape. Any local process that reaches the port uses
    /// this Client's identity.
    pub fn listen(mut self, listen: SocketAddr) -> Self {
        self.listen = Some(listen);
        self
    }

    /// File with the key that opens an encrypted address record of the Server.
    pub fn address_key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.address_key_file = Some(path.into());
        self
    }

    /// The key that opens an encrypted address record of the Server, held in
    /// memory; the configuration then carries no key file path. Mutually
    /// exclusive with [`ClientBuilder::address_key_file`].
    pub fn address_key(mut self, key: AddressKey) -> Self {
        self.address_key = Some(key);
        self
    }

    /// Sets or replaces the synchronous per-instance [`LogSink`] for this
    /// Client's runtime SDK threads; a new sink replaces any prior sink.
    /// Callbacks follow the trait's per-thread order and lifecycle contract.
    /// Successful joined shutdown releases it; dropping while running is
    /// best-effort and may allow calls until exit.
    pub fn log_sink(mut self, sink: impl LogSink) -> Self {
        self.log_sink = Some(SinkHandle::new(sink));
        self
    }

    /// Validates everything and builds the Client; nothing is bound or contacted yet.
    pub fn build(self) -> Result<Client, SdkError> {
        if self.address_key.is_some() && self.address_key_file.is_some() {
            return Err(SdkError::Setup(
                "address_key and address_key_file cannot both be set",
            ));
        }
        if self.network == Network::Direct && self.server_address.is_none() {
            return Err(SdkError::Setup(
                "the direct shape needs the Server's address (server_address); to find the Server by its key, set a network with network(..)",
            ));
        }
        let config = ClientConfig::from_parts(ClientParts {
            server_key: *self.server.as_bytes(),
            listen: self.listen,
            server_address: Ok(self.server_address),
            // The identity is held in memory.
            key_file: None,
            fallback: self.fallback,
            address_key_file: self.address_key_file,
            network: network_file(&self.network),
        })
        .map_err(SdkError::Config)?;
        Ok(Client {
            config,
            identity: self.identity,
            address_key: self.address_key,
            log_sink: SdkLog::from_builder(self.log_sink),
        })
    }
}

/// A configured Client. Nothing runs until [`Client::start`].
#[derive(Debug)]
pub struct Client {
    config: ClientConfig,
    identity: Identity,
    address_key: Option<AddressKey>,
    pub(super) log_sink: SdkLog,
}

impl Client {
    /// Starts collecting settings for a Client with this identity that reaches `server`.
    pub fn builder(identity: Identity, server: PeerKey) -> ClientBuilder {
        ClientBuilder::new(identity, server)
    }

    /// Loads a Client from a configuration file: the identity from `key_file`,
    /// the Server from `server`. As with the binary, a loopback listener is bound.
    pub async fn from_config_file(path: impl AsRef<Path>) -> Result<Self, SdkError> {
        let config = load_client(path.as_ref(), &ClientOverrides::default())
            .await
            .map_err(SdkError::Config)?;
        let identity = Identity::load(config.key_file())
            .await
            .map_err(SdkError::Identity)?;
        Ok(Self::from_config(config, identity))
    }

    /// [`Self::from_config_file`] for a key file that `key encrypt` made: `password` opens it.
    pub async fn from_config_file_with_password(
        path: impl AsRef<Path>,
        password: &str,
    ) -> Result<Self, SdkError> {
        let config = load_client(path.as_ref(), &ClientOverrides::default())
            .await
            .map_err(SdkError::Config)?;
        let identity = Identity::load_with_password(config.key_file(), password)
            .await
            .map_err(SdkError::Identity)?;
        Ok(Self::from_config(config, identity))
    }

    /// A Client over an already validated configuration. A configuration that
    /// holds its identity in memory (a built Client) stays silent without an
    /// explicit sink; one loaded from files keeps the stderr fallback.
    pub fn from_config(config: ClientConfig, identity: Identity) -> Self {
        let from_file = config.identity_key_file().is_some();
        Self {
            config,
            identity,
            address_key: None,
            log_sink: if from_file {
                SdkLog::Stderr
            } else {
                SdkLog::Silent
            },
        }
    }

    /// Sets or replaces the synchronous per-instance [`LogSink`] for this
    /// configured Client's runtime SDK threads; a new sink replaces any prior
    /// sink. Successful joined shutdown releases it; dropping while running is
    /// best-effort and may allow calls until exit.
    pub fn with_log_sink(mut self, sink: impl LogSink) -> Self {
        self.log_sink = SdkLog::Explicit(SinkHandle::new(sink));
        self
    }

    /// The Server this Client reaches.
    pub fn server(&self) -> PeerKey {
        PeerKey::from_bytes(*self.config.server_key_bytes())
            .expect("a validated configuration holds a valid server key")
    }

    /// This Client's own key: what the Server must have in its allowlist.
    pub fn key(&self) -> PeerKey {
        PeerKey::of(&self.identity)
    }

    /// The exact work role descriptor [`Client::start`] stages; crate-private
    /// so tests exercise the same routing seam without starting the Client.
    pub(crate) fn work_role(&self) -> WorkRole {
        WorkRole::ClientKeyed { key: self.key() }
    }

    /// The validated configuration.
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Runs the Client through the shared generation and returns once it is up.
    /// cancel-safe: NO — startup cancellation does not guarantee the role has
    /// ended: it is asked to stop but may outlive this future.
    pub async fn start(self) -> Result<RunningClient, SdkError> {
        let server = self.server();
        // Work routes by the Client's OWN key, never its destination.
        let role = self.work_role();
        let path = self
            .config
            .network()
            .is_none()
            .then_some(StreamPath::Native);
        let (publish, status) = watch::channel(ClientStatus::Running { path });
        let lifecycle = Lifecycle(publish);
        let running = runtime::spawn_with_role(
            "shaar-client",
            self.log_sink.sink(),
            role,
            move |stop, mut ready: Ready<Up>| async move {
                let mut stop = std::pin::pin!(stop.wait());
                let outcome = self.drive(&mut stop, &mut ready, &lifecycle).await;
                match outcome {
                    Ok(()) => Ok(()),
                    // A start failure goes to the waiting `start` call.
                    Err(error) if !ready.announced() => {
                        ready.announce(Err(error));
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            },
        )
        .await?;
        Ok(RunningClient {
            server,
            running,
            status,
            stop: watch::channel(false).0,
        })
    }

    async fn drive(
        self,
        shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
        ready: &mut Ready<Up>,
        lifecycle: &Lifecycle,
    ) -> Result<(), SdkError> {
        let Client {
            mut config,
            identity,
            address_key,
            log_sink: _,
        } = self;
        let denied = Arc::new(AtomicBool::new(false));
        if config.network().is_some() {
            composed(
                &mut config,
                &identity,
                address_key.as_ref(),
                denied,
                shutdown,
                ready,
                lifecycle,
            )
            .await
        } else {
            direct(&config, &identity, denied, shutdown, ready).await
        }
    }
}

/// What a started Client offers to `connect`.
#[derive(Debug)]
struct Up {
    /// The loopback listener, when there is one.
    listen: Option<SocketAddr>,
    /// Direct shape: open requests to the role, which owns the session.
    opener: Option<mpsc::Sender<Open>>,
    /// Composed shape: tracked open requests to the role loop; absent in the
    /// direct shape.
    composed_opener: Option<mpsc::Sender<OpenReply>>,
    /// Set by the role before it drops its open queues when the Server refused this key.
    denied: Arc<AtomicBool>,
    observer: crate::ConnectionObserver,
}

pub(super) struct Open {
    pub(super) reply: oneshot::Sender<Result<ServiceStream, ForwardError>>,
}

impl std::fmt::Debug for Open {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Open")
    }
}

/// The composed shape: the shared role dials, falls back and, on request, listens on loopback.
async fn composed(
    config: &mut ClientConfig,
    identity: &Identity,
    address_key: Option<&AddressKey>,
    denied: Arc<AtomicBool>,
    shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    ready: &mut Ready<Up>,
    lifecycle: &Lifecycle,
) -> Result<(), SdkError> {
    let limits = Limits::new(1).map_err(SdkError::from)?;
    let mut role = ClientRole::new(config.clone(), identity, limits, RoleOptions::default())
        .map_err(SdkError::from)?;
    if let Some(key) = address_key {
        role = role.with_address_key(key.duplicate());
    }
    let listener = config.listen().is_some();
    // Tracked-open ingress of the composed shape only; the role answers each
    // request with the stream and the path of its successful open.
    let (composed_tx, composed_rx) = mpsc::channel::<OpenReply>(OPEN_QUEUE);
    let started = tokio::select! {
        biased;
        () = shutdown.as_mut() => None,
        result = role.start() => Some(result),
    };
    let mut primary = match started {
        Some(Ok(())) => {
            let status = lifecycle.0.clone();
            role.observe_path(move |kind| {
                let next = ClientStatus::Running {
                    path: kind.map(StreamPath::from_kind),
                };
                status.send_if_modified(|current| std::mem::replace(current, next) != next);
            });
            let observer = role.connection_observer();
            let mut listening = std::pin::pin!(role.listening());
            let mut run =
                std::pin::pin!(role.run_with_openings(Some(composed_rx), Some(&denied), shutdown));
            let mut announced = !listener;
            // Moved into the ready announcement once; the loop re-enters the arm.
            let mut composed_tx = Some(composed_tx);
            let mut up = |listen| Up {
                listen,
                opener: None,
                composed_opener: composed_tx.take(),
                denied: Arc::clone(&denied),
                observer: observer.clone(),
            };
            // Without a listener there is nothing to wait for: opens queue until a path is up.
            if !listener {
                ready.announce(Ok(up(None)));
            }
            loop {
                tokio::select! {
                    result = &mut run => break result.err(),
                    address = &mut listening, if !announced => {
                        announced = true;
                        if let Some(address) = address {
                            ready.announce(Ok(up(Some(address))));
                        }
                    }
                }
            }
        }
        Some(Err(error)) => Some(error),
        None => None,
    };
    // Before the close, which drops the replies of the opens still in flight.
    if matches!(primary, Some(crate::startup::StartupError::AccessDenied)) {
        denied.store(true, Ordering::SeqCst);
    }
    let secondary = role.shutdown().await.err();
    match (primary.take(), secondary) {
        (Some(error), _) | (None, Some(error)) => Err(SdkError::from(error)),
        (None, None) => Ok(()),
    }
}

/// Dials with a few paced attempts; a refusal by the Server is final.
async fn dial(
    endpoint: &Endpoint,
    key: PeerKey,
    address: SocketAddr,
) -> Result<Session, NetworkError> {
    let mut retry = 0u32;
    loop {
        #[cfg(feature = "peer-probe")]
        crate::network::refusal_probe::record(
            endpoint.id(),
            key,
            format_args!("direct attempt {}", retry + 1),
        );
        match tokio::time::timeout(CONNECT_TIMEOUT, endpoint.connect(key, address)).await {
            Ok(Ok(session)) => return Ok(session),
            Ok(Err(error @ (NetworkError::AccessDenied | NetworkError::PeerMismatch))) => {
                return Err(error);
            }
            Ok(Err(error)) if retry + 1 >= MAX_ATTEMPTS => return Err(error),
            Err(_) if retry + 1 >= MAX_ATTEMPTS => return Err(NetworkError::Deadline),
            _ => {
                retry += 1;
                tokio::time::sleep(BACKOFF * retry).await;
            }
        }
    }
}

/// The direct shape: one native socket, one session, streams opened on demand.
async fn direct(
    config: &ClientConfig,
    identity: &Identity,
    denied: Arc<AtomicBool>,
    shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    ready: &mut Ready<Up>,
) -> Result<(), SdkError> {
    let address = config
        .server_address()
        .ok_or(SdkError::Setup("the direct shape needs server_address"))?;
    let bind: SocketAddr = if address.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        "[::]:0".parse().expect("static wildcard literal parses")
    };
    let limits = Limits::new(1).map_err(SdkError::from)?;
    let endpoint = Endpoint::bind(identity, bind, Allowlist::default(), limits)
        .await
        .map_err(SdkError::from)?;
    let server = PeerKey::from_bytes(*config.server_key_bytes())
        .expect("a validated configuration holds a valid server key");
    let session = tokio::select! {
        biased;
        () = shutdown.as_mut() => {
            endpoint.close().await;
            return Ok(());
        }
        result = dial(&endpoint, server, address) => match result {
            Ok(session) => Arc::new(session),
            Err(error) => {
                endpoint.close().await;
                return Err(SdkError::from(error));
            }
        },
    };
    let listener = if let Some(listen) = config.listen() {
        Some(TcpListener::bind(listen).await.map_err(SdkError::Io)?)
    } else {
        None
    };
    let (open_tx, mut open_rx) = mpsc::channel::<Open>(OPEN_QUEUE);
    ready.announce(Ok(Up {
        listen: listener.as_ref().and_then(|l| l.local_addr().ok()),
        opener: Some(open_tx),
        composed_opener: None,
        denied: Arc::clone(&denied),
        observer: session.connection_observer(),
    }));
    let mut workers: JoinSet<()> = JoinSet::new();
    let mut accepts = PacedAccept::default();
    let outcome = loop {
        tokio::select! {
            biased;
            () = shutdown.as_mut() => break Ok(()),
            closed = session.closed() => break Err(SdkError::from(closed)),
            request = open_rx.recv(), if workers.len() < MAX_FORWARDS => {
                if let Some(Open { reply }) = request {
                    let session = Arc::clone(&session);
                    let denied = Arc::clone(&denied);
                    let context = SinkContext::capture();
                    workers.spawn(context.wrap_gated(
                        async move {
                            answer_open(reply, &denied, session.open_stream(), || session.is_denied())
                                .await;
                        },
                        WorkLane::Worker,
                    ));
                }
            }
            accepted = accepts.wait(async { listener.as_ref().expect("guarded").accept().await }),
                if listener.is_some() && workers.len() < MAX_FORWARDS => {
                if let Some((stream, _)) = accepts.settle(accepted) {
                    let session = Arc::clone(&session);
                    let context = SinkContext::capture();
                    workers.spawn(context.wrap_gated(
                        async move {
                            let _ = session.forward(stream).await;
                        },
                        WorkLane::Worker,
                    ));
                }
            }
            _ = workers.join_next(), if !workers.is_empty() => {}
        }
    };
    let outcome = finish_session(outcome, &mut workers, &denied, &session).await;
    drop(session);
    endpoint.close().await;
    outcome
}

/// Current state of a started Client. Use [`RunningClient::wait`] for the joined outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientStatus {
    /// The role is running, possibly still looking for a path.
    Running {
        /// Current payload path, or `None` while no route is available.
        path: Option<StreamPath>,
    },
    /// The role has ended and will not reconnect.
    Ended,
}

struct Lifecycle(watch::Sender<ClientStatus>);

impl Drop for Lifecycle {
    fn drop(&mut self) {
        self.0.send_replace(ClientStatus::Ended);
    }
}

/// A Client running through the shared generation; the handle is `Send`.
#[derive(Debug)]
pub struct RunningClient {
    server: PeerKey,
    running: Running<Up>,
    status: watch::Receiver<ClientStatus>,
    stop: watch::Sender<bool>,
}

impl RunningClient {
    pub(crate) fn connection_observer(&self) -> crate::ConnectionObserver {
        self.running.ready.observer.clone()
    }

    /// Watches the current path and terminal state without consuming the outcome.
    /// Copy the status and drop the guard from `borrow`, `borrow_and_update` or
    /// `wait_for` before any `.await` or blocking work. A held guard can block
    /// publication and stall other roles on the shared host.
    pub fn status(&self) -> watch::Receiver<ClientStatus> {
        let mut status = self.status.clone();
        status.mark_unchanged();
        status
    }
    /// The Server this Client reaches.
    pub fn server(&self) -> PeerKey {
        self.server
    }

    /// The loopback address that forwards local TCP connections to the Server;
    /// `None` when the Client does not listen (no [`ClientBuilder::listen`] and
    /// no configuration file).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.running.ready.listen
    }

    /// Opens one stream to the Server's service and reports which payload
    /// path opened it.
    ///
    /// Resolves only after the Server acknowledges the stream setup: the
    /// returned [`OpenedStream`] carries the path of this stream's lease
    /// ([`StreamPath::Native`] for the direct shape). An error carries neither
    /// a stream nor a path. The composed stream behaves like a TCP hop:
    /// dropping it without `shutdown` ends it like a closed connection, and a
    /// Server reset after partial data reads as end-of-file, so frame messages
    /// when truncation matters.
    ///
    /// The composed shape keeps an open waiting until a path is up. A Server
    /// that refuses this key is [`SdkError::AccessDenied`]; one that no path
    /// reaches within the attempt budget ends the role, and the waiting opens
    /// answer `ForwardError::PathUnavailable` in [`SdkError::Forward`], as is
    /// any other refusal of the stream. A later call answers
    /// [`SdkError::Closed`], or `AccessDenied` for a refused key.
    /// cancel-safe: NO — cancellation abandons the caller's result; the Server
    /// may still observe the open.
    pub async fn connect_with_path(&self) -> Result<OpenedStream, SdkError> {
        let mut stop = self.stop.subscribe();
        tokio::select! {
            biased;
            _ = stop.wait_for(|requested| *requested) => Err(self.ended()),
            result = self.open() => result,
        }
    }

    async fn open(&self) -> Result<OpenedStream, SdkError> {
        if self.running.stopping() {
            return Err(self.ended());
        }
        let up = &self.running.ready;
        if let Some(opener) = &up.composed_opener {
            let (stream, path) = tracked_open(opener).await.map_err(|error| match error {
                SdkError::Closed => self.ended(),
                error => error,
            })?;
            return Ok(OpenedStream { stream, path });
        }
        let opener = up.opener.as_ref().ok_or_else(|| self.ended())?;
        direct_open(opener, &up.denied).await
    }

    /// [`RunningClient::connect_with_path`] without the path: the same
    /// acknowledged open and the same errors.
    /// cancel-safe: NO — as `connect_with_path`.
    pub async fn connect(&self) -> Result<ServiceStream, SdkError> {
        Ok(self.connect_with_path().await?.into_stream())
    }

    /// What an open answers once the role takes no more.
    fn ended(&self) -> SdkError {
        if self.running.ready.denied.load(Ordering::SeqCst) {
            SdkError::AccessDenied
        } else {
            SdkError::Closed
        }
    }

    pub(super) fn denial_evidence(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.running.ready.denied)
    }
    /// Stops the Client and waits for its ordered shutdown.
    ///
    /// Because this consumes `self`, a cancelled `shutdown` future loses the
    /// handle: the stop signal is sent, but a dropped future cannot resume the
    /// joined wait. To keep the handle, prefer [`RunningClient::request_stop`]
    /// followed by [`RunningClient::wait`], which survive cancellation.
    /// cancel-safe: NO — consuming cancellation cannot resume the wait.
    pub async fn shutdown(mut self) -> Result<(), SdkError> {
        self.running.shutdown().await
    }

    /// Asks the Client to stop without waiting. Synchronous and idempotent:
    /// only the first call sends the stop signal; later calls do nothing.
    /// Combine with [`RunningClient::wait`] to observe the outcome.
    /// cancel-safe: not applicable — this never awaits.
    pub fn request_stop(&self) {
        self.stop
            .send_if_modified(|stopped| !std::mem::replace(stopped, true));
        self.running.request_stop();
    }

    /// Resolves when the Client ends on its own, with its outcome, exactly
    /// once; a call after the outcome was returned yields
    /// [`SdkError::Closed`]. The role is joined through the shared generation
    /// before the outcome is returned, and both the outcome and the join are
    /// retained across cancellation, so a cancelled wait can be resumed.
    /// cancel-safe: YES — the outcome is kept until it is received.
    pub async fn wait(&mut self) -> Result<(), SdkError> {
        self.running.wait().await
    }
}

/// One tracked open request through the composed opener: the composed branch
/// of [`RunningClient::connect_with_path`]. A closed channel is `Closed`; a
/// delivered forwarding error keeps its classification.
pub(crate) async fn tracked_open(
    opener: &mpsc::Sender<OpenReply>,
) -> Result<(ServiceStream, StreamPath), SdkError> {
    let (reply, answer) = oneshot::channel();
    opener.send(reply).await.map_err(|_| SdkError::Closed)?;
    let (stream, kind) = answer
        .await
        .map_err(|_| SdkError::Closed)?
        .map_err(SdkError::from)?;
    Ok((stream, StreamPath::from_kind(kind)))
}
