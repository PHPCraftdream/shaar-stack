//! The SDK facade: typed builders and handles over the composed roles.
//!
//! - [`PeerKey`] is the public key that addresses a Server or names a Client;
//!   [`AllowList`] is the set of client keys a Server admits, with the file format.
//! - [`Server::builder`] and [`Client::builder`] collect typed settings;
//!   [`Server::from_config_file`] and [`Client::from_config_file`] load a ktav file.
//! - [`Server::start`] and [`Client::start`] run a role through the shared generation
//!   and return `Send` handles; [`Server::run`] serves on the caller's runtime unless
//!   a `program_threads` total is installed (then it refuses typed).
//! - [`Handler`] serves the streams of admitted clients in the application;
//!   [`ServiceStream`](crate::network::ServiceStream) is the byte stream.
//! - [`Peer`] starts one Server and opens streams to distinct destinations, up to
//!   [`MAX_PEERS`] by default ([`Peer::start_with_limit`]), reusing one Client per
//!   destination and joining every Client with the Server on one stop request;
//!   [`Peer::resolve`] looks a key's published address record up through the
//!   Server's own composition.
//!
//! Both network shapes are supported: [`Network::Direct`] (one QUIC socket, the
//! Client needs the Server's address) and the composed shape
//! ([`Network::Public`], [`Network::Custom`]: Mainline DHT, signaling, Yggdrasil).

pub(in crate::startup) use crate::startup::budget;
mod client;
mod peers;
pub(in crate::startup) mod runtime;
pub use crate::config::ConnectionSettings;
pub(in crate::startup) mod server;

pub(crate) use runtime::layout_for_total;
#[cfg(test)]
pub(crate) mod tests;

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use crate::config::{ConfigError, MainlineFile, NetworkFile, SignalingFile, YggFile};
use crate::identity::{IdentityError, public_network_text};
use crate::network::observe::SinkHandle;
use crate::network::{ForwardError, NetworkError, ServiceStream, Session};
pub use crate::path::StreamPath;
use crate::startup::StartupError;
use client::Open;

pub use crate::identity::{KeyError, PeerKey, ShareCodeError};
pub use crate::network::observe::LogSink;
pub use crate::startup::{
    ListenerState, NodeStatus, RelayHandle, RelayLimits, RelayService, RelayStatus,
};
#[cfg(test)]
pub(crate) use budget::budget_test_hooks;
pub use budget::{BudgetError, ProgramBudget, ProgramTotals, ServerActivation, ServerBudget};
pub(crate) use budget::{WorkLane, WorkRole, program_hard_gate};
pub(crate) use budget::{attach_builder_budget, attach_config_budget};
#[cfg(test)]
pub(crate) use client::tracked_open;
pub use client::{Client, ClientBuilder, RunningClient};
#[doc(hidden)]
pub use peers::{AllowAction, allowlist_command};
pub use peers::{AllowList, AllowListError};
pub use server::flex::{
    AccessError, AddressError, AddressId, AddressInfo, AddressRegistry, Contact, ContactState,
    ControlError, DEFAULT_LIVE_LIMIT, Grouping, HARD_LIVE_LIMIT, KeyAccess, PlanError,
    PublicationFailure, PublicationOutcome, RotationBounds, RotationGroup, RotationPlan,
    RotationRequest, RotationTarget, ServerControl, ServerEvent, ServingState, SessionClose,
    plan_rotation,
};
pub use server::flex::{
    ContactProgress, GroupFailure, GroupStatus, JournalSeal, RotationHost, RotationStage,
    RotationStatus, RotationView, Rotator, RotatorError, TargetFailure, TargetRequest,
    TargetServer,
};
pub use server::flex::{Domain, KeyRotationProof, RotationError, Signature};
pub use server::flex::{RotationConfirm, RotationOffer, RotationOfferError, RotationPhase};
pub use server::flex::{RotationFailure, RotationNotice, VerifiedRotation};
pub use server::{
    ContactRetry, HARD_PEER_LIMIT, Handler, MAX_PEERS, Peer, PeerError, PeerTarget, RunningServer,
    Server, ServerBuilder,
};

// Only an explicit sink selects the shared generation for Server::run.
#[derive(Debug)]
enum SdkLog {
    Silent,
    Stderr,
    Explicit(SinkHandle),
}

impl SdkLog {
    fn from_builder(sink: Option<SinkHandle>) -> Self {
        sink.map_or(Self::Silent, Self::Explicit)
    }

    fn sink(&self) -> Option<SinkHandle> {
        match self {
            Self::Silent => Some(SinkHandle::new(|_: &str| {})),
            Self::Stderr => None,
            Self::Explicit(sink) => Some(sink.clone()),
        }
    }
}

/// What the Server does with an admitted stream.
#[non_exhaustive]
#[derive(Clone)]
pub enum Service {
    /// Connect to one fixed loopback TCP service and copy bytes both ways.
    Target(SocketAddr),
    /// Hand the stream to application code.
    Handler(Arc<dyn Handler>),
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Target(target) => f.debug_tuple("Target").field(target).finish(),
            Self::Handler(_) => f.write_str("Handler(..)"),
        }
    }
}

/// The network shape of a Server or Client.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
#[expect(
    clippy::large_enum_variant,
    reason = "a program builds one of these per role; a box would be in each of its literals"
)]
pub enum Network {
    /// One native QUIC socket and no discovery: the Client needs the Server's
    /// address (`server_address`).
    #[default]
    Direct,
    /// The Mainline DHT and Yggdrasil with the public bootstrap hosts and peers
    /// that `init` writes; no libp2p relay.
    Public,
    /// The Mainline DHT and Yggdrasil with your own hosts, peers and optional relay.
    Custom(NetworkSpec),
}

/// Bootstrap hosts, Yggdrasil peers, bootstrap DNS mode, PKARR relays and an
/// optional signaling relay for [`Network::Custom`]. `Debug` is redacted: only
/// counts and option presence; peer URIs and relay URLs can carry sensitive text.
#[derive(Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct NetworkSpec {
    /// One to four `ip:port` or `host:port` Mainline bootstrap entries.
    pub bootstrap: Vec<String>,
    /// One to four Yggdrasil peer URIs, or none for a listening Server.
    /// A Server dialing public peers also forwards for the public mesh.
    pub ygg_peers: Vec<String>,
    /// Optional Yggdrasil listener bind URIs (0..=4); Server only.
    pub ygg_listen: Option<Vec<String>>,
    /// Optional explicit Yggdrasil inbound allowlist as public-key text.
    pub ygg_listen_keys: Option<Vec<String>>,
    /// Optional advertised public numeric Yggdrasil listener URIs (0..=2); Server only.
    pub ygg_advertise: Option<Vec<String>>,
    /// A bootstrap DNS resolution mode: `auto`, `verified` or `system`.
    /// Omitted means the file-compatible default, `auto`.
    pub bootstrap_dns: Option<String>,
    /// Public PKARR relay base URLs (0..=4); omitted means no relay.
    /// A Server mirrors its record to them; a Client reads records from them beside the DHT.
    pub pkarr_relays: Option<Vec<String>>,
    /// A pinned libp2p relay: its PeerId text and numeric address; optional.
    pub relay: Option<(String, SocketAddr)>,
}

impl NetworkSpec {
    /// Bootstrap entries and Yggdrasil peers, without a relay.
    pub fn new(bootstrap: Vec<String>, ygg_peers: Vec<String>) -> Self {
        Self {
            bootstrap,
            ygg_peers,
            ygg_listen: None,
            ygg_listen_keys: None,
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
            relay: None,
        }
    }

    /// Pins a libp2p relay: its PeerId text and numeric address.
    pub fn with_relay(mut self, peer_id: impl Into<String>, address: SocketAddr) -> Self {
        self.relay = Some((peer_id.into(), address));
        self
    }
}

impl std::fmt::Debug for NetworkSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bootstrap entries and Yggdrasil peer URIs can carry credentials;
        // render counts and relay presence only.
        f.debug_struct("NetworkSpec")
            .field("bootstrap_count", &self.bootstrap.len())
            .field("ygg_peer_count", &self.ygg_peers.len())
            .field(
                "ygg_listen_count",
                &self.ygg_listen.as_ref().map_or(0, Vec::len),
            )
            .field(
                "ygg_listen_keys_count",
                &self.ygg_listen_keys.as_ref().map(Vec::len),
            )
            .field(
                "ygg_advertise_count",
                &self.ygg_advertise.as_ref().map(Vec::len),
            )
            .field("bootstrap_dns_present", &self.bootstrap_dns.is_some())
            .field(
                "pkarr_relay_count",
                &self.pkarr_relays.as_ref().map(Vec::len),
            )
            .field("relay_present", &self.relay.is_some())
            .finish()
    }
}

/// Whether an error can become an access denial when authenticated denial evidence exists.
pub(crate) fn denial_candidate(error: &SdkError) -> bool {
    match error {
        SdkError::Forward(error) => match error {
            ForwardError::PeerClosed
            | ForwardError::PathUnavailable
            | ForwardError::Deadline
            | ForwardError::Io(_)
            | ForwardError::StreamReset
            | ForwardError::Protocol => true,
            ForwardError::InvalidTarget
            | ForwardError::Capacity
            | ForwardError::AccessDenied
            | ForwardError::TargetUnavailable
            | ForwardError::TaskFailure
            | ForwardError::LimitReached => false,
        },
        SdkError::Network(error) => match error {
            NetworkError::InvalidLimits
            | NetworkError::AllowlistTooLarge
            | NetworkError::InvalidAddress
            | NetworkError::InvalidConnectionSetting { .. }
            | NetworkError::Capacity
            | NetworkError::Closed
            | NetworkError::Deadline
            | NetworkError::AccessDenied
            | NetworkError::PeerMismatch
            | NetworkError::Protocol
            | NetworkError::Bind { .. }
            | NetworkError::Connect { .. }
            | NetworkError::Handshake { .. }
            | NetworkError::Signaling { .. }
            | NetworkError::SignalingOperation { .. }
            | NetworkError::NativePath { .. } => false,
        },
        SdkError::AccessDenied
        | SdkError::Config(_)
        | SdkError::Identity(_)
        | SdkError::AllowList(_)
        | SdkError::Startup(_)
        | SdkError::Budget(_)
        | SdkError::Address(_)
        | SdkError::Peer(_)
        | SdkError::Rotation(_)
        | SdkError::Io(_)
        | SdkError::Setup(_)
        | SdkError::Closed
        | SdkError::RolePanicked => false,
    }
}

/// The facade-level reclassification of a Direct open answer: the ordinary
/// refusal classes read as access denied once the redacted sampler heard the
/// denial, while the budget and target classes keep their own classification.
fn denied_open(
    opened: Result<ServiceStream, ForwardError>,
    denied: bool,
) -> Result<ServiceStream, ForwardError> {
    match opened {
        Err(error) if denied && denial_candidate(&SdkError::Forward(error)) => {
            Err(ForwardError::AccessDenied)
        }
        opened => opened,
    }
}

async fn answer_open(
    reply: oneshot::Sender<Result<ServiceStream, ForwardError>>,
    denied: &AtomicBool,
    open: impl std::future::Future<Output = Result<ServiceStream, ForwardError>>,
    observed: impl FnOnce() -> bool,
) {
    let opened = open.await;
    let heard = matches!(&opened, Err(ForwardError::AccessDenied)) || observed();
    let _ = reply.send(denied_open(opened, publish_denial(denied, heard)));
}

async fn finish_direct(
    outcome: Result<(), SdkError>,
    workers: &mut JoinSet<()>,
    denied: &AtomicBool,
    observed: impl Fn() -> bool,
) -> Result<(), SdkError> {
    let outcome = keep_denial(outcome, publish_denial(denied, observed()));
    workers.abort_all();
    while workers.join_next().await.is_some() {}
    keep_denial(outcome, publish_denial(denied, observed()))
}

async fn finish_session(
    outcome: Result<(), SdkError>,
    workers: &mut JoinSet<()>,
    denied: &AtomicBool,
    session: &Session,
) -> Result<(), SdkError> {
    finish_direct(outcome, workers, denied, || session.sample_denial()).await
}

fn publish_denial(flag: &AtomicBool, heard: bool) -> bool {
    if heard {
        flag.store(true, Ordering::SeqCst);
    }
    flag.load(Ordering::SeqCst)
}

fn keep_denial(outcome: Result<(), SdkError>, denied: bool) -> Result<(), SdkError> {
    match outcome {
        Ok(()) if denied => Err(SdkError::AccessDenied),
        outcome => outcome,
    }
}

async fn direct_open(
    opener: &mpsc::Sender<Open>,
    denied: &AtomicBool,
) -> Result<OpenedStream, SdkError> {
    let ended = || {
        if denied.load(Ordering::SeqCst) {
            SdkError::AccessDenied
        } else {
            SdkError::Closed
        }
    };
    let (reply, answer) = oneshot::channel();
    opener.send(Open { reply }).await.map_err(|_| ended())?;
    let opened = answer.await.map_err(|_| ended())?;
    let stream = denied_open(opened, denied.load(Ordering::SeqCst))?;
    Ok(OpenedStream {
        stream,
        path: StreamPath::Native,
    })
}

/// The `network` object of a typed shape, in the raw form of the configuration
/// schema; it is validated by the rules of a file.
fn network_file(network: &Network) -> Option<NetworkFile> {
    match network {
        Network::Direct => None,
        // The defaults `init` writes have one source: its template.
        Network::Public => {
            #[derive(serde::Deserialize)]
            struct Template {
                network: NetworkFile,
            }
            let template: Template = ktav::from_str(public_network_text())
                .expect("the public network template is valid");
            Some(template.network)
        }
        Network::Custom(spec) => {
            let (relay, relay_address) = match &spec.relay {
                Some((peer_id, address)) => (Some(value(peer_id)), Some(address.to_string())),
                None => (None, None),
            };
            Some(NetworkFile {
                own_relay: None,
                mainline: Some(MainlineFile {
                    bind: None,
                    bootstrap: Some(spec.bootstrap.iter().map(|item| value(item)).collect()),
                    pkarr_relays: spec
                        .pkarr_relays
                        .as_ref()
                        .map(|items| items.iter().map(|item| value(item)).collect()),
                }),
                bootstrap_dns: spec.bootstrap_dns.as_deref().map(value),
                signaling: Some(SignalingFile {
                    bind: None,
                    relay,
                    relay_address,
                }),
                ygg: Some(YggFile {
                    peers: Some(spec.ygg_peers.iter().map(|item| value(item)).collect()),
                    listen: spec
                        .ygg_listen
                        .as_ref()
                        .map(|items| items.iter().map(|item| value(item)).collect()),
                    listen_keys: spec
                        .ygg_listen_keys
                        .as_ref()
                        .map(|items| items.iter().map(|item| value(item)).collect()),
                    advertise: spec
                        .ygg_advertise
                        .as_ref()
                        .map(|items| items.iter().map(|item| value(item)).collect()),
                }),
            })
        }
    }
}

/// A string as a configuration file holds it: without surrounding blanks.
/// Control characters stay, for the validation to refuse.
fn value(text: &str) -> String {
    text.trim_matches(|c: char| c.is_whitespace() && !c.is_control())
        .to_owned()
}

/// One stream opened by [`RunningClient::connect_with_path`] together with
/// the payload path selected for it. The path is the lease used for the
/// successful open; a later route switch never changes it.
#[non_exhaustive]
#[derive(Debug)]
pub struct OpenedStream {
    stream: ServiceStream,
    path: StreamPath,
}

impl OpenedStream {
    /// The payload path this stream was opened on.
    pub const fn path(&self) -> StreamPath {
        self.path
    }

    /// The byte stream, for I/O.
    pub fn stream_mut(&mut self) -> &mut ServiceStream {
        &mut self.stream
    }

    /// Takes the byte stream.
    pub fn into_stream(self) -> ServiceStream {
        self.stream
    }
}

impl AsyncRead for OpenedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for OpenedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Everything the facade can fail with. Messages name stages and fields and never
/// carry key material or peer text.
#[derive(Debug)]
#[non_exhaustive]
pub enum SdkError {
    /// The other side refused this key: the one form of a denial. The facade never
    /// answers it as `Network`, `Forward` or `Startup`.
    AccessDenied,
    /// A setting or configuration file was rejected.
    Config(ConfigError),
    /// The identity key file could not be used.
    Identity(IdentityError),
    /// The allowlist could not be read or parsed.
    AllowList(AllowListError),
    /// Starting or running a composed role failed.
    Startup(StartupError),
    /// A direct endpoint failed.
    Network(NetworkError),
    /// A program budget could not be installed, registered, or activated.
    Budget(BudgetError),
    /// Opening or serving a stream failed.
    Forward(ForwardError),
    /// A Server address or process-wide key lease was refused.
    Address(AddressError),
    /// A Peer precondition failure or key-lookup outcome.
    Peer(PeerError),
    /// A key rotation was not offered or not accepted; keep the old key.
    Rotation(RotationFailure),
    /// A local socket operation failed.
    Io(std::io::Error),
    /// The builder was misused; the text names what is missing.
    Setup(&'static str),
    /// The Server or Client has already ended.
    Closed,
    /// The role panicked.
    RolePanicked,
}

impl SdkError {
    /// Whether the same call may succeed later although the program changes nothing: the cause
    /// can go away by itself or by an act of the other side. `false` names a wrong setting, input
    /// or key file, which every repeat meets again.
    ///
    /// The SDK repeats nothing by itself. After [`SdkError::Closed`] and
    /// [`SdkError::RolePanicked`] the handle stays ended: what may succeed is another start.
    pub fn may_pass(&self) -> bool {
        match self {
            Self::Config(_) | Self::AllowList(_) | Self::Setup(_) => false,
            Self::Identity(error) => matches!(error, crate::identity::IdentityError::Io(_)),
            Self::Budget(error) => error.may_pass(),
            Self::Startup(error) => error.may_pass(),
            Self::Network(error) => error.may_pass(),
            Self::Forward(error) => !matches!(error, ForwardError::InvalidTarget),
            Self::Address(error) => error.may_pass(),
            Self::Peer(error) => error.may_pass(),
            Self::Rotation(error) => error.may_pass(),
            Self::AccessDenied | Self::Io(_) | Self::Closed | Self::RolePanicked => true,
        }
    }
}

macro_rules! sdk_error_from {
    ($($source:ty => $variant:ident),+ $(,)?) => {$(
        impl From<$source> for SdkError {
            fn from(error: $source) -> Self {
                Self::$variant(error)
            }
        }
    )+};
}

sdk_error_from! {
    ConfigError => Config,
    AddressError => Address,
    IdentityError => Identity,
    AllowListError => AllowList,
    RotationFailure => Rotation,
    std::io::Error => Io,
}

/// A layer's own error at the border of the facade: its denial becomes
/// [`SdkError::AccessDenied`].
macro_rules! sdk_error_from_refusable {
    ($($source:ident => $variant:ident),+ $(,)?) => {$(
        impl From<$source> for SdkError {
            fn from(error: $source) -> Self {
                match error {
                    $source::AccessDenied => Self::AccessDenied,
                    error => Self::$variant(error),
                }
            }
        }
    )+};
}

sdk_error_from_refusable! {
    NetworkError => Network,
    ForwardError => Forward,
}

impl From<StartupError> for SdkError {
    fn from(error: StartupError) -> Self {
        match error {
            StartupError::AccessDenied => Self::AccessDenied,
            StartupError::Ygg(crate::startup::YggStartFailure::KeyInUse) => {
                Self::Address(AddressError::KeyInUse)
            }
            error => Self::Startup(error),
        }
    }
}

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied => f.write_str("the peer denied this key"),
            Self::Config(error) => write!(f, "configuration: {error}"),
            Self::Identity(error) => write!(f, "identity: {error}"),
            Self::AllowList(error) => write!(f, "{error}"),
            Self::Startup(error) => write!(f, "startup: {error}"),
            Self::Budget(error) => write!(f, "budget: {error}"),
            Self::Address(error) => write!(f, "address: {error}"),
            Self::Network(error) => write!(f, "network: {error}"),
            Self::Forward(error) => write!(f, "stream: {error}"),
            Self::Peer(error) => write!(f, "peer: {error}"),
            Self::Rotation(error) => write!(f, "rotation: {error}"),
            Self::Io(error) => write!(f, "local I/O: {}", error.kind()),
            Self::Setup(message) => f.write_str(message),
            Self::Closed => f.write_str("the Server or Client has ended"),
            Self::RolePanicked => f.write_str("the role panicked"),
        }
    }
}

impl std::error::Error for SdkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(error) => Some(error),
            Self::Identity(error) => Some(error),
            Self::AllowList(error) => Some(error),
            Self::Startup(error) => Some(error),
            Self::Budget(error) => Some(error),
            Self::Address(error) => Some(error),
            Self::Network(error) => Some(error),
            Self::Forward(error) => Some(error),
            Self::Peer(error) => Some(error),
            Self::Rotation(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::AccessDenied | Self::Setup(_) | Self::Closed | Self::RolePanicked => None,
        }
    }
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

/// Tells the end of the role when it drops.
struct Lifecycle(tokio::sync::watch::Sender<ClientStatus>);

impl Drop for Lifecycle {
    fn drop(&mut self) {
        self.0.send_replace(ClientStatus::Ended);
    }
}
