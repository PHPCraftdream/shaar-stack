//! The SDK facade: typed builders and handles over the composed roles.
//!
//! - [`PeerKey`] is the public key that addresses a Server or names a Client;
//!   [`AllowList`] is the set of client keys a Server admits, with the file format.
//! - [`Server::builder`] and [`Client::builder`] collect typed settings;
//!   [`Server::from_config_file`] and [`Client::from_config_file`] load a ktav file.
//! - [`Server::start`] and [`Client::start`] run a role on a thread of its own
//!   (the roles are not `Send`) and return `Send` handles; [`Server::run`] serves
//!   on the caller's runtime.
//! - [`Handler`] serves the streams of admitted clients in the application;
//!   [`ServiceStream`](crate::network::ServiceStream) is the byte stream.
//!
//! Both network shapes are supported: [`Network::Direct`] (one QUIC socket, the
//! Client needs the Server's address) and the composed shape
//! ([`Network::Public`], [`Network::Custom`]: Mainline DHT, signaling, Yggdrasil).

mod client;
mod peers;
mod runtime;
mod server;
mod text;

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::{Arc, Mutex, OnceLock};

use crate::network::{
    Activation, ForwardError, Registration, RegistryBudget, RegistryBudgetError, ServeReport,
    Session, StreamGate,
};

pub use crate::identity::{KeyError, PeerKey};
pub use crate::network::observe::LogSink;
#[cfg(test)]
pub(crate) use client::tracked_open;
pub use client::{Client, ClientBuilder, RunningClient};
#[doc(hidden)]
pub use peers::{AllowAction, allowlist_command};
pub use peers::{AllowList, AllowListError};
pub use server::{Handler, RunningServer, Server, ServerBuilder};

/// What the Server does with an admitted stream.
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
pub use text::{Network, NetworkSpec};

/// Program-wide concurrent admitted-stream total; `None` disables budgeting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramTotals {
    /// Maximum concurrent service streams, or no cap when absent.
    pub streams: Option<NonZeroU32>,
}

impl ProgramTotals {
    /// Creates the program-wide stream total.
    pub const fn new(streams: Option<NonZeroU32>) -> Self {
        Self { streams }
    }
}

/// Fixed, redacted budget setup or activation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BudgetError {
    /// Different process totals were requested after installation.
    ConflictingTotals,
    /// A Server was built before the budget was installed, so it would stay outside it.
    ServerBuiltBeforeInstall,
    /// A server supplied zero weight.
    ZeroWeight,
    /// A server supplied a `weight` that conflicts with its live registration.
    ConflictingWeight,
    /// Registered weights exceed the representable sum.
    WeightSumOverflow,
    /// An explicit `program_streams` value conflicts with the installed totals.
    ConflictingProgramStreams,
    /// `program_threads` was configured; the field is not enforced in this version.
    ProgramThreadsRefused,
    /// The registry rejected registration or activation.
    Registry,
    /// A slowdown (`soft_streams`/`slow_bytes_per_second`) was configured
    /// but no budget account exists, so no gate could apply it.
    SlowPolicyNeedsBudget,
    /// The budget registration was made for a different identity than the
    /// Server it was attached to.
    IdentityMismatch,
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ConflictingTotals => {
                "program_streams conflicts with the installed program budget totals"
            }
            Self::ServerBuiltBeforeInstall => {
                "a Server was built before the program budget was installed"
            }
            Self::ZeroWeight => "budget weight must be nonzero",
            Self::ConflictingWeight => {
                "budget weight conflicts with the identity's live registration"
            }
            Self::WeightSumOverflow => "budget weight sum overflows",
            Self::ConflictingProgramStreams => {
                "program_streams conflicts with the installed program budget totals"
            }
            Self::ProgramThreadsRefused => "program_threads is not enforced in this version",
            Self::Registry => "program budget operation failed",
            Self::SlowPolicyNeedsBudget => {
                "slow_bytes_per_second needs an installed nonzero program_streams budget"
            }
            Self::IdentityMismatch => {
                "the stream budget identity does not match the Server identity"
            }
        })
    }
}

impl std::error::Error for BudgetError {}

impl From<RegistryBudgetError> for BudgetError {
    fn from(error: RegistryBudgetError) -> Self {
        match error {
            RegistryBudgetError::ZeroWeight => Self::ZeroWeight,
            RegistryBudgetError::ConflictingWeight => Self::ConflictingWeight,
            RegistryBudgetError::WeightSumOverflow => Self::WeightSumOverflow,
            _ => Self::Registry,
        }
    }
}

/// Cloneable handle to the singleton process budget.
#[derive(Clone, Debug)]
pub struct ProgramBudget {
    budget: RegistryBudget,
    total: ProgramTotals,
}

/// The singleton state: the installed budget (before it, `None`) and whether a
/// Server was built while nothing was installed. Both live behind one mutex, so
/// the installed-read-or-mark of [`ProgramBudget::for_new_server`] and the
/// install-or-refuse of [`ProgramBudget::install`] cannot interleave.
struct BudgetState {
    budget: Option<ProgramBudget>,
    unbudgeted_server: bool,
}

impl BudgetState {
    const UNINSTALLED: Self = Self {
        budget: None,
        unbudgeted_server: false,
    };

    fn lock() -> std::sync::MutexGuard<'static, Self> {
        PROGRAM_BUDGET
            .get_or_init(|| Mutex::new(Self::UNINSTALLED))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

static PROGRAM_BUDGET: OnceLock<Mutex<BudgetState>> = OnceLock::new();

/// Test-only seam for deterministic serialization of the singleton critical
/// sections: runs `f` while the singleton budget mutex is held, so a
/// concurrent [`ProgramBudget::install`] provably cannot complete until `f`
/// returns. The test then observes a mark before releasing the lock, pinning
/// the "mark wins" interleaving that the barrier-based race test cannot. No
/// global hook state is added: the guard never leaves this module.
#[cfg(test)]
pub(crate) mod budget_test_hooks {
    /// The locked singleton state; only the mark operation is exposed.
    pub(crate) struct LockedBudgetState {
        guard: std::sync::MutexGuard<'static, super::BudgetState>,
    }

    impl LockedBudgetState {
        /// Reproduces the mark half of [`ProgramBudget::for_new_server`] for a
        /// Server built while nothing was installed.
        pub(crate) fn mark_unbudgeted_server(&mut self) {
            assert!(
                super::ProgramBudget::for_new_server_locked(&mut self.guard).is_none(),
                "no budget is installed before the mark"
            );
        }
    }

    pub(crate) fn lock<R>(f: impl FnOnce(&mut LockedBudgetState) -> R) -> R {
        let guard = super::BudgetState::lock();
        f(&mut LockedBudgetState { guard })
    }

    /// `true` exactly when the singleton budget mutex can be locked right
    /// now: the test's installer thread reports `false` while the main
    /// thread holds the lock through [`lock`], proving the blockage without
    /// any timed wait. Poisoning is not occupancy: `BudgetState::lock`
    /// recovers from poison, so only a live holder reports `false`.
    pub(crate) fn try_lock_available() -> bool {
        let probe = super::PROGRAM_BUDGET
            .get_or_init(|| super::Mutex::new(super::BudgetState::UNINSTALLED))
            .try_lock();
        !matches!(probe, Err(std::sync::TryLockError::WouldBlock))
    }
}

impl ProgramBudget {
    /// The installed budget a new Server joins; under the same lock as
    /// [`ProgramBudget::install`], remembers that a Server was built without one.
    fn for_new_server() -> Option<Self> {
        let mut state = BudgetState::lock();
        Self::for_new_server_locked(&mut state)
    }

    /// The critical section of [`ProgramBudget::for_new_server`] on an
    /// already-held singleton state; the test hook runs this exact code.
    fn for_new_server_locked(state: &mut BudgetState) -> Option<Self> {
        if let Some(budget) = state.budget.as_ref() {
            return Some(budget.clone());
        }
        state.unbudgeted_server = true;
        None
    }

    /// The installed budget a new Server that requires a budget joins, under
    /// the same lock as [`ProgramBudget::install`] but WITHOUT the
    /// unbudgeted mark: a refused build (e.g. a slowdown with no budget)
    /// must not poison a later [`ProgramBudget::install`]. This snapshots the
    /// installed budget under the same mutex as install; `None` is treated as
    /// a refusal at that read's linearization point without marking
    /// `unbudgeted_server`, so a later install is not retroactively joined.
    fn installed_budget() -> Option<Self> {
        let state = BudgetState::lock();
        state.budget.clone()
    }

    #[cfg(test)]
    pub(crate) fn isolated(total: Option<NonZeroU32>) -> Result<Self, BudgetError> {
        let totals = ProgramTotals { streams: total };
        let budget = RegistryBudget::new(total.map(NonZeroU32::get)).map_err(BudgetError::from)?;
        Ok(Self {
            budget,
            total: totals,
        })
    }

    /// Installs the budget once; identical totals share the installed budget. Install before
    /// the first Server is built: a Server built earlier is outside the budget, so that fails.
    pub fn install(totals: ProgramTotals) -> Result<Self, BudgetError> {
        let mut state = BudgetState::lock();
        if let Some(existing) = state.budget.as_ref() {
            return if existing.total == totals {
                Ok(existing.clone())
            } else {
                Err(BudgetError::ConflictingTotals)
            };
        }
        if state.unbudgeted_server {
            return Err(BudgetError::ServerBuiltBeforeInstall);
        }
        let budget =
            RegistryBudget::new(totals.streams.map(NonZeroU32::get)).map_err(BudgetError::from)?;
        let handle = Self {
            budget,
            total: totals,
        };
        state.budget = Some(handle.clone());
        Ok(handle)
    }

    /// Test-only oracle: the current charge count of one registered key's
    /// account, exactly as the budget registry reports it. Used by the
    /// dispatch fixtures to observe real charges through the SAME
    /// [`ProgramBudget`] handle a real Server fixture registers with.
    #[cfg(test)]
    pub(crate) fn charges(&self, key: [u8; 32]) -> Option<u32> {
        self.budget.charges(key)
    }
}

/// Registered process budget binding for one Server identity. Opaque: the
/// fields are private and the value only moves into a role or a start call.
#[derive(Clone)]
pub struct ServerBudget {
    budget: RegistryBudget,
    key: PeerKey,
    registration: Registration,
    /// Optional slowdown policy applied by every gate this budget builds.
    slow: Option<(NonZeroU32, NonZeroU64)>,
}

impl fmt::Debug for ServerBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerBudget").finish_non_exhaustive()
    }
}

impl ServerBudget {
    pub(crate) fn register(
        budget: &ProgramBudget,
        key: &PeerKey,
        weight: u32,
    ) -> Result<Option<Self>, BudgetError> {
        if weight == 0 {
            return Err(BudgetError::ZeroWeight);
        }
        if budget.total.streams.is_none() {
            return Ok(None);
        }
        let registration = budget
            .budget
            .register(*key.as_bytes(), weight)
            .map_err(BudgetError::from)?;
        Ok(Some(Self {
            budget: budget.budget.clone(),
            key: *key,
            registration,
            slow: None,
        }))
    }

    /// Attaches the optional slowdown policy (soft unpaced share, paced-band
    /// byte rate) to this registration; [`ServerBudget::gate`] applies it to
    /// every gate it builds, so the SDK builder and the ktav configuration
    /// produce equal gate policies.
    pub(crate) fn with_slow_policy(
        mut self,
        soft_streams: NonZeroU32,
        slow_bytes_per_second: NonZeroU64,
    ) -> Self {
        self.slow = Some((soft_streams, slow_bytes_per_second));
        self
    }

    pub(crate) fn gate(&self) -> StreamGate {
        let gate = StreamGate::new(self.budget.clone(), &self.key);
        match self.slow {
            Some((soft, rate)) => gate.with_slow_policy(soft.get(), rate),
            None => gate,
        }
    }

    /// The identity this registration was made for; the role compares it
    /// against its own identity before installing the budget.
    pub(crate) fn identity_key(&self) -> PeerKey {
        self.key
    }

    /// Activates the registered identity for serving and returns the opaque
    /// RAII guard holding the activation. Dropping the guard deactivates the
    /// account (giving back its activation refcount), exactly like the
    /// composed role's lifecycle. Activate once for a whole serving
    /// lifetime; per-session serving goes through [`ServerBudget::serve_target`].
    pub fn activate(&self) -> Result<ServerActivation, BudgetError> {
        self.activate_for_role().map(|activation| ServerActivation {
            _activation: activation,
        })
    }

    /// Role-internal activation returning the raw network guard, so the
    /// composed role can hold [`Activation`] directly.
    pub(crate) fn activate_for_role(&self) -> Result<Activation, BudgetError> {
        self.registration.activate().map_err(BudgetError::from)
    }

    /// Serves one already-accepted session to the fixed loopback `target`
    /// under this budget's stream gate: the same admission seam the composed
    /// role uses. The caller keeps the guard from [`ServerBudget::activate`]
    /// alive for the whole serving lifetime.
    pub async fn serve_target(
        &self,
        session: &mut Session,
        target: SocketAddr,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<ServeReport, ForwardError> {
        session.serve_gated(self.gate(), target, stop).await
    }
}

/// Opaque RAII activation of one registered identity's budget account,
/// created by [`ServerBudget::activate`]. Dropping the guard deactivates the
/// account; the underlying activation details stay private.
pub struct ServerActivation {
    _activation: Activation,
}

impl fmt::Debug for ServerActivation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerActivation").finish_non_exhaustive()
    }
}

/// The single attachment point for the process budget of a configuration-
/// loaded Server. Reconciles the file's explicit `program_streams` with the
/// installed program budget, refuses `program_threads`, and registers the
/// identity under the configured `weight`. Used by [`Server::from_config`]
/// (and therefore every `from_config_file*`) and exposed publicly by
/// [`crate::startup::attach_server_budget`].
///
/// - An explicit `program_streams` installs its total via
///   [`ProgramBudget::install`]: an equal total shares the installed handle,
///   a conflicting one fails with [`BudgetError::ConflictingProgramStreams`].
/// - An omitted `program_streams` inherits the currently installed budget;
///   with neither an install nor a declaration the Server stays uncapped.
/// - A configured `program_threads` is refused with
///   [`BudgetError::ProgramThreadsRefused`] before anything is installed.
/// - A configured `soft_streams`/`slow_bytes_per_second` pair rides on the
///   registration (`ServerBudget::with_slow_policy`); without an account it
///   fails with [`BudgetError::SlowPolicyNeedsBudget`] instead of serving
///   unpaced.
pub(crate) fn attach_config_budget(
    config: &ServerConfig,
    identity: &Identity,
) -> Result<Option<ServerBudget>, SdkError> {
    if config.program_threads().is_some() {
        return Err(SdkError::Budget(BudgetError::ProgramThreadsRefused));
    }
    let slow = match (config.soft_streams(), config.slow_bytes_per_second()) {
        (Some(soft), Some(rate)) => Some((soft, rate)),
        (None, None) => None,
        // Unreachable through the parser, which refuses a lone field.
        _ => return Err(SdkError::Budget(BudgetError::SlowPolicyNeedsBudget)),
    };
    let budget = match config.program_streams() {
        Some(streams) => ProgramBudget::install(ProgramTotals::new(Some(streams)))
            .map_err(|error| match error {
                BudgetError::ConflictingTotals => BudgetError::ConflictingProgramStreams,
                error => error,
            })
            .map(Some)
            .map_err(SdkError::Budget)?,
        // No declaration: inherit the installed budget, if any. A configured
        // slowdown needs a budget, so its refusal must stay side-effect-free:
        // read the installed budget without the unbudgeted mark.
        None if slow.is_some() => ProgramBudget::installed_budget(),
        // No declaration: inherit the installed budget, if any.
        None => ProgramBudget::for_new_server(),
    };
    match budget {
        Some(budget) => {
            let weight = config.weight().get();
            let registered = ServerBudget::register(&budget, &PeerKey::of(identity), weight)
                .map_err(SdkError::Budget)?;
            match (registered, slow) {
                (Some(registered), None) => Ok(Some(registered)),
                (Some(registered), Some((soft, rate))) => {
                    Ok(Some(registered.with_slow_policy(soft, rate)))
                }
                // No account exists, so a configured slowdown would serve
                // unpaced; refuse naming the field instead.
                (None, Some(_)) => Err(SdkError::Budget(BudgetError::SlowPolicyNeedsBudget)),
                (None, None) => Ok(None),
            }
        }
        None => {
            if slow.is_some() {
                return Err(SdkError::Budget(BudgetError::SlowPolicyNeedsBudget));
            }
            Ok(None)
        }
    }
}

/// Applies the SDK builder's optional slowdown (`ServerBuilder::slow`) to
/// the builder's budget registration. A slowdown without a registration is
/// refused before anything runs, naming the field. The ktav configuration
/// path applies the same policy through `attach_config_budget`, so both
/// sources produce equivalent gate policies.
pub(crate) fn attach_builder_slow(
    budget: Option<ServerBudget>,
    slow: Option<(NonZeroU32, NonZeroU64)>,
) -> Result<Option<ServerBudget>, SdkError> {
    match (budget, slow) {
        (Some(budget), None) => Ok(Some(budget)),
        (Some(budget), Some((soft, rate))) => Ok(Some(budget.with_slow_policy(soft, rate))),
        (None, None) => Ok(None),
        (None, Some(_)) => Err(SdkError::Budget(BudgetError::SlowPolicyNeedsBudget)),
    }
}

use crate::config::{ConfigError, ServerConfig};
use crate::identity::{Identity, IdentityError};
use crate::network::{NetworkError, ServiceStream};
use crate::path::PathKind;
use crate::startup::StartupError;

/// Which payload path opened one stream, reported by
/// [`RunningClient::connect_with_path`]. More paths may be added in future
/// versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamPath {
    /// The direct native QUIC path.
    Native,
    /// The key-derived Yggdrasil standby path.
    YggdrasilStandby,
    /// A generic backup bearer that is not the Yggdrasil standby; no carrier
    /// materializes one yet.
    GenericBackup,
}

impl StreamPath {
    /// The established operator text of the path.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::YggdrasilStandby => "ygg-standby",
            Self::GenericBackup => "backup",
        }
    }

    const fn from_kind(kind: PathKind) -> Self {
        match kind {
            PathKind::Native => Self::Native,
            // The Yggdrasil standby keeps its historical label.
            PathKind::Yggdrasil => Self::YggdrasilStandby,
            // Future backups are labeled honestly as generic, never as Ygg.
            PathKind::Backup(_) => Self::GenericBackup,
        }
    }
}

impl fmt::Display for StreamPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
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

/// Everything the facade can fail with. Messages name stages and fields and never
/// carry key material or peer text.
#[derive(Debug)]
pub enum SdkError {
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
    /// A local socket operation failed.
    Io(std::io::Error),
    /// The builder was misused; the text names what is missing.
    Setup(&'static str),
    /// The Server or Client has already ended.
    Closed,
    /// The role thread panicked after reporting `Ok(())` as its outcome.
    RolePanicked,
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
    IdentityError => Identity,
    AllowListError => AllowList,
    StartupError => Startup,
    NetworkError => Network,
    ForwardError => Forward,
    std::io::Error => Io,
}

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(f, "configuration: {error}"),
            Self::Identity(error) => write!(f, "identity: {error}"),
            Self::AllowList(error) => write!(f, "{error}"),
            Self::Startup(error) => write!(f, "startup: {error}"),
            Self::Budget(error) => write!(f, "budget: {error}"),
            Self::Network(error) => write!(f, "network: {error}"),
            Self::Forward(error) => write!(f, "stream: {error}"),
            Self::Io(error) => write!(f, "local I/O: {}", error.kind()),
            Self::Setup(message) => f.write_str(message),
            Self::Closed => f.write_str("the Server or Client has ended"),
            Self::RolePanicked => f.write_str("role thread panicked after reporting Ok(())"),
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
            Self::Network(error) => Some(error),
            Self::Forward(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Setup(_) | Self::Closed | Self::RolePanicked => None,
        }
    }
}
