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
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::network::{Activation, Registration, RegistryBudget, RegistryBudgetError, StreamGate};

pub use crate::identity::{KeyError, PeerKey};
pub use crate::network::observe::LogSink;
#[cfg(test)]
pub(crate) use client::tracked_open;
pub use client::{Client, ClientBuilder, RunningClient};
#[doc(hidden)]
pub use peers::{AllowAction, allowlist_command};
pub use peers::{AllowList, AllowListError};
pub use server::{Handler, RunningServer, Server, ServerBuilder, Service};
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
    /// Registered weights exceed the representable sum.
    WeightSumOverflow,
    /// The registry rejected registration or activation.
    Registry,
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ConflictingTotals => "program budget totals conflict with installed totals",
            Self::ServerBuiltBeforeInstall => {
                "a Server was built before the program budget was installed"
            }
            Self::ZeroWeight => "budget weight must be nonzero",
            Self::WeightSumOverflow => "budget weight sum overflows",
            Self::Registry => "program budget operation failed",
        })
    }
}

impl std::error::Error for BudgetError {}

impl From<RegistryBudgetError> for BudgetError {
    fn from(error: RegistryBudgetError) -> Self {
        match error {
            RegistryBudgetError::ZeroWeight => Self::ZeroWeight,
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

static PROGRAM_BUDGET: OnceLock<Mutex<Option<ProgramBudget>>> = OnceLock::new();
/// Set when a Server was built while no budget was installed: a later `install` would not reach it.
static UNBUDGETED_SERVER: AtomicBool = AtomicBool::new(false);

impl ProgramBudget {
    /// The installed budget a new Server joins. A Server built while none is installed is
    /// remembered under the same lock `install` takes, so the two outcomes cannot interleave.
    fn for_new_server() -> Option<Self> {
        let state = PROGRAM_BUDGET.get_or_init(|| Mutex::new(None));
        let guard = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let installed = guard.clone();
        if installed.is_none() {
            UNBUDGETED_SERVER.store(true, Ordering::Relaxed);
        }
        drop(guard);
        installed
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
        let mut installed = PROGRAM_BUDGET
            .get_or_init(|| Mutex::new(None))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = installed.as_ref() {
            return if existing.total == totals {
                Ok(existing.clone())
            } else {
                Err(BudgetError::ConflictingTotals)
            };
        }
        if UNBUDGETED_SERVER.load(Ordering::Relaxed) {
            return Err(BudgetError::ServerBuiltBeforeInstall);
        }
        let budget =
            RegistryBudget::new(totals.streams.map(NonZeroU32::get)).map_err(BudgetError::from)?;
        let handle = Self {
            budget,
            total: totals,
        };
        *installed = Some(handle.clone());
        Ok(handle)
    }
}

/// Registered process budget binding for one Server identity.
#[derive(Clone)]
pub(crate) struct ServerBudget {
    budget: RegistryBudget,
    key: PeerKey,
    registration: Registration,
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
        }))
    }

    pub(crate) fn gate(&self) -> StreamGate {
        StreamGate::new(self.budget.clone(), &self.key)
    }

    pub(crate) fn activate(&self) -> Result<Activation, BudgetError> {
        self.registration.activate().map_err(BudgetError::from)
    }
}

use crate::config::ConfigError;
use crate::identity::IdentityError;
use crate::network::{ForwardError, NetworkError, ServiceStream};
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
            Self::Setup(_) | Self::Closed => None,
        }
    }
}
