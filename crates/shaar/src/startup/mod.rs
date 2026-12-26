//! Crate-private composed-startup preflight and retained Yggdrasil start.
//!
//! Pure validation performed before any network I/O or binding. The
//! composed startup requires the shared [`crate::config::NetworkSettings`]
//! object: no silent direct-only fallback is applied. The preflight
//! validates the raw application-peer count against the signaling bound
//! and checks identity-role conflicts against exact known public
//! identifiers. The retained same-identity Yggdrasil start (dial-out only,
//! zeroizing staging, joined cleanup) complements the preflight.

pub mod facade;
pub(crate) mod preflight;
pub(crate) mod resources;
mod role;
pub(crate) mod ygg_start;

pub(crate) use facade::layout_for_total as serving_thread_layout;
pub(crate) use facade::{BudgetError, ServerBudget};

/// With a total, command-line Server serving (direct or composed) runs on a
/// dedicated multi-thread runtime while this entry blocks the caller's bootstrap
/// runtime. Without one, `serve` runs on the caller's runtime.
pub async fn run_with_thread_total<F, Fut>(total: Option<u32>, serve: F) -> Result<(), String>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let Some(total) = total else {
        return serve().await;
    };
    let (workers, blocking) = serving_thread_layout(total)
        .ok_or_else(|| "field `program_threads` is out of range".to_owned())?;
    let thread = std::thread::Builder::new()
        .name("shaar-server-serving".to_owned())
        .spawn(move || {
            match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .max_blocking_threads(blocking)
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(serve()),
                Err(_) => Err("could not build serving runtime".to_owned()),
            }
        })
        .map_err(|_| "could not start serving thread".to_owned())?;
    thread
        .join()
        .map_err(|_| "serving thread panicked".to_owned())?
}

pub use preflight::BootstrapDnsFailure;
pub use preflight::MAX_STARTUP_APP_PEERS;
pub use preflight::resolve::BootstrapSystemFailure;
#[cfg(test)]
pub(crate) use preflight::{preflight_client, preflight_server};
#[cfg(test)]
pub(crate) use resources::SharedResourcesStart;
#[cfg(test)]
pub(crate) use resources::YggPhase;
pub(crate) use role::OpenReply;
pub use role::{ClientRole, RoleOptions, ServerRole, StreamHandler};
#[cfg(test)]
pub(crate) use ygg_start::{RetainedYggStart, SameIdentityYgg, start_ygg_same_identity};

#[cfg(test)]
mod tests;

use crate::config::{Fallback, ServerConfig};
use crate::identity::Identity;
use crate::startup::facade::{SdkError, attach_config_budget};

/// Explicit direct-only notice: names the configured fallback as inactive
/// instead of rejecting it — no silent direct-only fallback.
pub fn direct_only_notice(fallback: Fallback) -> String {
    let fallback = match fallback {
        Fallback::Standby => "standby",
        Fallback::Signal => "signal",
    };
    format!(
        "no composed network settings; running direct-only; configured fallback {fallback} is not active"
    )
}

/// Attaches the process budget of one Server from a validated configuration
/// and its loaded identity. This is the public hook for the composed
/// `shaar-server` binary: it uses the shared transaction; `ServerRole::new`
/// attaches on its own.
///
/// The file's explicit `program_streams` is reconciled with the installed
/// program budget: an equal total shares the installed handle, a conflicting
/// one fails naming the field. An omitted value inherits the currently
/// installed budget; with neither install nor declaration the Server stays
/// uncapped. A configured `program_threads` is accepted through the SDK
/// attachment path. The identity is registered under the configured
/// `weight`; a duplicate registration with a conflicting weight fails naming
/// the field. The registration is performed once: the caller must not attach
/// the same identity again.
///
/// Returns the opaque budget registration for the role; it is `None` when
/// the Server is uncapped. Pass it to [`ServerRole::with_stream_budget`].
///
/// [`ServerRole::new`] attaches through the same helper on its own; callers
/// that construct the role directly must therefore NOT attach first (the
/// registration would conflict). Callers that attach before building a role
/// (the SDK facade builder) pass the result into the crate-private
/// `new_with_attached_budget`, so the identity registers exactly once; a
/// caller that serves without a role (the composed CLI's direct path) uses
/// this hook alone.
pub fn attach_server_budget(
    config: &ServerConfig,
    identity: &Identity,
) -> Result<Option<ServerBudget>, SdkError> {
    attach_config_budget(config, identity)
}

// Redacted composed-startup errors. Names roles, fields and stages only;
// never key material and never upstream I/O text (it can echo peer URIs).

use std::fmt;

use shaar_ygg::YggError;

/// Failures of composed startup preflight, the retained Yggdrasil start and
/// the composed role loops.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StartupError {
    /// Composed startup was given a legacy config without the shared
    /// network object. No silent direct-only fallback is applied.
    NetworkRequired,
    /// The Server has neither a fixed forward target nor a stream handler.
    ServiceRequired,
    /// Raw application-peer input length exceeds the composed bound.
    /// Duplicates are counted; never deduplicated or truncated to evade it.
    TooManyAppPeers { count: usize },
    /// Names only the conflicting role (`"relay"`, `"application"` or
    /// `"service"` — the configured service identity cannot be the local
    /// identity or pinned infrastructure), never key bytes.
    IdentityConflict { role: &'static str },
    /// Adapter startup failure, carried only as the Sha'ar-owned redacted
    /// [`YggStartFailure`] value; the adapter's own error type is never exposed.
    Ygg(YggStartFailure),
    /// Native endpoint/signaling bind failure. Names the stage only;
    /// upstream bind text is withheld (it can echo addresses).
    NativeBind,
    /// Mainline DHT runtime start failure. Names the stage only.
    MainlineStart,
    /// Yggdrasil payload endpoint or allowlist construction failure.
    /// Names the stage only.
    YggPayload,
    /// A retained shutdown stage reported an error. The stage is named;
    /// upstream text is withheld.
    Close { stage: &'static str },
    /// Local TCP listener bind failed. Upstream bind text is withheld (it
    /// can echo addresses).
    Listener,
    /// The path policy configuration was rejected by validation. Names no
    /// parameter values.
    InvalidPolicy,
    /// No usable path remained within the attempt budget.
    Exhausted,
    /// The Server denied this key: nothing more is dialed.
    AccessDenied,
    /// The pinned-relay destination reservation could not be established at
    /// startup. Names the stage only; never relay addresses or upstream text.
    RelayReserve,
    /// The address key file could not be read or is not a valid key. Names the stage only;
    /// never the path text or key material.
    AddressKey,
    /// No `network.mainline.bootstrap` entry is usable: every host name failed to
    /// resolve within the deadline and no numeric entry is configured. Names the
    /// field only; host names and resolver text are withheld.
    BootstrapUnresolved,
    /// Verified bootstrap DNS resolution failed with no usable endpoint left.
    /// Carries only the redacted [`BootstrapDnsFailure`] class: no host name,
    /// address, or upstream text.
    BootstrapDns(BootstrapDnsFailure),
    /// `Auto` bootstrap DNS failed in BOTH stages with no usable endpoint
    /// left: the encrypted stage and the system last resort each name only
    /// their redacted class — no host name, address, or upstream text.
    BootstrapDnsLastResort {
        verified: BootstrapDnsFailure,
        system: BootstrapSystemFailure,
    },
    /// The configuration's program budget fields could not be attached:
    /// a typed [`BudgetError`] (a conflicting or invalid `program_threads`
    /// value, a `program_streams` conflict, a registration or activation
    /// failure). Carries the redacted budget error only.
    Budget(BudgetError),
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServiceRequired => f.write_str("server requires a target or handler"),
            Self::NetworkRequired => write!(
                f,
                "composed startup requires the shared network settings; direct-only fallback is not applied"
            ),
            Self::TooManyAppPeers { count } => write!(
                f,
                "raw application-peer entries: {count} exceeds the composed startup bound of {}",
                crate::startup::MAX_STARTUP_APP_PEERS
            ),
            Self::IdentityConflict { role } => write!(
                f,
                "identity role conflict: {role} identity collides with a distinct required role"
            ),
            Self::Ygg(failure) => write!(f, "Yggdrasil start failed: {failure}"),
            Self::NativeBind => write!(f, "native endpoint/signaling bind failed"),
            Self::MainlineStart => write!(f, "Mainline discovery runtime start failed"),
            Self::YggPayload => write!(f, "Yggdrasil payload endpoint construction failed"),
            Self::Close { stage } => write!(f, "shutdown failed at the {stage} stage"),
            Self::Listener => write!(f, "local listener bind failed"),
            Self::InvalidPolicy => write!(f, "path policy configuration rejected"),
            Self::Exhausted => write!(f, "no usable path remained within the attempt budget"),
            Self::AccessDenied => write!(f, "the Server denied this key"),
            Self::RelayReserve => write!(f, "relay reservation failed at startup"),
            Self::AddressKey => write!(f, "address key file could not be loaded"),
            Self::BootstrapUnresolved => write!(
                f,
                "no bootstrap host of `network.mainline.bootstrap` could be resolved"
            ),
            Self::BootstrapDns(class) => write!(f, "{class}"),
            Self::BootstrapDnsLastResort { verified, system } => {
                write!(f, "{verified}; {system}")
            }
            Self::Budget(error) => write!(f, "program budget: {error}"),
        }
    }
}

/// Sha'ar-owned, redacted Yggdrasil start failure. It never carries the
/// adapter's error value: upstream I/O text is withheld, fields and stages
/// only. Rendering matches the historical redacted texts exactly.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum YggStartFailure {
    /// The transport was closed.
    Closed,
    /// A setting is invalid; only the field is named, never its value.
    InvalidConfig { field: &'static str },
    /// Another live transport already uses this key.
    KeyInUse,
    /// Starting failed at the named stage; upstream text is withheld.
    Start { stage: &'static str },
    /// A core I/O failure; details are withheld.
    Io,
    /// Any other adapter failure; details are withheld.
    Other,
}

impl fmt::Display for YggStartFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("transport closed"),
            Self::InvalidConfig { field } => write!(f, "invalid configuration: {field}"),
            Self::KeyInUse => f.write_str("key already in use by a live transport"),
            Self::Start { stage } => write!(f, "start failed at {stage}"),
            Self::Io => f.write_str("core I/O error (details withheld)"),
            Self::Other => f.write_str("Yggdrasil start failed"),
        }
    }
}

impl fmt::Debug for YggStartFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted, identical to Display: no upstream text.
        fmt::Display::fmt(self, f)
    }
}

impl StartupError {
    /// The adapter's failure is reduced to the owned redacted value at the
    /// boundary; the adapter error type is never stored in a [`StartupError`]
    /// and never crosses a public trait impl. This mapper is crate-private.
    pub(crate) fn from_ygg(error: YggError) -> Self {
        Self::Ygg(match error {
            YggError::Closed => YggStartFailure::Closed,
            YggError::InvalidConfig { field } => YggStartFailure::InvalidConfig { field },
            YggError::KeyInUse => YggStartFailure::KeyInUse,
            YggError::Start { stage } => YggStartFailure::Start { stage },
            YggError::Io(_) => YggStartFailure::Io,
            _ => YggStartFailure::Other,
        })
    }
}

impl fmt::Debug for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted, identical to Display: no key material, no upstream text.
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for StartupError {}
