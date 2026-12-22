//! Several addresses in one program: the process-wide lease that keeps one live Server per
//! key, and the [`AddressRegistry`] an application can hold its Servers in.

pub(in crate::startup::facade) mod lease;
mod registry;

pub use registry::{AddressId, AddressInfo, AddressRegistry, DEFAULT_LIVE_LIMIT, HARD_LIVE_LIMIT};

use std::fmt;

/// Why the SDK refused a Server address operation. No message names a key.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressError {
    /// Another live Server in this process already holds this key. Other processes,
    /// other devices with the same seed and crate-internal roles are not covered.
    KeyInUse,
    /// The registry holds a live address under this id.
    IdInUse,
    /// The registry holds no address under this id.
    UnknownId,
    /// The registry already holds its limit of live addresses.
    LiveLimit {
        /// The limit in force.
        limit: u32,
    },
    /// A live limit outside `1..=HARD_LIVE_LIMIT`.
    InvalidLimit {
        /// The refused limit.
        limit: u32,
    },
    /// The address was stopped while it was starting.
    Stopped,
    /// The registry was shut down and starts nothing anymore.
    RegistryClosed,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyInUse => f.write_str("another live Server in this process holds this key"),
            Self::IdInUse => f.write_str("a live address has this id"),
            Self::UnknownId => f.write_str("no address has this id"),
            Self::LiveLimit { limit } => {
                write!(f, "the limit of {limit} live addresses is reached")
            }
            Self::InvalidLimit { limit } => {
                write!(
                    f,
                    "a limit of {limit} live addresses is not in 1..={HARD_LIVE_LIMIT}"
                )
            }
            Self::Stopped => f.write_str("the address was stopped while it was starting"),
            Self::RegistryClosed => f.write_str("the address registry is shut down"),
        }
    }
}

impl std::error::Error for AddressError {}
