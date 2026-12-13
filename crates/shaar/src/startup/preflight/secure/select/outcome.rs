//! Redacted bounded outcome of one selection.
//!
//! `Debug` and `Display` never contain a queried name, key, or upstream text;
//! the success variant prints only its shape and carries a bare IPv4 address
//! plus a TTL, no input or upstream echo.

use std::fmt;
use std::net::Ipv4Addr;

/// One verified address and its agreed lifetime in seconds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::startup::preflight) struct VerifiedAddress {
    /// The address both independent witnesses agreed on.
    pub(in crate::startup::preflight) address: Ipv4Addr,
    /// The smaller of the agreeing answers' TTLs, capped by the cache bound.
    pub(in crate::startup::preflight) ttl_secs: u32,
}

impl fmt::Debug for VerifiedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedAddress { .. }")
    }
}

/// Bounded cause for serving a stale agreed address.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::startup::preflight) enum StaleCause {
    /// The refresh batch deadline elapsed.
    Deadline,
    /// Refresh attempts ran without an independent agreement.
    NoQuorum,
    /// No refresh endpoint was eligible.
    NoEligibleOperators,
}

impl fmt::Debug for StaleCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            StaleCause::Deadline => "Deadline",
            StaleCause::NoQuorum => "NoQuorum",
            StaleCause::NoEligibleOperators => "NoEligibleOperators",
        };
        f.write_str(text)
    }
}

/// The bounded selection result of one resolve.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::startup::preflight) enum Outcome {
    /// Two independent witnesses agreed on one address.
    Verified(VerifiedAddress),
    /// Every configured endpoint is ineligible or cooling down.
    NoEligibleOperators,
    /// The clipped absolute batch deadline elapsed first.
    Deadline,
    /// Attempts ran but no independent pair agreed.
    NoQuorum,
    /// The process-wide flight or subscription bound rejected this resolve.
    Overloaded,
    /// The shared selector state is closed.
    Closed,
    /// The requested name did not pass bounded ASCII validation.
    InvalidName,
    /// A stale agreed address was served after a bounded refresh failure.
    StaleIfError {
        /// The prior agreed address.
        address: Ipv4Addr,
        /// Whole seconds since the original live agreement.
        age_secs: u64,
        /// The bounded refresh failure that permitted stale service.
        cause: StaleCause,
    },
    /// PRIVATE drive-to-gate carrier for a pending stale fallback: the gate
    /// computes the age under the selector shared lock and either publishes
    /// the final `StaleIfError` (within `MAX_STALE_MS`, exactly 30 days
    /// allowed) or the original refresh failure. Never handed to a caller.
    PendingStale {
        /// The prior agreed address.
        address: Ipv4Addr,
        /// The ORIGINAL (signed) agreement coordinate the age is measured
        /// from; an imported entry can sit before the engine clock's zero,
        /// so this is never clamped to a `u64`.
        agreed_at_ms: i128,
        /// The bounded refresh failure that would permit stale service.
        cause: StaleCause,
    },
}

impl Outcome {
    /// Build the bounded stale-if-error result without exposing its fields.
    pub(super) fn stale_if_error(address: Ipv4Addr, age_secs: u64, cause: StaleCause) -> Self {
        Self::StaleIfError {
            address,
            age_secs,
            cause,
        }
    }

    /// Degrade a pending stale candidate to its original refresh failure;
    /// every other outcome passes through unchanged. Used when the candidate
    /// cannot be served (cutoff exceeded, snapshot replaced, selector gone).
    pub(super) fn without_pending_stale(self) -> Self {
        match self {
            Self::PendingStale { cause, .. } => match cause {
                StaleCause::Deadline => Self::Deadline,
                StaleCause::NoQuorum => Self::NoQuorum,
                StaleCause::NoEligibleOperators => Self::NoEligibleOperators,
            },
            other => other,
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Outcome::Verified(_) => "verified address",
            Outcome::NoEligibleOperators => "no eligible operators",
            Outcome::Deadline => "selection deadline elapsed",
            Outcome::NoQuorum => "no independent agreement",
            Outcome::Overloaded => "selection bound exceeded",
            Outcome::Closed => "selector closed",
            Outcome::InvalidName => "invalid name",
            Outcome::StaleIfError { .. } => "stale address after refresh failure",
            Outcome::PendingStale { .. } => "pending stale refresh failure",
        };
        f.write_str(text)
    }
}

impl fmt::Debug for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Outcome::Verified(_) => "Verified(..)",
            Outcome::NoEligibleOperators => "NoEligibleOperators",
            Outcome::Deadline => "Deadline",
            Outcome::NoQuorum => "NoQuorum",
            Outcome::Overloaded => "Overloaded",
            Outcome::Closed => "Closed",
            Outcome::InvalidName => "InvalidName",
            Outcome::StaleIfError { cause, .. } => {
                return write!(f, "StaleIfError {{ cause: {cause:?}, .. }}");
            }
            Outcome::PendingStale { cause, .. } => {
                return write!(f, "PendingStale {{ cause: {cause:?}, .. }}");
            }
        };
        f.write_str(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_address_and_invalid_name_debug_are_redacted() {
        let verified = VerifiedAddress {
            address: Ipv4Addr::new(192, 0, 2, 42),
            ttl_secs: 30,
        };
        assert_eq!(format!("{verified:?}"), "VerifiedAddress { .. }");
        assert_eq!(format!("{:?}", Outcome::Verified(verified)), "Verified(..)");
        assert_eq!(Outcome::Verified(verified).to_string(), "verified address");
        assert_eq!(format!("{:?}", Outcome::InvalidName), "InvalidName");
        assert_eq!(Outcome::InvalidName.to_string(), "invalid name");
        assert_eq!(format!("{:?}", Outcome::Overloaded), "Overloaded");
        assert_eq!(Outcome::Overloaded.to_string(), "selection bound exceeded");
        assert!(!format!("{verified:?}").contains("192.0.2.42"));
    }
}
