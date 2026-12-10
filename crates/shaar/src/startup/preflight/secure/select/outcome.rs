//! Redacted bounded outcome of one selection.
//!
//! `Debug` and `Display` never contain a queried name, key, or upstream text;
//! the success variant prints only its shape and carries a bare IPv4 address
//! plus a TTL, no input or upstream echo.

use std::fmt;
use std::net::Ipv4Addr;

/// One verified address and its agreed lifetime in seconds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct VerifiedAddress {
    /// The address both independent witnesses agreed on.
    pub(super) address: Ipv4Addr,
    /// The smaller of the agreeing answers' TTLs, capped by the cache bound.
    pub(super) ttl_secs: u32,
}

impl fmt::Debug for VerifiedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedAddress { .. }")
    }
}

/// The bounded selection result of one resolve.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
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
