//! Redacted bounded outcome of one selection.
//!
//! `Debug` and `Display` never contain a queried name, key, or upstream text;
//! the success variant prints only its shape and carries a bare IPv4 address
//! plus a TTL, no input or upstream echo.

use std::fmt;
use std::net::Ipv4Addr;

/// One verified address and its agreed lifetime in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct VerifiedAddress {
    /// The address both independent witnesses agreed on.
    pub(super) address: Ipv4Addr,
    /// The smaller of the agreeing answers' TTLs, capped by the cache bound.
    pub(super) ttl_secs: u32,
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
    /// The shared selector state is closed.
    Closed,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Outcome::Verified(_) => "verified address",
            Outcome::NoEligibleOperators => "no eligible operators",
            Outcome::Deadline => "selection deadline elapsed",
            Outcome::NoQuorum => "no independent agreement",
            Outcome::Closed => "selector closed",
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
            Outcome::Closed => "Closed",
        };
        f.write_str(text)
    }
}
