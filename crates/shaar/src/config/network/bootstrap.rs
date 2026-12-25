//! Mainline bootstrap entries: numeric IPv4 endpoints or DNS host names.
//!
//! Host names are checked syntactically here and resolved once by the
//! composed startup (`startup::resolve`); configuration loading stays free
//! of network I/O.

use std::net::SocketAddrV4;
use std::str::FromStr;

use super::super::error::{ConfigError, ValidationKind};
use crate::config::address_scope::is_unicast_ipv4;

/// How the composed startup resolves bootstrap host names. `Auto` (the
/// default) resolves through the embedded encrypted-resolver catalog and,
/// for every name without a verified agreement, alone retries once through
/// the system resolver; `Verified` resolves through the catalog only and
/// never falls back; `System` is the only mode that calls the system
/// resolver exclusively.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapDns {
    /// Encrypted catalog resolution (two independent witnesses agree).
    Verified,
    /// Plain system resolver lookup.
    System,
    /// Encrypted catalog first; every name without a verified agreement is
    /// retried alone through the system resolver (the last resort). An
    /// agreed answer is never replaced and never retried.
    Auto,
}

/// Why one bootstrap name was downgraded to the system last resort. The
/// reason is a fixed class only: never a host name, address, or upstream
/// text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapDnsDowngradeReason {
    /// The encrypted stage ran but no independent pair agreed.
    NoAgreement,
    /// The encrypted stage's shared deadline elapsed first.
    Deadline,
    /// No usable encrypted resolver existed at all (ineligible operators or
    /// a rejected catalog), so nothing could be verified.
    NoResolver,
}

impl BootstrapDnsDowngradeReason {
    /// The redacted line spelling of the reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoAgreement => "no-agreement",
            Self::Deadline => "deadline",
            Self::NoResolver => "no-resolver",
        }
    }
}

/// The typed downgrade marker carried on the resolved [`NetworkSettings`]
/// (see the `bootstrap_dns_downgrades` accessor): ONE marker per downgraded
/// bootstrap name in `Auto` mode, in configuration order, at most the
/// bootstrap bound of four. `method` is always `System` — inspected
/// descriptors support only DoH and DoT, so there is no plain-catalog tier
/// and no other fallback. No host name, address, or upstream text is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrapDnsDowngrade {
    /// The resolver that produced the downgraded answers.
    pub method: BootstrapDns,
    /// Why the encrypted stage did not answer this name.
    pub reason: BootstrapDnsDowngradeReason,
    /// Whether the system stage actually ANSWERED this name. A system
    /// lookup that failed did not answer and is never represented by the
    /// `method=system` telemetry as an answer.
    pub answered: bool,
}

/// What the composed start gave up or replaced, for the operator lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BootstrapStartNote {
    /// A name was dropped while its encrypted lookup was still running.
    EncryptedGivenUp,
    /// A name was dropped while its system lookup was still running.
    SystemGivenUp,
    /// No name resolved: this many stored warm nodes start the DHT.
    WarmNodes(usize),
}

/// Parses the `network.bootstrap_dns` spelling; the rejected text is never
/// echoed.
pub(crate) fn parse_bootstrap_dns(
    field: &'static str,
    text: &str,
) -> Result<BootstrapDns, ConfigError> {
    match text {
        "verified" => Ok(BootstrapDns::Verified),
        "system" => Ok(BootstrapDns::System),
        "auto" => Ok(BootstrapDns::Auto),
        _ => Err(ConfigError::validation(field, ValidationKind::InvalidEnum)),
    }
}

/// RFC 1035 bounds on a whole name and on one label.
const MAX_NAME: usize = 253;
const MAX_LABEL: usize = 63;

/// One bootstrap host name with its port, resolved at composed startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapHost {
    name: String,
    port: u16,
}

impl BootstrapHost {
    /// The DNS name as written in the configuration.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The nonzero UDP port of the bootstrap node.
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// A parsed entry before it is sorted into numeric endpoints and host names.
pub(super) enum Entry {
    Addr(SocketAddrV4),
    Host(BootstrapHost),
}

/// Parses one `ip:port` or `host:port` entry; values are never echoed.
pub(super) fn parse_entry(field: &'static str, text: &str) -> Result<Entry, ConfigError> {
    let invalid = |kind| ConfigError::validation(field, kind);
    if let Ok(addr) = SocketAddrV4::from_str(text) {
        if addr.port() == 0 {
            return Err(invalid(ValidationKind::InvalidPort));
        }
        let ip = *addr.ip();
        if !is_unicast_ipv4(ip) {
            return Err(invalid(ValidationKind::InvalidAddress));
        }
        return Ok(Entry::Addr(addr));
    }
    let (name, port) = text
        .rsplit_once(':')
        .ok_or_else(|| invalid(ValidationKind::InvalidAddress))?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(ValidationKind::InvalidAddress));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| invalid(ValidationKind::InvalidAddress))?;
    if port == 0 {
        return Err(invalid(ValidationKind::InvalidPort));
    }
    if !host_name_wellformed(name) {
        return Err(invalid(ValidationKind::InvalidAddress));
    }
    Ok(Entry::Host(BootstrapHost {
        name: name.to_owned(),
        port,
    }))
}

/// LDH host name: labels of ASCII letters, digits and inner hyphens, at most
/// 63 bytes each and 253 in total. An all-digit last label is refused, so a
/// malformed IPv4 literal never passes as a name.
fn host_name_wellformed(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME {
        return false;
    }
    let mut last = "";
    for label in name.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty()
            || bytes.len() > MAX_LABEL
            || bytes[0] == b'-'
            || bytes[bytes.len() - 1] == b'-'
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
        last = label;
    }
    !last.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
pub(super) fn host_for_tests(name: &str, port: u16) -> BootstrapHost {
    BootstrapHost {
        name: name.to_owned(),
        port,
    }
}
