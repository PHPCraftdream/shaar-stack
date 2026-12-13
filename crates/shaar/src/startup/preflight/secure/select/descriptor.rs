//! Stable catalog descriptor of one encrypted resolver endpoint.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use super::super::transport::{Kind, Resolver};

/// Owned canonical ASCII QNAME accepted by the DNS wire encoder.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct CanonicalName(String);

/// Fixed error for rejected query names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct NameError;

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid name")
    }
}

impl fmt::Debug for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NameError")
    }
}

impl CanonicalName {
    /// Validate wire-encoder label bytes and store lowercase presentation form.
    pub(super) fn parse(input: &str) -> Result<Self, NameError> {
        if input.len() > 254 || !input.is_ascii() {
            return Err(NameError);
        }
        let input = input.strip_suffix('.').unwrap_or(input);
        if input.is_empty() || input.len() > 253 {
            return Err(NameError);
        }
        let mut canonical = input.to_owned();
        canonical.make_ascii_lowercase();
        if canonical.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        }) {
            return Err(NameError);
        }
        Ok(Self(canonical))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Stable provider identity of one catalog endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(in crate::startup::preflight) struct ProviderId(pub(in crate::startup::preflight) u64);

/// Independent operator identity owning one or more providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(in crate::startup::preflight) struct OperatorId(pub(in crate::startup::preflight) u64);

/// The encrypted transport kind of one descriptor.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::startup::preflight) enum EndpointKind {
    /// DNS over HTTP/2 `POST` to the configured fixed path.
    Doh { path: String },
    /// DNS over HTTP/2 `GET` to the configured fixed path.
    DohGet { path: String },
    /// DNS over TLS with RFC 7858 length frames.
    Dot,
}

/// One catalog encrypted resolver offered to the selector.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::startup::preflight) struct EndpointDesc {
    /// Stable provider identity.
    pub(in crate::startup::preflight) provider: ProviderId,
    /// Independent operator identity.
    pub(in crate::startup::preflight) operator: OperatorId,
    /// The catalog TLS name for SNI, certificate SAN, and DoH authority.
    pub(in crate::startup::preflight) tls_name: String,
    /// The numeric IPv4 literal; never a name, never looked up.
    pub(in crate::startup::preflight) ip: Ipv4Addr,
    /// The encrypted transport port.
    pub(in crate::startup::preflight) port: u16,
    /// The encrypted transport kind.
    pub(in crate::startup::preflight) kind: EndpointKind,
    /// Optional deployment region of this endpoint.
    pub(in crate::startup::preflight) region: Option<String>,
}

/// Health and cache identity of one endpoint: provider plus transport family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct EndpointKey {
    pub(super) provider: ProviderId,
    pub(super) is_dot: bool,
}

/// DNS name and IPv4 network used only to establish witness independence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct IndependenceKey {
    pub(super) registrable_name: String,
    pub(super) ipv4_network: [u8; 3],
}

/// The last two labels of the lowercase name without one final dot. A two-label public suffix
/// such as `co.uk` makes unrelated names share a key, which only refuses a pair as not
/// independent: ambiguity never makes two names look different.
fn registrable_name(tls_name: &str) -> String {
    let mut normalized = tls_name.to_owned();
    normalized.make_ascii_lowercase();
    let normalized = normalized.strip_suffix('.').unwrap_or(&normalized);
    let labels: Vec<&str> = normalized.split('.').collect();
    labels[labels.len().saturating_sub(2)..].join(".")
}

impl EndpointDesc {
    /// Derive the independence key once for this planning or witness event.
    /// The DNS name is an ASCII-lowercase heuristic, not a public-suffix list:
    /// remove one final dot, then take the last two labels (all labels if fewer).
    pub(super) fn independence_key(&self) -> IndependenceKey {
        let octets = self.ip.octets();
        IndependenceKey {
            registrable_name: registrable_name(&self.tls_name),
            ipv4_network: [octets[0], octets[1], octets[2]],
        }
    }

    /// The endpoint identity used by health tracking.
    pub(super) fn endpoint_key(&self) -> EndpointKey {
        EndpointKey {
            provider: self.provider,
            is_dot: matches!(self.kind, EndpointKind::Dot),
        }
    }

    /// Build the transport resolver of one attempt from the descriptor.
    /// The visibility matches the descriptor's fields
    /// (`pub(in crate::startup::preflight)`): the relocated transport test
    /// in `secure/tests/catalog_transport.rs` — a SIBLING of this module's
    /// parent — must be able to call it; `transport::Resolver` is widened to
    /// the same preflight visibility so the return type is nameable there.
    pub(in crate::startup::preflight) fn resolver(&self) -> Resolver {
        let kind = match &self.kind {
            EndpointKind::Doh { path } => Kind::Doh { path: path.clone() },
            EndpointKind::DohGet { path } => Kind::DohGet { path: path.clone() },
            EndpointKind::Dot => Kind::Dot,
        };
        Resolver {
            addr: SocketAddrV4::new(self.ip, self.port),
            tls_name: self.tls_name.clone(),
            kind,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_name_normalizes_case_and_one_trailing_dot() {
        let name = CanonicalName::parse("WWW.Example_TEST.").unwrap();
        assert_eq!(name.as_str(), "www.example_test");
        assert_eq!(CanonicalName::parse("a").unwrap().as_str(), "a");
    }

    #[test]
    fn canonical_name_rejects_invalid_wire_labels_and_lengths() {
        for input in ["", ".", "a..b", "a..", "bad/name", "é.test"] {
            assert!(matches!(CanonicalName::parse(input), Err(NameError)));
        }
        assert!(matches!(
            CanonicalName::parse(&"a".repeat(64)),
            Err(NameError)
        ));
        assert!(matches!(
            CanonicalName::parse(&"a".repeat(254)),
            Err(NameError)
        ));
        let boundary = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        );
        assert_eq!(boundary.len(), 253);
        assert_eq!(
            CanonicalName::parse(&boundary).unwrap().as_str(),
            boundary.as_str()
        );
        let too_long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62),
        );
        assert_eq!(too_long.len(), 254);
        assert!(matches!(CanonicalName::parse(&too_long), Err(NameError)));
        let dotted = format!("{boundary}.");
        assert_eq!(
            CanonicalName::parse(&dotted).unwrap().as_str(),
            boundary.as_str()
        );
        assert_eq!(NameError.to_string(), "invalid name");
        assert_eq!(format!("{NameError:?}"), "NameError");
    }

    #[test]
    fn resolver_maps_doh_get_path() {
        let endpoint = EndpointDesc {
            provider: ProviderId(1),
            operator: OperatorId(1),
            tls_name: "resolver.example".to_owned(),
            ip: Ipv4Addr::new(8, 8, 8, 8),
            port: 443,
            kind: EndpointKind::DohGet {
                path: "/resolve".to_owned(),
            },
            region: None,
        };

        assert!(matches!(
            endpoint.resolver().kind,
            Kind::DohGet { path } if path == "/resolve"
        ));
    }
}
