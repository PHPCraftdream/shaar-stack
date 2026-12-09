//! Stable catalog descriptor of one encrypted resolver endpoint.

use std::net::{Ipv4Addr, SocketAddrV4};

use super::super::transport::{Kind, Resolver};

/// Stable provider identity of one catalog endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct ProviderId(pub(super) u64);

/// Independent operator identity owning one or more providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct OperatorId(pub(super) u64);

/// The encrypted transport kind of one descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum EndpointKind {
    /// DNS over HTTP/2 `POST` to the configured fixed path.
    Doh { path: String },
    /// DNS over TLS with RFC 7858 length frames.
    Dot,
}

/// One catalog encrypted resolver offered to the selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EndpointDesc {
    /// Stable provider identity.
    pub(super) provider: ProviderId,
    /// Independent operator identity.
    pub(super) operator: OperatorId,
    /// The catalog TLS name for SNI, certificate SAN, and DoH authority.
    pub(super) tls_name: String,
    /// The numeric IPv4 literal; never a name, never looked up.
    pub(super) ip: Ipv4Addr,
    /// The encrypted transport port.
    pub(super) port: u16,
    /// The encrypted transport kind.
    pub(super) kind: EndpointKind,
    /// Optional deployment region of this endpoint.
    pub(super) region: Option<String>,
}

/// Health and cache identity of one endpoint: provider plus transport family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct EndpointKey {
    pub(super) provider: ProviderId,
    pub(super) is_dot: bool,
}

impl EndpointDesc {
    /// The endpoint identity used by health tracking.
    pub(super) fn endpoint_key(&self) -> EndpointKey {
        EndpointKey {
            provider: self.provider,
            is_dot: matches!(self.kind, EndpointKind::Dot),
        }
    }

    /// Build the transport resolver of one attempt from the descriptor.
    pub(super) fn resolver(&self) -> Resolver {
        let kind = match &self.kind {
            EndpointKind::Doh { path } => Kind::Doh { path: path.clone() },
            EndpointKind::Dot => Kind::Dot,
        };
        Resolver {
            addr: SocketAddrV4::new(self.ip, self.port),
            tls_name: self.tls_name.clone(),
            kind,
        }
    }
}
