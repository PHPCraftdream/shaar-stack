//! The class of one address seen on the path to a peer (leaf TRACE-1, hop half).
//!
//! Only IPv4 is classified; nothing here renders an address.

use std::net::Ipv4Addr;

use crate::config::address_scope::{Ipv4Scope, ipv4_scope};

/// The class of one address seen as the source of a trace reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum HopClass {
    /// RFC 1918 private space: 10/8, 172.16/12, 192.168/16.
    Private,
    /// Carrier-grade NAT shared space, RFC 6598: 100.64/10.
    Shared,
    /// IPv4 link-local, RFC 3927: 169.254/16.
    LinkLocal,
    /// Globally routable: the walk stops here, the address is not a candidate.
    Public,
    /// Loopback, unspecified, broadcast, multicast, documentation and reserved
    /// ranges, 0/8 and 240/4.
    Other,
}

/// Classifies one IPv4 address.
#[must_use]
pub(crate) fn classify(addr: Ipv4Addr) -> HopClass {
    match ipv4_scope(addr) {
        Ipv4Scope::Private => HopClass::Private,
        Ipv4Scope::Shared => HopClass::Shared,
        Ipv4Scope::LinkLocal => HopClass::LinkLocal,
        Ipv4Scope::Public | Ipv4Scope::ServiceAnycast => HopClass::Public,
        _ => HopClass::Other,
    }
}
