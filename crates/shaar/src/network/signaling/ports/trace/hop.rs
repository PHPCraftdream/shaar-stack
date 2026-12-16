//! The class of one address seen on the path to a peer (leaf TRACE-1, hop half).
//!
//! Only IPv4 is classified; nothing here renders an address.

use std::net::Ipv4Addr;

/// The class of one address seen as the source of a trace reply.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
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
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[must_use]
pub(crate) fn classify(addr: Ipv4Addr) -> HopClass {
    if addr.is_loopback() || addr.is_unspecified() || addr.is_broadcast() || addr.is_multicast() {
        return HopClass::Other;
    }
    if addr.is_private() {
        return HopClass::Private;
    }
    if addr.is_link_local() {
        return HopClass::LinkLocal;
    }
    let [a, b, c, _d] = addr.octets();
    if a == 0 {
        return HopClass::Other;
    }
    if a >= 240 {
        return HopClass::Other;
    }
    if a == 100 && (64..=127).contains(&b) {
        return HopClass::Shared;
    }
    if is_documentation_or_reserved(a, b, c) {
        return HopClass::Other;
    }
    HopClass::Public
}

/// The documentation ranges of RFC 5737 plus the IETF protocol assignment and
/// benchmarking prefixes and the 6to4 relay prefix, matching the frozen special
/// table: 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 198.18.0.0/15,
/// 198.51.100.0/24 and 203.0.113.0/24.
fn is_documentation_or_reserved(a: u8, b: u8, c: u8) -> bool {
    (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && b == 18)
        || (a == 198 && b == 19)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
}
