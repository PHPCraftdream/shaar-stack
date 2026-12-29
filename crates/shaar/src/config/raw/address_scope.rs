//! The one home of the questions "what kind of address is this?" and "may we dial it?".
//!
//! Std only and allocation free, so every layer of the crate may depend on it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The `fd15:070a:510b::/48` prefix of synthetic fabric addresses.
const FABRIC_PREFIX: [u8; 6] = [0xfd, 0x15, 0x07, 0x0a, 0x51, 0x0b];

/// The special-purpose range an IPv4 address belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ipv4Scope {
    /// 0.0.0.0.
    Unspecified,
    /// The rest of 0.0.0.0/8.
    ThisNetwork,
    /// 127.0.0.0/8.
    Loopback,
    /// RFC 1918: 10/8, 172.16/12, 192.168/16.
    Private,
    /// Carrier-grade NAT, 100.64.0.0/10.
    Shared,
    /// 169.254.0.0/16.
    LinkLocal,
    /// IETF protocol assignments, 192.0.0.0/24.
    ProtocolAssignments,
    /// The 6to4 relay anycast prefix, 192.88.99.0/24.
    SixToFourRelay,
    /// 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24.
    Documentation,
    /// 198.18.0.0/15.
    Benchmarking,
    /// Routed anycast service blocks: 192.31.196/24, 192.52.193/24, 192.175.48/24.
    ServiceAnycast,
    /// 224.0.0.0/4.
    Multicast,
    /// 255.255.255.255.
    Broadcast,
    /// The rest of 240.0.0.0/4.
    Reserved,
    /// Everything else.
    Public,
}

/// Classifies one IPv4 address.
pub(crate) fn ipv4_scope(ip: Ipv4Addr) -> Ipv4Scope {
    match ip.octets() {
        [0, 0, 0, 0] => Ipv4Scope::Unspecified,
        [0, ..] => Ipv4Scope::ThisNetwork,
        [127, ..] => Ipv4Scope::Loopback,
        [10, ..] | [172, 16..=31, ..] | [192, 168, ..] => Ipv4Scope::Private,
        [100, 64..=127, ..] => Ipv4Scope::Shared,
        [169, 254, ..] => Ipv4Scope::LinkLocal,
        [192, 0, 0, _] => Ipv4Scope::ProtocolAssignments,
        [192, 88, 99, _] => Ipv4Scope::SixToFourRelay,
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => Ipv4Scope::Documentation,
        [198, 18 | 19, ..] => Ipv4Scope::Benchmarking,
        [192, 31, 196, _] | [192, 52, 193, _] | [192, 175, 48, _] => Ipv4Scope::ServiceAnycast,
        [224..=239, ..] => Ipv4Scope::Multicast,
        [255, 255, 255, 255] => Ipv4Scope::Broadcast,
        [240..=255, ..] => Ipv4Scope::Reserved,
        _ => Ipv4Scope::Public,
    }
}

/// Globally routable IPv4, the routed anycast service blocks included.
pub(crate) fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    matches!(
        ipv4_scope(ip),
        Ipv4Scope::Public | Ipv4Scope::ServiceAnycast
    )
}

/// Public IPv4 outside every special block: the rule for DNS resolver addresses.
pub(crate) fn is_ordinary_public_ipv4(ip: Ipv4Addr) -> bool {
    ipv4_scope(ip) == Ipv4Scope::Public
}

/// May the ports of a peer at this address be walked: not a local, group or protocol block.
/// Documentation, benchmarking, 0.x and reserved ranges stay walkable.
pub(crate) fn is_walkable_ipv4(ip: Ipv4Addr) -> bool {
    !matches!(
        ipv4_scope(ip),
        Ipv4Scope::Unspecified
            | Ipv4Scope::Loopback
            | Ipv4Scope::Private
            | Ipv4Scope::Shared
            | Ipv4Scope::LinkLocal
            | Ipv4Scope::ProtocolAssignments
            | Ipv4Scope::SixToFourRelay
            | Ipv4Scope::Multicast
            | Ipv4Scope::Broadcast
    )
}

/// Globally routable address. An IPv4-mapped IPv6 address is not unmapped here.
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

/// 2000::/3 without 2001::/23, 2001:db8::/32, 2002::/16 and 3fff::/20.
fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xe000) == 0x2000
        && !(s[0] == 0x2001 && (s[1] <= 0x01ff || s[1] == 0x0db8))
        && s[0] != 0x2002
        && !(s[0] == 0x3fff && (s[1] & 0xf000) == 0)
}

/// Private, shared, loopback or link-local scope. An IPv4-mapped address counts as
/// its IPv4 form; IPv6 unique-local addresses are not included.
pub(crate) fn is_local_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => matches!(
            ipv4_scope(v4),
            Ipv4Scope::Private | Ipv4Scope::Shared | Ipv4Scope::Loopback | Ipv4Scope::LinkLocal
        ),
        IpAddr::V6(v6) => v6.is_loopback() || is_link_local(ip),
    }
}

/// 169.254.0.0/16 or fe80::/10, without unmapping.
pub(crate) fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

/// Not unspecified, multicast or broadcast.
pub(crate) fn is_unicast_ipv4(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
}

/// Not a synthetic fabric address. A conservative denial only, never an authorization.
pub(crate) fn is_native_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(_) => true,
        IpAddr::V6(ip) => ip.octets()[..6] != FABRIC_PREFIX,
    }
}

/// The dial rule: a port, a native and not unspecified, multicast or broadcast address.
/// Loopback, private and documentation ranges are allowed.
pub(crate) fn is_dialable(address: SocketAddr) -> bool {
    let ip = address.ip().to_canonical();
    address.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
        && is_native_ip(ip)
}

/// A public numeric Yggdrasil TCP/TLS endpoint with no credentials, path, query or fragment.
/// Loopback is accepted only in test builds for owned fixtures.
pub(crate) fn valid_ygg_advertisement(value: &str) -> bool {
    let Some((scheme, authority)) = value.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "tcp" | "tls") || authority.is_empty() {
        return false;
    }
    if authority.chars().any(|character| {
        matches!(character, '/' | '?' | '#' | '@' | '%')
            || character.is_whitespace()
            || character.is_control()
    }) {
        return false;
    }
    let Ok(address) = authority.parse::<SocketAddr>() else {
        return false;
    };
    if address.port() == 0 {
        return false;
    }
    let ip = address.ip();
    is_public_ip(ip) || cfg!(test) && ip.to_canonical().is_loopback()
}

/// The IPv4 form of a private or carrier-shared address.
fn private_ipv4(address: &SocketAddr) -> Option<Ipv4Addr> {
    match address.ip().to_canonical() {
        IpAddr::V4(ip) if matches!(ipv4_scope(ip), Ipv4Scope::Private | Ipv4Scope::Shared) => {
            Some(ip)
        }
        _ => None,
    }
}

/// Whether every address is private or carrier-shared; true for none.
pub(crate) fn only_private(addresses: &[SocketAddr]) -> bool {
    addresses
        .iter()
        .all(|address| private_ipv4(address).is_some())
}

/// Whether a private `address` is in the /24 of `home`.
pub(crate) fn beside(address: &SocketAddr, home: Ipv4Addr) -> bool {
    let network = |ip: Ipv4Addr| u32::from(ip) >> 8;
    private_ipv4(address).is_some_and(|ip| network(ip) == network(home))
}

/// Takes the private addresses of a peer that sits behind another router out of its `offered`
/// list. A private or carrier-shared IPv4 address stays when it is in the /24 of `home`, the
/// address of this host toward its router, or when the peer offered no other kind. A dial to one
/// that nobody answers lasts to the end of its window and repeats its flights meanwhile.
pub(crate) fn drop_foreign_private(offered: &mut Vec<SocketAddr>, home: Option<Ipv4Addr>) {
    if only_private(offered) {
        return;
    }
    offered.retain(|address| {
        private_ipv4(address).is_none() || home.is_some_and(|home| beside(address, home))
    });
}

#[cfg(test)]
mod tests {
    use super::Ipv4Scope::*;
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Regression (2026-12-29, the traffic quota of the controlled network): the home address of
    /// a peer behind another router was dialed to the end of the window in every round.
    #[test]
    fn the_private_address_of_a_peer_is_kept_only_in_the_own_network() {
        let kept = |offered: &[&str], home: Option<&str>| {
            let parse = |text: &&str| text.parse().unwrap();
            let mut offered: Vec<SocketAddr> = offered.iter().map(parse).collect();
            drop_foreign_private(&mut offered, home.map(|home| home.parse().unwrap()));
            let texts = offered.iter().map(ToString::to_string);
            texts.collect::<Vec<_>>()
        };
        let (public, near, far) = ("8.8.8.8:1", "192.168.1.9:1", "192.168.2.9:1");
        let home = Some("192.168.1.5");
        assert_eq!(kept(&[public, near, far], home), [public, near]);
        assert_eq!(kept(&[public, near, far], None), [public]);
        let mapped = "[::ffff:192.168.2.9]:1";
        assert_eq!(kept(&[public, mapped, "100.64.3.4:1"], home), [public]);
        // The only kind that the peer named is tried as before: a routed network may hold both.
        assert_eq!(kept(&[near, far], home), [near, far]);
        assert_eq!(kept(&[far], None), [far]);
        // Other kinds are not judged.
        let others = ["203.0.113.2:1", "[2606:4700::1]:1", "[fd00::1]:1"];
        assert_eq!(kept(&others, home), others);
        assert!(kept(&[], home).is_empty());
    }

    /// Both edges of every range and the first addresses outside it.
    #[test]
    fn every_range_edge_has_its_class() {
        let table = [
            ("0.0.0.0", Unspecified),
            ("0.0.0.1", ThisNetwork),
            ("0.255.255.255", ThisNetwork),
            ("1.0.0.0", Public),
            ("9.255.255.255", Public),
            ("10.0.0.0", Private),
            ("10.255.255.255", Private),
            ("11.0.0.0", Public),
            ("100.63.255.255", Public),
            ("100.64.0.0", Shared),
            ("100.127.255.255", Shared),
            ("100.128.0.0", Public),
            ("126.255.255.255", Public),
            ("127.0.0.0", Loopback),
            ("127.255.255.255", Loopback),
            ("128.0.0.0", Public),
            ("169.253.255.255", Public),
            ("169.254.0.0", LinkLocal),
            ("169.254.255.255", LinkLocal),
            ("169.255.0.0", Public),
            ("172.15.255.255", Public),
            ("172.16.0.0", Private),
            ("172.31.255.255", Private),
            ("172.32.0.0", Public),
            ("191.255.255.255", Public),
            ("192.0.0.0", ProtocolAssignments),
            ("192.0.0.255", ProtocolAssignments),
            ("192.0.1.0", Public),
            ("192.0.1.255", Public),
            ("192.0.2.0", Documentation),
            ("192.0.2.255", Documentation),
            ("192.0.3.0", Public),
            ("192.31.195.255", Public),
            ("192.31.196.0", ServiceAnycast),
            ("192.31.196.255", ServiceAnycast),
            ("192.31.197.0", Public),
            ("192.52.192.255", Public),
            ("192.52.193.0", ServiceAnycast),
            ("192.52.193.255", ServiceAnycast),
            ("192.52.194.0", Public),
            ("192.88.98.255", Public),
            ("192.88.99.0", SixToFourRelay),
            ("192.88.99.255", SixToFourRelay),
            ("192.88.100.0", Public),
            ("192.167.255.255", Public),
            ("192.168.0.0", Private),
            ("192.168.255.255", Private),
            ("192.169.0.0", Public),
            ("192.175.47.255", Public),
            ("192.175.48.0", ServiceAnycast),
            ("192.175.48.255", ServiceAnycast),
            ("192.175.49.0", Public),
            ("198.17.255.255", Public),
            ("198.18.0.0", Benchmarking),
            ("198.19.255.255", Benchmarking),
            ("198.20.0.0", Public),
            ("198.51.99.255", Public),
            ("198.51.100.0", Documentation),
            ("198.51.100.255", Documentation),
            ("198.51.101.0", Public),
            ("203.0.112.255", Public),
            ("203.0.113.0", Documentation),
            ("203.0.113.255", Documentation),
            ("203.0.114.0", Public),
            ("223.255.255.255", Public),
            ("224.0.0.0", Multicast),
            ("239.255.255.255", Multicast),
            ("240.0.0.0", Reserved),
            ("255.255.255.254", Reserved),
            ("255.255.255.255", Broadcast),
        ];
        for (text, scope) in table {
            assert_eq!(ipv4_scope(text.parse().unwrap()), scope, "{text}");
        }
    }

    #[test]
    fn public_ipv4_predicates_differ_only_on_service_anycast() {
        for (text, public, ordinary) in [
            ("8.8.8.8", true, true),
            ("192.31.196.1", true, false),
            ("192.52.193.1", true, false),
            ("192.175.48.1", true, false),
            ("192.0.0.1", false, false),
            ("192.88.99.1", false, false),
            ("203.0.113.1", false, false),
            ("10.0.0.1", false, false),
        ] {
            let v4 = text.parse().unwrap();
            assert_eq!(is_public_ipv4(v4), public, "{text}");
            assert_eq!(is_ordinary_public_ipv4(v4), ordinary, "{text}");
        }
    }

    #[test]
    fn walkable_ipv4_excludes_local_group_and_protocol_blocks() {
        for text in [
            "8.8.8.8",
            "203.0.113.7",
            "198.18.0.1",
            "0.0.0.1",
            "240.0.0.1",
        ] {
            assert!(is_walkable_ipv4(text.parse().unwrap()), "{text}");
        }
        for text in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.0.1",
            "192.0.0.1",
            "192.88.99.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_walkable_ipv4(text.parse().unwrap()), "{text}");
        }
    }

    #[test]
    fn public_ip_covers_both_families_without_unmapping() {
        for text in [
            "8.8.8.8",
            "2000::1",
            "2001:200::1",
            "2001:db7::1",
            "2001:db9::1",
            "2003::1",
            "3ffe:ffff::1",
            "3fff:1000::1",
        ] {
            assert!(is_public_ip(ip(text)), "{text}");
        }
        for text in [
            "::",
            "::1",
            "1fff:ffff::1",
            "2001::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
            "3fff:fff::1",
            "4000::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_public_ip(ip(text)), "{text}");
        }
    }

    #[test]
    fn local_ip_is_private_shared_loopback_or_link_local() {
        for text in [
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "::1",
            "fe80::1",
            "febf::1",
            "::ffff:192.168.0.1",
        ] {
            assert!(is_local_ip(ip(text)), "{text}");
        }
        for text in ["8.8.8.8", "192.0.0.1", "fd00::1", "fec0::1", "2001:db8::1"] {
            assert!(!is_local_ip(ip(text)), "{text}");
        }
    }

    #[test]
    fn link_local_covers_both_families_without_unmapping() {
        for text in ["169.254.0.0", "169.254.255.255", "fe80::", "febf:ffff::1"] {
            assert!(is_link_local(ip(text)), "{text}");
        }
        for text in ["169.253.0.1", "fe7f::1", "fec0::1", "::ffff:169.254.0.1"] {
            assert!(!is_link_local(ip(text)), "{text}");
        }
    }

    #[test]
    fn unicast_ipv4_excludes_unspecified_multicast_and_broadcast() {
        for text in ["0.0.0.1", "127.0.0.1", "10.0.0.1", "240.0.0.1"] {
            assert!(is_unicast_ipv4(text.parse().unwrap()), "{text}");
        }
        for text in ["0.0.0.0", "224.0.0.1", "239.255.255.255", "255.255.255.255"] {
            assert!(!is_unicast_ipv4(text.parse().unwrap()), "{text}");
        }
    }

    #[test]
    fn native_ip_excludes_only_the_fabric_prefix() {
        for text in ["fd15:070a:510b::", "fd15:070a:510b:ffff::1"] {
            assert!(!is_native_ip(ip(text)), "{text}");
        }
        for text in ["fd15:070a:510a::1", "fd15:070a:510c::1", "0.0.0.0", "::"] {
            assert!(is_native_ip(ip(text)), "{text}");
        }
    }

    #[test]
    fn dialable_needs_a_port_and_a_native_unicast_address() {
        for text in [
            "127.0.0.1:1",
            "10.0.0.1:1",
            "203.0.113.1:1",
            "[::1]:1",
            "[fe80::1]:1",
        ] {
            assert!(is_dialable(text.parse().unwrap()), "{text}");
        }
        for text in [
            "8.8.8.8:0",
            "0.0.0.0:1",
            "[::]:1",
            "224.0.0.1:1",
            "[ff02::1]:1",
            "255.255.255.255:1",
            "[::ffff:255.255.255.255]:1",
            "[::ffff:0.0.0.0]:1",
            "[fd15:070a:510b::1]:1",
        ] {
            assert!(!is_dialable(text.parse().unwrap()), "{text}");
        }
    }
}
