// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use iroh_base::TransportAddr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};

use crate::config::PublishAddress;
use crate::config::address_scope::{
    Ipv4Scope, ipv4_scope, is_dialable, is_link_local, is_public_ip, is_public_ipv4,
};

const MAX_ADDRESSES: usize = 4;

/// The address list to publish: the endpoint snapshot and, only with an
/// opt-in mode (`plain` or `encrypted`) and a usable vote, ONE extra entry (the voted public IP
/// with the local QUIC port). The cap of four holds: a longer list keeps the
/// entries of [`fitted`]. `off`, no vote, an unusable vote or no local IP
/// address add nothing. `home` is the address of this host toward its router.
/// The vote is untrusted input: a wrong address is not
/// authenticated and costs a client at most one bounded dial slice, and an
/// address the record policy would reject is never added, so a hostile vote
/// cannot invalidate the whole record. Documentation ranges are publishable:
/// they are unrouted on the internet and the WAN of the namespace matrix.
/// When the Server keeper holds a live mapping of the local port with a
/// DIFFERENT granted external port, that granted port replaces the local
/// port in the extra entry; every other keeper state keeps `V:p`. A valid
/// chain candidate replaces the vote-derived extra entry entirely: the extra
/// entry is then the outer router's granted address and the vote contributes
/// nothing; an absent or invalid candidate keeps the vote composition.
pub(crate) fn compose_record(
    base: &[TransportAddr],
    chain: Option<SocketAddr>,
    vote: Option<IpAddr>,
    granted_port: Option<u16>,
    publish: PublishAddress,
    home: Option<Ipv4Addr>,
) -> Vec<TransportAddr> {
    let extra = match publish {
        PublishAddress::Off => None,
        _ => chain
            .filter(|candidate| valid_chain_candidate(*candidate))
            .or_else(|| vote_extra(base, vote, granted_port)),
    }
    .map(TransportAddr::Ip);
    let added = extra.clone().filter(|extra| !base.contains(extra));
    let room = MAX_ADDRESSES - usize::from(added.is_some());
    let mut addresses = fitted(base, room, extra.as_ref(), home);
    addresses.extend(added);
    addresses
}

/// At most `room` entries of `base`, in its order. A longer list keeps, in this order of
/// importance: `extra` when it is one of them, the address toward the router (`home`), public
/// addresses, the others in the order of `base`. Dropping the last ones by order alone lost the
/// address of the real network behind those of virtual adapters. The endpoint reports its
/// addresses sorted, so equal sets give equal lists.
fn fitted(
    base: &[TransportAddr],
    room: usize,
    extra: Option<&TransportAddr>,
    home: Option<Ipv4Addr>,
) -> Vec<TransportAddr> {
    if base.len() <= room {
        return base.to_vec();
    }
    let rank = |address: &TransportAddr| match address {
        _ if Some(address) == extra => 0,
        TransportAddr::Ip(socket) if !is_dialable(*socket) || !portable_v6(*socket) => 5,
        TransportAddr::Ip(socket) => match socket.ip().to_canonical() {
            ip if home.map(IpAddr::V4) == Some(ip) => 1,
            ip if is_public_ip(ip) => 2,
            ip if is_link_local(ip) || ip.is_loopback() => 4,
            _ => 3,
        },
        _ => 5,
    };
    let mut order: Vec<usize> = (0..base.len()).collect();
    order.sort_by_key(|&index| rank(&base[index]));
    order.truncate(room);
    order.sort_unstable();
    order.into_iter().map(|index| base[index].clone()).collect()
}

/// The vote-derived extra candidate: the voted public IP with the effective
/// port (a shifted grant replaces the local port), or `None` when the vote is
/// missing or unusable or the snapshot has no local IP endpoint.
fn vote_extra(
    base: &[TransportAddr],
    vote: Option<IpAddr>,
    granted_port: Option<u16>,
) -> Option<SocketAddr> {
    let ip = vote?;
    let port = base.iter().find_map(|address| match address {
        TransportAddr::Ip(socket) => Some(socket.port()),
        _ => None,
    })?;
    let port = match granted_port {
        Some(external) if external != port => external,
        _ => port,
    };
    let candidate = SocketAddr::new(ip, port);
    usable_vote(candidate).then_some(candidate)
}

/// A chain candidate is publishable only when the vote rules hold (nonzero
/// port, no special or Yggdrasil address, portable v6) AND the trace
/// classifier calls it public or it is documentation space the vote path
/// already admits. A private, shared (CGNAT), link-local, loopback or
/// unspecified candidate is never published.
fn valid_chain_candidate(candidate: SocketAddr) -> bool {
    if !usable_vote(candidate) {
        return false;
    }
    match candidate.ip().to_canonical() {
        IpAddr::V4(v4) => traceable_vote(v4),
        IpAddr::V6(v6) => v6.segments()[..2] == [0x2001, 0x0db8],
    }
}

/// An IPv4 address the publication machinery accepts as a public chain candidate:
/// globally routable, or documentation and benchmarking space (the controlled fixture's
/// whole address plan lives there).
pub(crate) fn traceable_vote(v4: Ipv4Addr) -> bool {
    is_public_ipv4(v4)
        || matches!(
            ipv4_scope(v4),
            Ipv4Scope::Documentation | Ipv4Scope::Benchmarking
        )
}

/// A vote is publishable only when it is a plausible public address that the
/// record policy accepts.
fn usable_vote(candidate: SocketAddr) -> bool {
    let ip = candidate.ip().to_canonical();
    let special = ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
        || is_link_local(ip);
    !special && is_dialable(candidate) && portable_v6(candidate)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SnapshotError {
    TooManyAddresses,
    InvalidAddress,
    UnsupportedTransport,
}

#[cfg(test)]
pub(super) fn validate_snapshot(addrs: &[TransportAddr]) -> Result<Vec<SocketAddr>, SnapshotError> {
    validate_transport_addresses(addrs)
}

pub(super) fn validate_transport_addresses(
    addrs: &[TransportAddr],
) -> Result<Vec<SocketAddr>, SnapshotError> {
    check_raw_count(addrs.len())?;
    let mut sockets = Vec::with_capacity(addrs.len());
    for address in addrs {
        match address {
            TransportAddr::Ip(socket) => sockets.push(*socket),
            TransportAddr::Relay(_) | TransportAddr::Custom(_) => {
                return Err(SnapshotError::UnsupportedTransport);
            }
            _ => return Err(SnapshotError::UnsupportedTransport),
        }
    }
    validate_addresses(&sockets)
}

pub(super) fn validate_addresses(addrs: &[SocketAddr]) -> Result<Vec<SocketAddr>, SnapshotError> {
    validate_addresses_with_snapshot(addrs).map(|(_, canonical)| canonical)
}

pub(super) fn validate_addresses_with_snapshot(
    addrs: &[SocketAddr],
) -> Result<(Vec<SocketAddr>, Vec<SocketAddr>), SnapshotError> {
    check_raw_count(addrs.len())?;
    let mut raw = Vec::with_capacity(addrs.len());
    for address in addrs {
        if !is_dialable(*address) || !portable_v6(*address) {
            return Err(SnapshotError::InvalidAddress);
        }
        raw.push(*address);
    }
    let mut canonical = Vec::with_capacity(raw.len());
    for address in raw.iter().copied().map(canonical_socket) {
        if !canonical.contains(&address) {
            canonical.push(address);
        }
    }
    Ok((raw, canonical))
}

fn check_raw_count(count: usize) -> Result<(), SnapshotError> {
    if count > MAX_ADDRESSES {
        Err(SnapshotError::TooManyAddresses)
    } else {
        Ok(())
    }
}
fn portable_v6(address: SocketAddr) -> bool {
    match address {
        SocketAddr::V4(_) => true,
        SocketAddr::V6(v6) => {
            v6.scope_id() == 0 && v6.flowinfo() == 0 && !is_link_local(IpAddr::V6(*v6.ip()))
        }
    }
}
fn canonical_socket(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), v6.port()),
            None => SocketAddr::V6(SocketAddrV6::new(
                *v6.ip(),
                v6.port(),
                v6.flowinfo(),
                v6.scope_id(),
            )),
        },
        SocketAddr::V4(_) => address,
    }
}

#[cfg(test)]
mod publish_tests {
    use super::*;

    fn ip(text: &str, port: u16) -> TransportAddr {
        TransportAddr::Ip(SocketAddr::new(text.parse().unwrap(), port))
    }

    fn vote(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    fn local() -> Vec<TransportAddr> {
        vec![ip("192.168.1.5", 7777), ip("10.0.0.2", 7777)]
    }

    /// The record of a host that does not know its address toward a router.
    fn compose_published(
        base: &[TransportAddr],
        chain: Option<SocketAddr>,
        vote: Option<IpAddr>,
        granted_port: Option<u16>,
        publish: PublishAddress,
    ) -> Vec<TransportAddr> {
        compose_record(base, chain, vote, granted_port, publish, None)
    }

    /// Regression (2026-12-29, live): three virtual adapters and the Wi-Fi. The public address
    /// took the place of the Wi-Fi one, the only one that a phone beside it could reach.
    #[test]
    fn the_address_toward_the_router_keeps_its_place_beside_the_public_one() {
        let base = ["10.129.0.4", "172.28.0.1", "172.30.0.1", "192.168.1.5"].map(|a| ip(a, 7777));
        let home = Some(Ipv4Addr::new(192, 168, 1, 5));
        let compose =
            |publish, home| compose_record(&base, None, vote("8.8.8.8"), None, publish, home);
        let public = ip("8.8.8.8", 7777);
        assert_eq!(
            compose(PublishAddress::Plain, home),
            [base[0].clone(), base[1].clone(), base[3].clone(), public]
        );
        assert_eq!(compose(PublishAddress::Off, home), base);
        // Another network: the kept address follows it.
        let moved = compose(PublishAddress::Plain, Some(Ipv4Addr::new(172, 30, 0, 1)));
        assert!(moved.contains(&base[2]) && !moved.contains(&base[3]));
    }

    /// Regression: a host with more than four addresses, as one with IPv6 often is, published
    /// nothing at all, not even its public address.
    #[test]
    fn more_addresses_than_places_still_make_a_record_with_the_useful_ones() {
        let v6 = |last: u16| ip(&format!("2606:4700::{last:x}"), 7778);
        let home = ip("192.168.1.5", 7777);
        for count in [5, 9] {
            let mut base = vec![
                ip("10.129.0.4", 7777),
                ip("169.254.3.3", 7777),
                home.clone(),
            ];
            base.extend((1..=count - 3).map(v6));
            let compose = |publish| {
                let home = Some(Ipv4Addr::new(192, 168, 1, 5));
                compose_record(&base, None, vote("8.8.8.8"), None, publish, home)
            };
            let public = ip("8.8.8.8", 7777);
            let plain = [home.clone(), v6(1), v6(2), public];
            assert_eq!(compose(PublishAddress::Plain), plain, "{count}");
            let off = compose(PublishAddress::Off);
            assert_eq!(off.len(), MAX_ADDRESSES, "{count}");
            assert!(off.contains(&home) && !off.contains(&base[1]));
            assert!(validate_transport_addresses(&off).is_ok());
        }
    }

    /// A public address that is one of the host's own is never the one that yields.
    #[test]
    fn an_own_public_address_is_kept_in_a_long_list() {
        let base = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "8.8.8.8"].map(|a| ip(a, 7777));
        let composed = compose_published(&base, None, vote("8.8.8.8"), None, PublishAddress::Plain);
        assert_eq!(composed.len(), MAX_ADDRESSES);
        assert!(composed.contains(&base[4]));
    }

    #[test]
    fn a_chain_candidate_is_public_or_fixture_space_never_a_protocol_block() {
        for text in ["8.8.8.8:1", "203.0.113.7:1", "198.18.0.1:1"] {
            assert!(valid_chain_candidate(text.parse().unwrap()), "{text}");
        }
        for text in ["192.0.0.1:1", "192.88.99.1:1", "10.0.0.1:1", "100.64.0.1:1"] {
            assert!(!valid_chain_candidate(text.parse().unwrap()), "{text}");
        }
    }

    #[test]
    fn off_and_missing_votes_leave_the_snapshot_untouched() {
        let base = local();
        assert_eq!(
            compose_published(&base, None, vote("8.8.8.8"), None, PublishAddress::Off),
            base
        );
        assert_eq!(
            compose_published(&base, None, None, None, PublishAddress::Plain),
            base
        );
        assert_eq!(
            compose_published(&[], None, vote("8.8.8.8"), None, PublishAddress::Plain),
            Vec::new()
        );
    }

    #[test]
    fn plain_with_a_vote_adds_exactly_one_entry_with_the_local_port() {
        let composed =
            compose_published(&local(), None, vote("8.8.8.8"), None, PublishAddress::Plain);
        let mut expected = local();
        expected.push(ip("8.8.8.8", 7777));
        assert_eq!(composed, expected);
        assert!(validate_transport_addresses(&composed).is_ok());
    }

    #[test]
    fn encrypted_composes_the_same_list_as_plain_and_the_sealing_happens_later() {
        let encrypted = |base: &[TransportAddr], voted| {
            compose_published(base, None, voted, None, PublishAddress::Encrypted)
        };
        let plain = |base: &[TransportAddr], voted| {
            compose_published(base, None, voted, None, PublishAddress::Plain)
        };
        for voted in [
            vote("8.8.8.8"),
            vote("2001:db8::1"),
            vote("127.0.0.1"),
            None,
        ] {
            assert_eq!(encrypted(&local(), voted), plain(&local(), voted));
            assert_eq!(encrypted(&[], voted), plain(&[], voted));
        }
        assert_ne!(encrypted(&local(), vote("8.8.8.8")), local());
    }

    #[test]
    fn the_cap_of_four_holds_by_dropping_the_last_local_entry() {
        let full = vec![
            ip("192.168.1.5", 7777),
            ip("10.0.0.2", 7777),
            ip("10.0.0.3", 7777),
            ip("10.0.0.4", 7777),
        ];
        let composed = compose_published(&full, None, vote("8.8.8.8"), None, PublishAddress::Plain);
        assert_eq!(composed.len(), MAX_ADDRESSES);
        assert_eq!(composed[..3], full[..3]);
        assert_eq!(composed[3], ip("8.8.8.8", 7777));
        assert!(validate_transport_addresses(&composed).is_ok());
    }

    #[test]
    fn a_vote_already_in_the_snapshot_is_not_duplicated() {
        let base = vec![ip("8.8.8.8", 7777), ip("10.0.0.2", 7777)];
        assert_eq!(
            compose_published(&base, None, vote("8.8.8.8"), None, PublishAddress::Plain),
            base
        );
    }

    #[test]
    fn a_changed_vote_replaces_the_entry_in_the_next_composition() {
        let first = compose_published(&local(), None, vote("8.8.8.8"), None, PublishAddress::Plain);
        let second =
            compose_published(&local(), None, vote("1.1.1.1"), None, PublishAddress::Plain);
        assert_ne!(first, second);
        assert_eq!(second.last(), Some(&ip("1.1.1.1", 7777)));
        assert_eq!(second.len(), first.len());
    }

    /// A live keeper grant with a shifted external port moves the extra
    /// entry to `V:q`; oracle: the only new address is `8.8.8.8:51234`.
    #[test]
    fn a_shifted_grant_replaces_the_voted_extra_port() {
        let composed = compose_published(
            &local(),
            None,
            vote("8.8.8.8"),
            Some(51_234),
            PublishAddress::Plain,
        );
        let mut expected = local();
        expected.push(ip("8.8.8.8", 51_234));
        assert_eq!(composed, expected);
        assert!(validate_transport_addresses(&composed).is_ok());
    }

    /// No grant or a same-port grant preserves today's `V:p` composition.
    #[test]
    fn a_missing_or_same_port_grant_keeps_the_voted_local_port() {
        let base = local();
        for grant in [None, Some(7777)] {
            let composed =
                compose_published(&base, None, vote("8.8.8.8"), grant, PublishAddress::Plain);
            let mut expected = base.clone();
            expected.push(ip("8.8.8.8", 7777));
            assert_eq!(composed, expected, "{grant:?}");
        }
    }

    /// `off` and an unusable vote ignore even a shifted grant.
    #[test]
    fn an_off_mode_or_unusable_vote_ignores_even_a_shifted_grant() {
        let base = local();
        assert_eq!(
            compose_published(
                &base,
                None,
                vote("8.8.8.8"),
                Some(51_234),
                PublishAddress::Off
            ),
            base
        );
        assert_eq!(
            compose_published(
                &base,
                None,
                vote("127.0.0.1"),
                Some(51_234),
                PublishAddress::Plain
            ),
            base
        );
    }

    /// A grant changes only the extra candidate: dedup and the four-entry
    /// cap behave exactly as without one.
    #[test]
    fn a_grant_preserves_dedup_and_the_four_entry_cap() {
        let duplicate = vec![ip("8.8.8.8", 51_234), ip("10.0.0.2", 7777)];
        assert_eq!(
            compose_published(
                &duplicate,
                None,
                vote("8.8.8.8"),
                Some(51_234),
                PublishAddress::Plain
            ),
            duplicate
        );
        let full = vec![
            ip("192.168.1.5", 7777),
            ip("10.0.0.2", 7777),
            ip("10.0.0.3", 7777),
            ip("10.0.0.4", 7777),
        ];
        let composed = compose_published(
            &full,
            None,
            vote("8.8.8.8"),
            Some(51_234),
            PublishAddress::Plain,
        );
        assert_eq!(composed.len(), MAX_ADDRESSES);
        assert_eq!(composed[..3], full[..3]);
        assert_eq!(composed[3], ip("8.8.8.8", 51_234));
    }

    /// The namespace matrix WAN is TEST-NET-3; its votes must reach the record.
    #[test]
    fn documentation_range_votes_are_published() {
        for documentation in ["203.0.113.1", "198.51.100.7", "192.0.2.5", "2001:db8::7"] {
            let composed = compose_published(
                &local(),
                None,
                vote(documentation),
                None,
                PublishAddress::Plain,
            );
            assert_eq!(composed.len(), local().len() + 1, "{documentation}");
            assert!(
                validate_transport_addresses(&composed).is_ok(),
                "{documentation}"
            );
        }
    }

    #[test]
    fn hostile_votes_never_enter_the_record() {
        for hostile in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "169.254.1.1",
            "::",
            "::1",
            "fe80::1",
            "fd15:70a:510b::1",
        ] {
            assert_eq!(
                compose_published(&local(), None, vote(hostile), None, PublishAddress::Plain),
                local(),
                "{hostile} must be refused"
            );
        }
    }

    /// A valid public chain candidate replaces the vote-derived extra entry:
    /// the vote and its shifted grant never add a second extra address, and a
    /// candidate already in the snapshot is not duplicated.
    #[test]
    fn a_valid_chain_candidate_replaces_the_vote_extra_entry() {
        let outer = Some(SocketAddr::new("8.8.8.8".parse().unwrap(), 51_234));
        let composed = compose_published(
            &local(),
            outer,
            vote("1.1.1.1"),
            Some(51_234),
            PublishAddress::Plain,
        );
        let mut expected = local();
        expected.push(ip("8.8.8.8", 51_234));
        assert_eq!(composed, expected);
        assert!(validate_transport_addresses(&composed).is_ok());
        let duplicate = vec![ip("8.8.8.8", 51_234), ip("10.0.0.2", 7777)];
        assert_eq!(
            compose_published(
                &duplicate,
                outer,
                vote("1.1.1.1"),
                None,
                PublishAddress::Plain
            ),
            duplicate
        );
    }

    /// The cap of four holds for a chain candidate: the last local entry
    /// yields its slot.
    #[test]
    fn the_cap_of_four_holds_for_a_chain_candidate() {
        let full = vec![
            ip("192.168.1.5", 7777),
            ip("10.0.0.2", 7777),
            ip("10.0.0.3", 7777),
            ip("10.0.0.4", 7777),
        ];
        let outer = Some(SocketAddr::new("8.8.8.8".parse().unwrap(), 51_234));
        let composed =
            compose_published(&full, outer, vote("8.8.8.8"), None, PublishAddress::Plain);
        assert_eq!(composed.len(), MAX_ADDRESSES);
        assert_eq!(composed[..3], full[..3]);
        assert_eq!(composed[3], ip("8.8.8.8", 51_234));
    }

    /// A TEST-NET candidate is documentation space the vote path already
    /// admits: it is published, including the IPv6 documentation range.
    #[test]
    fn a_documentation_chain_candidate_is_published() {
        let outer = SocketAddr::new("203.0.113.9".parse().unwrap(), 51_234);
        let composed = compose_published(
            &local(),
            Some(outer),
            vote("8.8.8.8"),
            None,
            PublishAddress::Plain,
        );
        assert_eq!(composed.len(), local().len() + 1);
        assert_eq!(composed.last(), Some(&TransportAddr::Ip(outer)));
        assert!(valid_chain_candidate(SocketAddr::new(
            "2001:db8::9".parse().unwrap(),
            51_234
        )));
    }

    /// A private, shared (CGNAT), link-local, loopback or unspecified
    /// candidate, or one with a zero port, is never published: the
    /// vote-derived entry stays.
    #[test]
    fn an_invalid_chain_candidate_never_replaces_the_vote_entry() {
        let mut expected = local();
        expected.push(ip("8.8.8.8", 7777));
        for refused in [
            "10.0.0.9",
            "172.16.0.9",
            "192.168.0.9",
            "100.64.0.9",
            "169.254.9.9",
            "127.0.0.1",
            "0.0.0.0",
        ] {
            let candidate = Some(SocketAddr::new(refused.parse().unwrap(), 51_234));
            let composed = compose_published(
                &local(),
                candidate,
                vote("8.8.8.8"),
                None,
                PublishAddress::Plain,
            );
            assert_eq!(composed, expected, "{refused} must be refused");
        }
        let zero_port = Some(SocketAddr::new("8.8.8.8".parse().unwrap(), 0));
        assert_eq!(
            compose_published(
                &local(),
                zero_port,
                vote("8.8.8.8"),
                None,
                PublishAddress::Plain
            ),
            expected
        );
    }

    /// Losing the chain withdraws the candidate: the vote-derived entry
    /// returns in the next composition.
    #[test]
    fn a_withdrawn_candidate_restores_the_vote_entry() {
        let outer = Some(SocketAddr::new("8.8.8.8".parse().unwrap(), 51_234));
        let chained = compose_published(
            &local(),
            outer,
            vote("1.1.1.1"),
            None,
            PublishAddress::Plain,
        );
        let withdrawn =
            compose_published(&local(), None, vote("1.1.1.1"), None, PublishAddress::Plain);
        let mut expected = local();
        expected.push(ip("1.1.1.1", 7777));
        assert_eq!(withdrawn, expected);
        assert_ne!(chained, withdrawn);
    }
}
