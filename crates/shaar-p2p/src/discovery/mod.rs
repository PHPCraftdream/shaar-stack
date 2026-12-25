//! Constructor-validated seeds and resolver inputs for explicitly requested discovery.

use std::{io, net::SocketAddr};

use hickory_resolver::proto::rr::Name;
#[cfg(any(test, feature = "relay-search"))]
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};

mod address;
pub(crate) mod roles;
mod scope;

use address::seed_address;

use crate::dns::Lifetime;

/// Explicit in-memory discovery inputs. Construction does not query DNS or bootstrap.
/// Application startup, not the carrier, is responsible for loading OS configuration.
#[derive(Clone, Debug)]
pub struct DiscoveryConfig {
    seeds: Box<[(PeerId, Multiaddr)]>,
    nameservers: Box<[SocketAddr]>,
}

impl DiscoveryConfig {
    /// Validates counts before deduplication, seed grammar, identities and numeric resolvers.
    /// Names must be absolute; ASCII case is normalized. Numeric seeds use strict discovery
    /// scope, and the 256-byte limit includes the expected peer suffix even when omitted.
    /// Explicit private/loopback nameservers remain supported. No system defaults are consulted.
    pub fn new(
        mut seeds: Vec<(PeerId, Multiaddr)>,
        mut nameservers: Vec<SocketAddr>,
    ) -> io::Result<Self> {
        if !(1..=4).contains(&seeds.len()) {
            return Err(invalid(
                "discovery.seeds must contain one to four descriptors",
            ));
        }
        if !(1..=4).contains(&nameservers.len()) {
            return Err(invalid(
                "discovery.nameservers must contain one to four endpoints",
            ));
        }
        for (peer, address) in &mut seeds {
            *address = seed_address(*peer, address)?;
        }
        for endpoint in &nameservers {
            if !usable(*endpoint) {
                return Err(invalid(
                    "discovery.nameservers contains an unusable endpoint",
                ));
            }
        }
        // At most four elements: reuse the input storage and preserve preference order.
        for index in (0..seeds.len()).rev() {
            if seeds[..index].contains(&seeds[index]) {
                seeds.remove(index);
            }
        }
        for index in (0..nameservers.len()).rev() {
            if nameservers[..index].contains(&nameservers[index]) {
                nameservers.remove(index);
            }
        }
        Ok(Self {
            seeds: seeds.into_boxed_slice(),
            nameservers: nameservers.into_boxed_slice(),
        })
    }

    pub(crate) fn validate_identities(&self, local: PeerId, allowed: &[PeerId]) -> io::Result<()> {
        if allowed.contains(&local) {
            return Err(invalid(
                "discovery application and local identities must be distinct",
            ));
        }
        if self
            .seeds
            .iter()
            .any(|(peer, _)| *peer == local || allowed.contains(peer))
        {
            return Err(invalid(
                "discovery seed, application and local identities must be distinct",
            ));
        }
        Ok(())
    }

    pub(crate) fn nameservers(&self) -> &[SocketAddr] {
        &self.nameservers
    }

    /// Seed peers only; their addresses stay discovery reservations, never dial authority.
    pub(crate) fn seed_peers(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.seeds.iter().map(|(peer, _)| *peer)
    }

    #[cfg(any(test, feature = "relay-search"))]
    pub(crate) fn seed_descriptors(&self) -> impl Iterator<Item = &(PeerId, Multiaddr)> {
        self.seeds.iter()
    }

    fn is_seed(&self, peer: &PeerId) -> bool {
        self.seeds.iter().any(|(seed, _)| seed == peer)
    }

    /// Collection is specified for one seed query only.
    #[cfg(any(test, feature = "relay-search"))]
    pub(crate) fn seed_count(&self) -> usize {
        self.seeds.len()
    }
}

/// Retains the descriptors as infrastructure reservations, never application authority.
/// The later discovery owner will consume these same bounded descriptors.
pub(crate) struct State {
    pub(crate) lifetime: Lifetime,
    config: DiscoveryConfig,
}

impl State {
    pub(crate) fn new(config: DiscoveryConfig, lifetime: Lifetime) -> Self {
        Self { lifetime, config }
    }

    pub(crate) fn is_seed(&self, peer: &PeerId) -> bool {
        self.config.is_seed(peer)
    }

    #[cfg(any(test, feature = "relay-search"))]
    pub(crate) fn seed_at(&self, index: usize) -> Option<(PeerId, Multiaddr)> {
        let (peer, address) = self.config.seeds.get(index)?;
        address
            .clone()
            .with_p2p(*peer)
            .ok()
            .map(|address| (*peer, address))
    }

    /// Delegates to the retained configuration; seeds stay crate-private.
    #[cfg(any(test, feature = "relay-search"))]
    pub(crate) fn seed_peers(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.config.seed_peers()
    }

    /// Delegates to the retained configuration; collection allows one seed.
    #[cfg(any(test, feature = "relay-search"))]
    pub(crate) fn seed_count(&self) -> usize {
        self.config.seed_count()
    }

    pub(crate) fn seed_address(&self, peer: PeerId) -> Option<&Multiaddr> {
        self.config
            .seeds
            .iter()
            .find_map(|(seed, address)| (*seed == peer).then_some(address))
    }
}

/// At most two retained referral records per collection operation.
#[cfg(any(test, feature = "relay-search"))]
pub(crate) const REFERRAL_LIMIT: usize = 2;

/// A typed seed-referral record. The carrier reports these to the application;
/// collection itself never dials a referred peer.
#[cfg(any(test, feature = "relay-search"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Referral {
    pub(crate) peer: PeerId,
    pub(crate) endpoint: SocketAddr,
}

/// Accepts exactly one `/ip4/<addr>/tcp/<port>` pair, with an absent `/p2p/`
/// suffix or exactly the referred peer's suffix, and a usable nonzero port.
/// The address must pass the conservative `discovery_ip_allowed` scope, so
/// loopback, RFC1918, shared, link-local, special and documentation ranges
/// are all rejected; collection records strictly public endpoints only.
#[cfg(any(test, feature = "relay-search"))]
pub(crate) fn canonical_public_ipv4_tcp(
    address: &Multiaddr,
    expected: PeerId,
) -> Option<SocketAddr> {
    let mut parts = address.iter();
    let Protocol::Ip4(ip) = parts.next()? else {
        return None;
    };
    let Protocol::Tcp(port) = parts.next()? else {
        return None;
    };
    if port == 0 || !scope::discovery_ip_allowed(ip.into()) {
        return None;
    }
    match parts.next() {
        None => {}
        Some(Protocol::P2p(peer)) if peer == expected => {}
        _ => return None,
    }
    if parts.next().is_some() {
        return None;
    }
    Some(SocketAddr::new(ip.into(), port))
}

pub(crate) fn absolute_name(value: &str) -> io::Result<Name> {
    if !value.ends_with('.') || value.len() > 253 || !value.is_ascii() {
        return Err(invalid("discovery DNS names must be absolute ASCII names"));
    }
    let name = Name::from_ascii(value)
        .map_err(|_| invalid("discovery DNS name is invalid"))?
        .to_lowercase();
    // The lowercased name must still match the input spelling, ignoring case,
    // so an otherwise non-canonical spelling is refused.
    if name.num_labels() == 0 || !name.to_ascii().eq_ignore_ascii_case(value) {
        return Err(invalid("discovery DNS name is not canonical"));
    }
    Ok(name)
}

fn usable(endpoint: SocketAddr) -> bool {
    if endpoint.port() == 0 || endpoint.ip().is_unspecified() || endpoint.ip().is_multicast() {
        return false;
    }
    match endpoint {
        SocketAddr::V4(endpoint) => !endpoint.ip().is_broadcast() && endpoint.ip().octets()[0] != 0,
        SocketAddr::V6(endpoint) => {
            endpoint.scope_id() == 0
                && endpoint.flowinfo() == 0
                && !endpoint.ip().is_unicast_link_local()
                && endpoint.ip().to_ipv4_mapped().is_none()
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod canonical_tests {
    use libp2p::identity::Keypair;

    use super::*;

    fn peer() -> PeerId {
        Keypair::generate_ed25519().public().to_peer_id()
    }

    fn address(value: &str) -> Multiaddr {
        value.parse().unwrap()
    }

    #[test]
    fn canonical_public_ipv4_tcp_accepts_only_scope_allowed_tuples() {
        let expected = peer();
        let other = peer();
        for value in [
            "/ip4/8.8.8.8/tcp/4001",
            "/ip4/1.1.1.1/tcp/1",
            "/ip4/223.255.255.255/tcp/65535",
            "/ip4/8.8.8.8/tcp/4001/p2p/PLACEHOLDER",
        ] {
            let value = value.replace("PLACEHOLDER", &expected.to_string());
            let address = address(&value);
            assert!(
                canonical_public_ipv4_tcp(&address, expected).is_some(),
                "{value}"
            );
        }
        for value in [
            "/ip4/127.0.0.1/tcp/4001",
            "/ip4/10.0.0.1/tcp/4001",
            "/ip4/172.16.0.1/tcp/4001",
            "/ip4/192.168.1.1/tcp/4001",
            "/ip4/100.64.0.1/tcp/4001",
            "/ip4/169.254.1.1/tcp/4001",
            "/ip4/192.0.2.1/tcp/4001",
            "/ip4/198.51.100.1/tcp/4001",
            "/ip4/203.0.113.1/tcp/4001",
            "/ip4/0.0.0.0/tcp/4001",
            "/ip4/224.0.0.1/tcp/4001",
            "/ip4/8.8.8.8/tcp/0",
            "/ip6/::1/tcp/4001",
            "/dns4/owned.example./tcp/4001",
            "/ip4/8.8.8.8/tcp/4001/p2p/PLACEHOLDER",
            "/ip4/8.8.8.8/tcp/4001/p2p/PLACEHOLDER/p2p/PLACEHOLDER",
        ] {
            let value = value.replace("PLACEHOLDER", &other.to_string());
            let address = address(&value);
            assert!(
                canonical_public_ipv4_tcp(&address, expected).is_none(),
                "{value}"
            );
        }
    }
}

#[cfg(test)]
mod address_tests;
#[cfg(test)]
mod scope_tests;
#[cfg(test)]
mod tests;
