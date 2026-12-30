//! The places of a relay for inbound connections.

use std::net::{IpAddr, Ipv6Addr};

use libp2p::swarm::ConnectionId;

pub(super) const INBOUND_PLACES: usize = 32;
/// Places that the handshakes of one source hold at once: a source that says nothing leaves the
/// rest to the others. An established connection no longer counts.
const HANDSHAKES_PER_SOURCE: usize = INBOUND_PLACES / 4;

#[derive(Clone, Copy)]
struct Place {
    id: ConnectionId,
    /// The source of a handshake that has not ended.
    handshake: Option<IpAddr>,
}

/// Inbound handshakes plus established inbound connections. Keeping established IDs charged
/// prevents connection churn from outrunning the executor's bounded task group; the fixed array
/// makes a refusal free of allocations.
pub(super) struct Places([Option<Place>; INBOUND_PLACES]);

impl Places {
    pub(super) fn new() -> Self {
        Self([None; INBOUND_PLACES])
    }

    /// Takes a place for a handshake from `source`; `false` when none is left for it.
    pub(super) fn take(&mut self, id: ConnectionId, source: Option<IpAddr>) -> bool {
        let source = source.map(network);
        let same = |place: &&Place| source.is_some() && place.handshake == source;
        if self.0.iter().flatten().filter(same).count() >= HANDSHAKES_PER_SOURCE {
            return false;
        }
        let Some(free) = self.0.iter_mut().find(|place| place.is_none()) else {
            return false;
        };
        *free = Some(Place {
            id,
            handshake: source,
        });
        true
    }

    /// The handshake of `id` has ended well.
    pub(super) fn establish(&mut self, id: ConnectionId) {
        if let Some(place) = self.0.iter_mut().flatten().find(|place| place.id == id) {
            place.handshake = None;
        }
    }

    pub(super) fn release(&mut self, id: ConnectionId) {
        let held = |place: &&mut Option<Place>| place.is_some_and(|place| place.id == id);
        if let Some(place) = self.0.iter_mut().find(held) {
            *place = None;
        }
    }
}

/// What one caller can choose addresses from: the /64 of an IPv6 address, or the IPv4 address.
fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64)).into(),
        ip => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    #[test]
    fn one_source_holds_a_quarter_of_the_places_with_its_handshakes() {
        for (source, same, other) in [
            ("192.0.2.1", "::ffff:192.0.2.1", "192.0.2.2"),
            ("2001:db8:1:2::1", "2001:db8:1:2:ffff::9", "2001:db8:1:3::1"),
        ] {
            let mut places = Places::new();
            let mut ids = (0..).map(ConnectionId::new_unchecked);
            let first: Vec<_> = ids.by_ref().take(HANDSHAKES_PER_SOURCE).collect();
            for id in &first {
                assert!(places.take(*id, ip(source)));
            }
            assert!(!places.take(ids.next().unwrap(), ip(same)), "{source}");
            assert!(places.take(ids.next().unwrap(), ip(other)), "{source}");
            places.establish(first[0]);
            assert!(places.take(ids.next().unwrap(), ip(same)), "established");
            assert!(!places.take(ids.next().unwrap(), ip(source)));
            places.release(first[1]);
            assert!(places.take(ids.next().unwrap(), ip(source)), "released");
        }
    }

    #[test]
    fn all_sources_share_the_places_and_established_ones_keep_theirs() {
        let mut places = Places::new();
        for index in 0..INBOUND_PLACES {
            let id = ConnectionId::new_unchecked(index);
            assert!(places.take(id, ip("192.0.2.1")), "{index}");
            places.establish(id);
        }
        let next = ConnectionId::new_unchecked(INBOUND_PLACES);
        assert!(!places.take(next, ip("192.0.2.2")));
        places.release(ConnectionId::new_unchecked(3));
        assert!(places.take(next, ip("192.0.2.2")));
    }
}
