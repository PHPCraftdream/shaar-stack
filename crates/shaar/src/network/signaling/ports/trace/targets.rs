//! The trace destinations of the chain walk (leaf TRACE-2): the IPv4 anycast addresses
//! of three root name servers from the IANA root hints file, run by independent
//! non-profit operators. The owner decision of 2026-12-20 names stable, neutral,
//! worldwide services as the trace destination; NTP is left out on purpose (pool
//! addresses rotate behind DNS). IP literals only: nothing here resolves a name, and
//! one granted mapping episode probes exactly one destination with four small UDP
//! probes.

use std::net::{Ipv4Addr, SocketAddrV4};

/// The K root server (RIPE NCC), first in the rotation.
pub(crate) const K_ROOT: Ipv4Addr = Ipv4Addr::new(193, 0, 14, 129);
/// The I root server (Netnod).
pub(crate) const I_ROOT: Ipv4Addr = Ipv4Addr::new(192, 36, 148, 17);
/// The F root server (ISC).
pub(crate) const F_ROOT: Ipv4Addr = Ipv4Addr::new(192, 5, 5, 241);
/// The DNS port every destination is probed on.
pub(crate) const TARGET_PORT: u16 = 53;

/// The destinations in the rotation order K, I, F.
pub(crate) const TARGETS: [Ipv4Addr; 3] = [K_ROOT, I_ROOT, F_ROOT];

/// The destination of one granted mapping episode: generation 1 walks toward the K
/// root, then I, F, and back to K (`index = (generation - 1) modulo 3`); the port is
/// always [`TARGET_PORT`].
#[must_use]
pub(crate) fn trace_destination(generation: u64) -> SocketAddrV4 {
    let index = (generation.saturating_sub(1) % 3) as usize;
    SocketAddrV4::new(TARGETS[index], TARGET_PORT)
}

#[cfg(test)]
mod tests {
    use super::super::hop::{HopClass, classify};
    use super::{F_ROOT, I_ROOT, K_ROOT, TARGET_PORT, TARGETS, trace_destination};

    #[test]
    fn test_targets_are_exactly_k_i_f() {
        assert_eq!(TARGETS, [K_ROOT, I_ROOT, F_ROOT]);
    }

    #[test]
    fn test_targets_are_distinct_and_public() {
        assert_ne!(K_ROOT, I_ROOT);
        assert_ne!(I_ROOT, F_ROOT);
        assert_ne!(K_ROOT, F_ROOT);
        for target in TARGETS {
            assert!(matches!(classify(target), HopClass::Public));
        }
    }

    #[test]
    fn test_the_generation_picks_the_target() {
        assert_eq!(
            trace_destination(1),
            SocketAddrV4::new(K_ROOT, TARGET_PORT)
        );
        assert_eq!(
            trace_destination(2),
            SocketAddrV4::new(I_ROOT, TARGET_PORT)
        );
        assert_eq!(
            trace_destination(3),
            SocketAddrV4::new(F_ROOT, TARGET_PORT)
        );
        assert_eq!(
            trace_destination(4),
            SocketAddrV4::new(K_ROOT, TARGET_PORT)
        );
    }

    #[test]
    fn test_the_target_port_is_dns() {
        for generation in 1..=4u64 {
            assert_eq!(trace_destination(generation).port(), TARGET_PORT);
        }
    }
}
