// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! The address policy applied to the warm-start endpoint cache.
//!
//! The cache file is UNTRUSTED input, and the SAME policy filters on both
//! SAVE and LOAD: an address the policy rejects is never written and is
//! silently dropped (and counted) when read back. `PublicOnly` is the
//! production value.

use std::net::SocketAddrV4;

/// Which addresses the cache may hold. No serde is derived: the policy is
/// a compile-time choice, never read from disk.
#[allow(dead_code)] // wired by leaf B2
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddressPolicy {
    /// Only globally reachable (public) IPv4 addresses.
    PublicOnly,
    /// Test-only: also accepts loopback, for future loopback tests.
    #[cfg(test)]
    AllowLoopback,
}

impl AddressPolicy {
    /// Whether `address` may enter the cache. Port 0 is never accepted.
    #[allow(dead_code)] // wired by leaf B2
    pub(crate) fn accepts(&self, address: SocketAddrV4) -> bool {
        if address.port() == 0 {
            return false;
        }
        let ip = address.ip();
        #[cfg(test)]
        if matches!(self, Self::AllowLoopback) && ip.is_loopback() {
            return true;
        }
        let [a, b, c, _] = ip.octets();
        // Special-use / reserved ranges, checked as a clear chain of byte
        // comparisons; everything else is accepted.
        !(a == 0
            || a == 10
            || a == 127
            || a >= 224
            || (a == 100 && (64..=127).contains(&b))
            || (a == 169 && b == 254)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && (b == 168 || (b == 0 && c == 2)))
            || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
            || (a == 203 && b == 0 && c == 113))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn socket(octets: [u8; 4], port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::from(octets), port)
    }

    /// Table-driven boundary test over the exact special-use range edges
    /// for `PublicOnly`, plus port-0 refusal and loopback spot checks.
    #[test]
    fn public_only_boundary_table() {
        let rejected: [([u8; 4], u16); 17] = [
            ([10, 0, 0, 1], 6881),
            ([172, 16, 0, 1], 6881),
            ([172, 31, 255, 255], 6881),
            ([192, 168, 1, 1], 6881),
            ([100, 64, 0, 1], 6881),
            ([100, 127, 255, 255], 6881),
            ([169, 254, 1, 1], 6881),
            ([127, 0, 0, 1], 6881),
            ([0, 0, 0, 0], 6881),
            ([224, 0, 0, 1], 6881),
            ([255, 255, 255, 255], 6881),
            ([192, 0, 2, 1], 6881),
            ([198, 51, 100, 1], 6881),
            ([203, 0, 113, 1], 6881),
            ([198, 18, 0, 1], 6881),
            ([198, 19, 255, 255], 6881),
            ([240, 0, 0, 1], 6881),
        ];
        for (octets, port) in rejected {
            assert!(
                !AddressPolicy::PublicOnly.accepts(socket(octets, port)),
                "expected rejection: {octets:?}:{port}"
            );
        }
        let kept: [([u8; 4], u16); 8] = [
            ([172, 32, 0, 1], 6881),
            ([100, 128, 0, 1], 6881),
            ([198, 20, 0, 1], 6881),
            ([8, 8, 8, 8], 6881),
            ([93, 184, 216, 34], 6881),
            ([100, 63, 255, 255], 6881),
            ([172, 15, 255, 255], 6881),
            ([223, 255, 255, 255], 6881),
        ];
        for (octets, port) in kept {
            assert!(
                AddressPolicy::PublicOnly.accepts(socket(octets, port)),
                "expected acceptance: {octets:?}:{port}"
            );
        }
        // 192.168/16 lower edge and the range above the last byte.
        assert!(!AddressPolicy::PublicOnly.accepts(socket([192, 168, 0, 0], 6881)));
        assert!(!AddressPolicy::PublicOnly.accepts(socket([240, 255, 255, 255], 6881)));
        // Port 0 is never accepted, even for a public address.
        assert!(!AddressPolicy::PublicOnly.accepts(socket([8, 8, 8, 8], 0)));
    }

    /// `AllowLoopback` accepts loopback but still rejects other private
    /// ranges (spot checks; test-only variant).
    #[test]
    fn allow_loopback_only_relaxes_loopback() {
        assert!(AddressPolicy::AllowLoopback.accepts(socket([127, 0, 0, 1], 6881)));
        assert!(!AddressPolicy::AllowLoopback.accepts(socket([10, 0, 0, 1], 6881)));
    }
}
