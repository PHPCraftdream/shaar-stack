// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

mod composition;
pub(in crate::native_discovery::runtime::owner) mod connect;
mod lifecycle;
mod records;
mod recovery;
mod status;

use super::endpoint::{NativeDiscoveredEndpoint, NativeEndpointError};
use super::options::NativeDiscoveryOptions;
use super::tests::fixture::LoopbackPeer;
use crate::identity::Identity;
use crate::network::{Allowlist, Limits};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::net::UdpSocket;

pub(in crate::native_discovery::runtime::owner) const RECORD_WALL_US: i64 = 1_800_000_000_000_000;

pub(in crate::native_discovery::runtime::owner) async fn bind_controlled(
    native_port: u16,
    options: NativeDiscoveryOptions,
) -> Result<NativeDiscoveredEndpoint, NativeEndpointError> {
    NativeDiscoveredEndpoint::bind_with_discovery_controlled(
        SocketAddr::from(loopback_v4(native_port)),
        Allowlist::default(),
        Limits::new(4).expect("session limit"),
        options,
        crate::native_discovery::runtime::clock::TestClock::new(RECORD_WALL_US),
    )
    .await
}

fn loopback_v4(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
}

fn identity() -> Identity {
    Identity::from_seed([0x61; 32])
}

pub(in crate::native_discovery::runtime::owner) fn peer_v4(peer: &LoopbackPeer) -> SocketAddrV4 {
    match peer.address {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => panic!("loopback peer must bind IPv4"),
    }
}

/// Lowest port of the private test range: 20000 sits below the Windows dynamic range
/// (49152-65535) and the Linux default ephemeral range (32768-60999), so ordinary OS
/// port assignment never competes for these numbers.
const RESERVED_PORT_BASE: u16 = 20_000;
/// The range spans this many ports; the cursor wraps once the last one is handed out.
const RESERVED_PORT_SPAN: u16 = 10_000;
/// Process-wide cursor: offsets into the private range, one reservation per increment.
static RESERVED_PORT_CURSOR: AtomicU32 = AtomicU32::new(0);

/// A loopback UDP port for the rare test that must know the number before the bind. The
/// process-wide cursor hands out every range number once before it wraps, so two
/// reservations never overlap on one number, and a probe binds the number right now,
/// releasing the socket only when this function returns. An outside process can still
/// take the number between this return and the real bind; that window cannot be closed
/// without holding the socket. A number that is occupied right now is skipped by
/// advancing the cursor, never by waiting.
pub(in crate::native_discovery::runtime::owner) async fn reserved_port() -> u16 {
    loop {
        let cursor = RESERVED_PORT_CURSOR.fetch_add(1, Ordering::Relaxed);
        let offset = cursor % u32::from(RESERVED_PORT_SPAN);
        let port = RESERVED_PORT_BASE + u16::try_from(offset).expect("offset inside the range");
        let probe = match UdpSocket::bind(loopback_v4(port)).await {
            Ok(probe) => probe,
            Err(_) => continue,
        };
        drop(probe);
        return port;
    }
}

pub(in crate::native_discovery::runtime::owner) fn options(
    dht_port: u16,
    bootstrap: SocketAddrV4,
) -> NativeDiscoveryOptions {
    NativeDiscoveryOptions::new(identity(), loopback_v4(dht_port), &[bootstrap])
        .expect("valid discovery options")
}

pub(in crate::native_discovery::runtime::owner) async fn bind(
    native_port: u16,
    options: NativeDiscoveryOptions,
) -> Result<NativeDiscoveredEndpoint, NativeEndpointError> {
    NativeDiscoveredEndpoint::bind_with_discovery(
        SocketAddr::from(loopback_v4(native_port)),
        Allowlist::default(),
        Limits::new(4).expect("session limit"),
        options,
    )
    .await
}

#[tokio::test]
async fn reserved_port_hands_out_a_thousand_distinct_in_range_numbers() {
    let mut reserved = std::collections::HashSet::with_capacity(1000);
    for _ in 0..1000 {
        let port = reserved_port().await;
        assert!(
            (RESERVED_PORT_BASE..RESERVED_PORT_BASE + RESERVED_PORT_SPAN).contains(&port),
            "reservation outside the private range: {port}"
        );
        assert!(
            reserved.insert(port),
            "the cursor repeated {port} within one thousand reservations"
        );
    }
    assert_eq!(reserved.len(), 1000);
}
