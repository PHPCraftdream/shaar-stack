#![forbid(unsafe_code)]
//! Bounded libp2p carrier building blocks; no application data routing policy here.
//!
//! Encrypted QUIC datagrams are opaque. Signaling-only enforcement belongs to the
//! trusted Noq packetization boundary, not inspection of this codec's payload.

mod bridge;
mod carrier;
mod discovery;
mod dns;
mod executor;
mod packet;
#[path = "carrier/relay/server/mod.rs"]
pub mod relay_server;

pub use bridge::{
    HIT_TRANSPORT_ID, HitCounts, HitHandle, HitSilence, HitTransport, PUNCH_MAGIC, PunchInbound,
    PunchPort, PunchSender, Reject, SignalingPump, SignalingTransport, hit_custom_addr,
    hit_endpoint,
};
#[cfg(any(test, feature = "relay-search"))]
pub use carrier::DiscoveredRelay;
pub use carrier::{Carrier, CarrierHandle, Link, Received, RelayAddr, RelayLease, Route};
pub use discovery::DiscoveryConfig;
pub use executor::{ExecutorHandle, OwnedExecutor};
pub use packet::{CONTROL_PROTOCOL, Datagram, DatagramCodec, MAX_DATAGRAM};
