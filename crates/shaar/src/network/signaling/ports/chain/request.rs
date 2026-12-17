//! The request bytes of the outer step: thin wrappers over the existing codec
//! builders with the chain's shifted tuple applied (leaf PORT-CHAIN).
//!
//! The internal port is the predecessor's granted external port and the
//! suggested external port is the key-ordered port that was requested at the
//! first gateway. The client of PCP is the predecessor's granted address while
//! the datagram leaves from the host's own address. Nothing is invented here.

use std::net::IpAddr;

use crate::network::signaling::ports::mapping::{natpmp, pcp};

/// The PCP MAP request of the outer step.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[must_use]
pub(crate) fn pcp(
    client: IpAddr,
    nonce: &pcp::Nonce,
    internal: u16,
    suggested: u16,
    lifetime: u32,
) -> [u8; 60] {
    pcp::map_request(client, nonce, internal, suggested, lifetime)
}

/// The NAT-PMP map request of the outer step; it carries no client field.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[must_use]
pub(crate) fn natpmp(internal: u16, suggested: u16, lifetime: u32) -> [u8; 12] {
    natpmp::map_request(internal, suggested, lifetime)
}
