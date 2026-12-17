//! Typed outcomes and the attempt budget of one outer step of a NAT chain
//! (leaf PORT-CHAIN).

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use tokio::time::Instant;

use crate::network::signaling::ports::mapping::{FIRST_WAIT, Mapping, Protocol};

/// Where and as whom the outer gateway is asked.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OuterGateway {
    /// The observed hop address with the PCP and NAT-PMP port.
    pub(crate) address: SocketAddr,
    /// The observed hop address with the SSDP port.
    pub(crate) upnp: SocketAddr,
    /// The host's own address facing the first gateway; every socket binds to it.
    pub(crate) bind: IpAddr,
    /// The address the first gateway granted; the client the outer request claims.
    pub(crate) client: IpAddr,
}

/// One mapping of the chain with the gateway that granted it. Grants are ordered
/// inside-out: the inner grant first. The client is the address the mapping was
/// claimed from — the one `renew` and `release` of that hop must be called with.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainGrant {
    pub(crate) gateway: SocketAddr,
    /// The client address this hop's mapping was claimed from: for the inner hop
    /// the local address facing that gateway, for the outer hop the inner
    /// grant's external address.
    pub(crate) client: IpAddr,
    pub(crate) mapping: Mapping,
}

/// What one outer step of the chain learned. A partial grant is never `Mapped`:
/// `Mapped` carries every grant of the chain, ordered inside-out, and is never
/// claimed as a public endpoint.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ChainOutcome {
    /// No usable step: the walk kept no hop, or the inner grant is missing or expired.
    NoHop,
    /// The hop is globally routable; the chain ends at the public boundary.
    PublicBoundary(Ipv4Addr),
    /// The outer gateway answered nothing usable within the remaining time.
    SilentHop,
    /// The chain cannot be asked on this host or family; only IPv4 is composed.
    Unsupported,
    /// The hop is of a class the chain refuses to trust.
    Ambiguous,
    /// The outer gateway offers no mapping service, or the packet budget is spent.
    NoMappingService,
    /// The outer gateway refused explicitly in this protocol with this code.
    Refused { protocol: Protocol, code: u16 },
    /// Every grant of the chain is held, ordered inside-out.
    Mapped { depth: u8, grants: Vec<ChainGrant> },
}

/// The bounded attempt budget of one outer step: counters of the datagrams sent
/// and the bytes written, the first wait that doubles on every resend, and the
/// wall-clock deadline. Tests assert the counters and the outcomes, never a
/// duration.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct AttemptBudget {
    pub(crate) max_packets: u32,
    pub(crate) max_out_bytes: u32,
    pub(crate) first_wait: Duration,
    pub(crate) deadline: Instant,
    /// Tests only: loopback endpoints standing in for the hop's PCP/NAT-PMP and SSDP ports.
    #[cfg(test)]
    pub(crate) contact: Option<(SocketAddr, SocketAddr)>,
}

impl AttemptBudget {
    /// The production budget: at most 16 datagrams and 4096 bytes across PCP and
    /// NAT-PMP; the UPnP leg is gated by, but not counted into, it. The exchange's
    /// own first wait, and a deadline of eight of those waits.
    // Caller wiring is a later leaf; unused until then.
    #[allow(dead_code)]
    #[must_use]
    pub(crate) fn bounded() -> Self {
        Self {
            max_packets: 16,
            max_out_bytes: 4096,
            first_wait: FIRST_WAIT,
            deadline: Instant::now() + FIRST_WAIT * 8,
            #[cfg(test)]
            contact: None,
        }
    }
}
