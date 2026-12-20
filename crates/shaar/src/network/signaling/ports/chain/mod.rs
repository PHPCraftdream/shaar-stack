//! Composing the mapping request to the next gateway of a NAT chain (leaf
//! PORT-CHAIN, request half).
//!
//! [`next_gateway`] asks the OUTER router R2 of the chain H -> R1 -> R2 -> WAN
//! for a mapping whose internal target is the PREDECESSOR's granted tuple A:p1,
//! never this host's own tuple: the first gateway R1 granted A:p1 and the leaf-A
//! walk observed R2 at `hop`. The client the outer request claims is A and the
//! datagram leaves from the host's own address facing R1, which R1 translates
//! to A. No address and no port is guessed: the internal port is the inner
//! grant's external port, the suggested external port is the key-ordered `port`
//! that was requested at R1, and a silent hop is never skipped. Only IPv4 is
//! composed. The caller (leaf C) owns the wiring into the product.

#[cfg(test)]
mod driver_tests;
mod keeper;
#[cfg(test)]
mod keeper_tests;
mod outcome;
mod request;
#[cfg(test)]
mod tests;

// Consumed by the publication wiring of leaf C3.
#[allow(unused_imports)]
pub(crate) use keeper::{ChainKeeper, ChainState};
pub(crate) use outcome::{AttemptBudget, ChainGrant, ChainOutcome, OuterGateway};

use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

use super::{
    mapping::{
        EXTERNAL_BUDGET, GATEWAY_PORT, Gateway, MapError, Mapping, MappingDetails, Protocol,
        natpmp, pcp, upnp,
    },
    trace::{Hop, HopClass, classify},
};

/// Why one protocol attempt ended.
#[derive(Debug)]
enum Attempt<T> {
    /// The decoder accepted this answer.
    Done(T),
    /// Silence, or only datagrams the decoder rejects, until the deadline: the
    /// next protocol may be tried.
    Pass,
    /// The packet or byte budget is spent.
    Spent,
    /// The socket failed.
    Io,
}

/// The counted spend of one outer step.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[derive(Default)]
struct Spend {
    packets: u32,
    bytes: u32,
}

impl Spend {
    fn spent(&self, budget: &AttemptBudget) -> bool {
        self.packets >= budget.max_packets || self.bytes >= budget.max_out_bytes
    }

    fn admits(&self, budget: &AttemptBudget, length: usize) -> bool {
        self.packets < budget.max_packets
            && u64::from(self.bytes) + u64::try_from(length).unwrap_or(u64::MAX)
                <= u64::from(budget.max_out_bytes)
    }

    fn record(&mut self, length: usize) {
        self.packets += 1;
        self.bytes = self
            .bytes
            .saturating_add(u32::try_from(length).unwrap_or(u32::MAX));
    }
}

/// Asks the outer gateway R2, observed by the leaf-A walk at `hop`, for a
/// mapping whose internal target is the inner grant's tuple (A:p1): PCP, then
/// NAT-PMP, then UPnP. An explicit refusal stops the step; only unsupported
/// version and silence permit the next protocol. `port` is the key-ordered port
/// that was requested at R1 and is suggested to R2 as the external port; the
/// granted port is recorded as the grant says. `nonce` is injected so the
/// request bytes are deterministic.
/// cancel-safe: yes — a cancelled call may leave a mapping that the gateway expires.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
pub(crate) async fn next_gateway(
    first: Gateway,
    inner: &Mapping,
    port: u16,
    hop: Option<Hop>,
    lifetime: Duration,
    budget: AttemptBudget,
    nonce: pcp::Nonce,
) -> ChainOutcome {
    // Pure validation; nothing is sent before every input is accepted.
    let Some(lease) = inner.details.lease_deadline else {
        return ChainOutcome::NoHop; // the inner grant carries no live lease
    };
    if lease <= Instant::now() {
        return ChainOutcome::NoHop; // the inner grant has expired
    }
    // The client of the outer request is A, the address R1 granted; a grant
    // without a named external address is never extended by guessing.
    let Some(IpAddr::V4(client)) = inner.external_ip else {
        return ChainOutcome::NoHop;
    };
    let Some(hop) = hop else {
        return ChainOutcome::NoHop; // the walk kept no hop to ask
    };
    let hop = match validate_hop(hop.addr, &first, client) {
        Ok(hop) => hop,
        Err(outcome) => return outcome,
    };
    // Leaf A keeps IPv4 hops only, so an IPv6 hop cannot arrive; the chain is
    // IPv4 only and never touches IPv6.
    let p1 = inner.external_port;
    let outer = OuterGateway {
        address: SocketAddr::new(IpAddr::V4(hop), GATEWAY_PORT),
        upnp: SocketAddr::new(IpAddr::V4(hop), upnp::SSDP_PORT),
        bind: first.local,
        client: IpAddr::V4(client),
    };
    // Tests reach a loopback fake through the budget; the product never sets it, and the grant
    // still names the validated hop.
    #[cfg(test)]
    let (contact, upnp_contact) = budget.contact.unwrap_or((outer.address, outer.upnp));
    #[cfg(not(test))]
    let (contact, upnp_contact) = (outer.address, outer.upnp);
    let socket = match UdpSocket::bind((outer.bind, 0)).await {
        Ok(socket) => socket,
        // The host can no longer send from its own facing address.
        Err(_) => return ChainOutcome::Unsupported,
    };
    if socket.connect(contact).await.is_err() {
        return ChainOutcome::Unsupported;
    }
    let seconds = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
    let mut spend = Spend::default();
    // Each UDP protocol gets a third of the window: PCP the first, NAT-PMP the
    // second; an attempt that ends early hands its unused time on, and UPnP
    // keeps whatever is left until the shared deadline.
    let started = Instant::now();
    let third = budget
        .deadline
        .checked_duration_since(started)
        .unwrap_or(Duration::ZERO)
        / 3;
    let pcp_budget = AttemptBudget {
        deadline: started + third,
        ..budget
    };
    let natpmp_budget = AttemptBudget {
        deadline: started + third + third,
        ..budget
    };
    // PCP first: the client field claims A while the datagram leaves from the
    // host's own address, which R1 translates to A on the transit link.
    let request = request::pcp(outer.client, &nonce, p1, port, seconds);
    match attempt_udp(&socket, &request, &pcp_budget, &mut spend, |bytes| {
        pcp::decode(bytes, &nonce, p1)
    })
    .await
    {
        Attempt::Done(pcp::Reply::Granted(granted)) => {
            return mapped(&first, &outer, pcp_mapping(p1, granted, nonce), inner);
        }
        Attempt::Done(pcp::Reply::Refused(code)) => {
            return ChainOutcome::Refused {
                protocol: Protocol::Pcp,
                code: u16::from(code),
            };
        }
        // Unsupported version is the only PCP end that permits NAT-PMP.
        Attempt::Done(pcp::Reply::NatPmpOnly) | Attempt::Pass => {}
        Attempt::Spent => return ChainOutcome::NoMappingService,
        Attempt::Io => return ChainOutcome::Unsupported,
    }
    // NAT-PMP carries no client field: its internal address is the packet
    // source after R1's translation, so only the internal port field is p1.
    let request = request::natpmp(p1, port, seconds);
    match attempt_udp(&socket, &request, &natpmp_budget, &mut spend, |bytes| {
        natpmp::decode_map(bytes, p1)
    })
    .await
    {
        Attempt::Done(Ok(granted)) => {
            let external = external_address(&socket, &budget, &mut spend).await;
            return mapped(
                &first,
                &outer,
                natpmp_mapping(p1, granted, external, nonce),
                inner,
            );
        }
        Attempt::Done(Err(code)) => {
            return ChainOutcome::Refused {
                protocol: Protocol::NatPmp,
                code,
            };
        }
        Attempt::Spent => return ChainOutcome::NoMappingService,
        Attempt::Io => return ChainOutcome::Unsupported,
        Attempt::Pass => {}
    }
    // UPnP is tried last: the SSDP search, the description and the SOAP actions
    // all live at the hop address, and the SOAP client names A.
    if spend.spent(&budget) {
        return ChainOutcome::NoMappingService;
    }
    let Some(left) = budget.deadline.checked_duration_since(Instant::now()) else {
        return ChainOutcome::SilentHop;
    };
    match upnp::map(
        upnp_contact,
        outer.bind,
        outer.client,
        (p1, port),
        lifetime,
        left,
    )
    .await
    {
        Ok((igd, external_port, external_ip, lease)) => {
            let mapping = Mapping {
                protocol: Protocol::Upnp,
                internal_port: p1,
                external_port,
                external_ip,
                lifetime,
                details: MappingDetails {
                    lease_deadline: lease,
                    nonce: [0; 12],
                    igd: Some(Arc::new(igd)),
                },
            };
            mapped(&first, &outer, mapping, inner)
        }
        Err(MapError::Refused(code)) => ChainOutcome::Refused {
            protocol: Protocol::Upnp,
            code,
        },
        // The gateway spoke but offers no mapping service this chain can use.
        Err(MapError::Unsupported) => ChainOutcome::NoMappingService,
        // Only silence is silence; a spoken-but-unusable answer is not a silent hop.
        Err(MapError::Silent) => ChainOutcome::SilentHop,
        Err(_) => ChainOutcome::Unsupported,
    }
}

/// The pure hop validation: no socket exists yet when it refuses. A public hop
/// ends the chain at the public boundary; an other-class or link-local hop is
/// ambiguous, as is a hop equal to the first gateway or to the inner address.
/// A link-local hop is accepted only when the OS itself names it on-link; the
/// only on-link address this layer sees is the first gateway, which the
/// equality refusal above already rejects — leaf C may name more.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
fn validate_hop(
    hop: Ipv4Addr,
    first: &Gateway,
    client: Ipv4Addr,
) -> Result<Ipv4Addr, ChainOutcome> {
    if IpAddr::V4(hop) == first.address.ip() || hop == client {
        return Err(ChainOutcome::Ambiguous);
    }
    match classify(hop) {
        HopClass::Public => Err(ChainOutcome::PublicBoundary(hop)),
        HopClass::Other | HopClass::LinkLocal => Err(ChainOutcome::Ambiguous),
        HopClass::Private | HopClass::Shared => Ok(hop),
    }
}

/// Sends `request` and resends it with doubling waits until a datagram that
/// `decode` accepts arrives, the budget is spent, or the deadline passes;
/// datagrams that `decode` rejects are ignored. The same shape as the mapper's
/// exchange, with the counted budget of the chain around it.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
async fn attempt_udp<T>(
    socket: &UdpSocket,
    request: &[u8],
    budget: &AttemptBudget,
    spend: &mut Spend,
    decode: impl Fn(&[u8]) -> Option<T>,
) -> Attempt<T> {
    let mut buffer = [0_u8; 128];
    let mut wait = budget.first_wait;
    loop {
        if spend.spent(budget) || !spend.admits(budget, request.len()) {
            return Attempt::Spent;
        }
        if Instant::now() >= budget.deadline {
            return Attempt::Pass;
        }
        if socket.send(request).await.is_err() {
            return Attempt::Io;
        }
        spend.record(request.len());
        let until = budget.deadline.min(Instant::now() + wait);
        loop {
            match timeout_at(until, socket.recv(&mut buffer)).await {
                Ok(Ok(length)) => {
                    if let Some(answer) = decode(&buffer[..length]) {
                        return Attempt::Done(answer);
                    }
                }
                // An ICMP error from a router with no mapping service.
                Ok(Err(error))
                    if matches!(
                        error.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused
                    ) =>
                {
                    return Attempt::Pass;
                }
                Ok(Err(_)) => return Attempt::Io,
                Err(_) => break,
            }
        }
        wait = wait.saturating_mul(2);
    }
}

/// The best-effort external-address query that follows a NAT-PMP grant.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
async fn external_address(
    socket: &UdpSocket,
    budget: &AttemptBudget,
    spend: &mut Spend,
) -> Option<Ipv4Addr> {
    if spend.spent(budget) || !spend.admits(budget, 2) {
        return None;
    }
    let request = natpmp::external_address_request();
    if socket.send(&request).await.is_err() {
        return None;
    }
    spend.record(request.len());
    let mut buffer = [0_u8; 128];
    let until = budget.deadline.min(Instant::now() + EXTERNAL_BUDGET);
    loop {
        match timeout_at(until, socket.recv(&mut buffer)).await {
            Ok(Ok(length)) => {
                if let Some(Ok(ip)) = natpmp::decode_external(&buffer[..length]) {
                    return Some(ip);
                }
            }
            Ok(Err(_)) | Err(_) => return None,
        }
    }
}

/// The PCP grant of the outer step.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
fn pcp_mapping(internal: u16, granted: pcp::Granted, nonce: pcp::Nonce) -> Mapping {
    let lifetime = Duration::from_secs(u64::from(granted.lifetime));
    Mapping {
        protocol: Protocol::Pcp,
        internal_port: internal,
        external_port: granted.external_port,
        external_ip: Some(granted.external_ip).filter(|ip| !ip.is_unspecified()),
        lifetime,
        details: MappingDetails {
            lease_deadline: Some(Instant::now() + lifetime),
            nonce,
            igd: None,
        },
    }
}

/// The NAT-PMP grant of the outer step.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
fn natpmp_mapping(
    internal: u16,
    granted: natpmp::Granted,
    external: Option<Ipv4Addr>,
    nonce: pcp::Nonce,
) -> Mapping {
    let lifetime = Duration::from_secs(u64::from(granted.lifetime));
    Mapping {
        protocol: Protocol::NatPmp,
        internal_port: internal,
        external_port: granted.external_port,
        external_ip: external.map(IpAddr::V4),
        lifetime,
        details: MappingDetails {
            lease_deadline: Some(Instant::now() + lifetime),
            nonce,
            igd: None,
        },
    }
}

/// Both grants, ordered inside-out: the inner grant first, unchanged.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
fn mapped(
    first: &Gateway,
    outer: &OuterGateway,
    outer_mapping: Mapping,
    inner: &Mapping,
) -> ChainOutcome {
    ChainOutcome::Mapped {
        depth: 2,
        grants: vec![
            ChainGrant {
                gateway: first.address,
                client: first.local,
                mapping: inner.clone(),
            },
            ChainGrant {
                gateway: outer.address,
                client: outer.client,
                mapping: outer_mapping,
            },
        ],
    }
}
