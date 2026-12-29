//! Asking the gateway for a UDP port mapping (leaf PORT-1, owner decision of 2026-11-18).
//!
//! A device that binds its QUIC socket on a port of the fixed set ([`super`]) asks its gateway to
//! forward the same external port to it, so the endpoint it publishes is known in advance. Two
//! protocols are tried on the gateway's UDP port 5351: PCP (RFC 6887) first, and NAT-PMP
//! (RFC 6886) when the gateway answers a PCP request with "unsupported version" or not at all.
//! UPnP IGD ([`upnp`]) is the third, tried by [`map_any`] when both failed.
//! The gateway is a parameter: the caller finds it (the home router) and tests give a fake one.
//! One mapping is made and released by one call each; keeping it alive is the caller's task.

mod keeper;
pub(crate) mod natpmp;
pub(crate) mod pcp;
mod probe;
#[cfg(test)]
#[path = "tests/mod.rs"]
pub(crate) mod tests;
pub(crate) mod upnp;

pub use keeper::{DEFAULT_TIMING, Keeper, RouterMapping, State, Timing};
pub use pcp::{EpochObservation, PcpEpoch};
pub use probe::{
    AddressComparison, FactError, Gateway, MEASURE_BUDGET, MEASURE_LIFETIME, PcpAnnouncement,
    compare_router_vote, home_gateway, measure, measure_upnp, measure_within,
    query_natpmp_external, query_pcp_announce,
};

use std::{
    fmt,
    hash::{BuildHasher, RandomState},
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

/// The UDP port that PCP and NAT-PMP use on the gateway.
pub const GATEWAY_PORT: u16 = 5351;
/// Wait for the first answer; it doubles with every resend of the same request.
pub(crate) const FIRST_WAIT: Duration = Duration::from_millis(250);
/// Bound of the request for the external address that follows a NAT-PMP grant.
pub(crate) const EXTERNAL_BUDGET: Duration = Duration::from_millis(500);
/// Bound of the deletion of a mapping.
const RELEASE_BUDGET: Duration = Duration::from_millis(500);

/// The protocol that the gateway answered.
///
/// PCP and NAT-PMP use UDP port [`GATEWAY_PORT`]; UPnP is used as the final fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Pcp,
    NatPmp,
    Upnp,
}

impl Protocol {
    /// The token of the diagnostic lines.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Pcp => "pcp",
            Self::NatPmp => "nat-pmp",
            Self::Upnp => "upnp",
        }
    }
}

/// The transport of a port mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    const fn token(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        }
    }
}

/// A mapping that the gateway granted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// The protocol the gateway answered when granting this mapping.
    pub protocol: Protocol,
    /// The local port forwarded by the gateway.
    pub internal_port: u16,
    /// The transport forwarded by the gateway.
    pub transport: Transport,
    /// The external port the gateway assigned; it may differ from the one asked for.
    pub external_port: u16,
    /// The external address of the gateway when it told it.
    pub external_ip: Option<IpAddr>,
    /// How long the gateway keeps the mapping without a renewal. A UPnP mapping that the gateway
    /// only grants without a lease (a permanent one) reports the lifetime that was requested,
    /// although it has no expiry.
    pub lifetime: Duration,
    pub(crate) details: MappingDetails,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MappingDetails {
    /// The grant's expiry; `None` means that the gateway granted no expiry.
    pub(crate) lease_deadline: Option<Instant>,
    pub(crate) nonce: pcp::Nonce,
    /// The control endpoint of a UPnP mapping.
    pub(crate) igd: Option<Arc<upnp::Igd>>,
}

/// Why no mapping was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MapError {
    /// The gateway answered with this result code.
    Refused(u16),
    /// No answer in time, or nothing listens on the gateway's port.
    Silent,
    /// The gateway answered but offers no mapping service, or its answer cannot be used.
    Unsupported,
    /// The router returned an invalid reserved port.
    InvalidReservedPort,
    /// The mapping entry does not belong to this client.
    ForeignMapping,
    /// The mapping entry could not be verified.
    UnverifiableMapping,
    /// The socket failed.
    Io,
    /// The system names no home router.
    NoGateway,
}

impl MapError {
    /// How much the error says about the gateway; the more telling of two is reported.
    const fn weight(self) -> u8 {
        match self {
            Self::Refused(_) => 3,
            Self::Unsupported => 2,
            Self::InvalidReservedPort | Self::ForeignMapping | Self::UnverifiableMapping => 3,
            Self::Io => 1,
            Self::Silent | Self::NoGateway => 0,
        }
    }
}

impl fmt::Display for MapError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(code) => write!(out, "refused:{code}"),
            Self::Silent => out.write_str("silent"),
            Self::Unsupported => out.write_str("unsupported"),
            Self::InvalidReservedPort => out.write_str("invalid-reserved-port"),
            Self::ForeignMapping => out.write_str("foreign-mapping"),
            Self::UnverifiableMapping => out.write_str("unverifiable-mapping"),
            Self::Io => out.write_str("io"),
            Self::NoGateway => out.write_str("no-gateway"),
        }
    }
}

/// A fresh nonce from the random keys the standard library seeds its hashers with.
pub(crate) fn fresh_nonce() -> pcp::Nonce {
    let mut nonce = [0_u8; 12];
    nonce[..8].copy_from_slice(&RandomState::new().hash_one(0_u8).to_be_bytes());
    nonce[8..].copy_from_slice(&RandomState::new().hash_one(1_u8).to_be_bytes()[..4]);
    nonce
}

async fn socket_for(gateway: SocketAddr) -> Result<UdpSocket, MapError> {
    let any = match gateway {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let socket = UdpSocket::bind((any, 0)).await.map_err(|_| MapError::Io)?;
    // A connected socket only receives from the gateway.
    socket.connect(gateway).await.map_err(|_| MapError::Io)?;
    Ok(socket)
}

/// Sends `request` and resends it with doubling waits until a datagram that `decode` accepts
/// arrives or `deadline` passes; datagrams that `decode` does not accept are ignored.
async fn exchange<T>(
    socket: &UdpSocket,
    request: &[u8],
    deadline: Instant,
    decode: impl Fn(&[u8]) -> Option<T>,
) -> Result<T, MapError> {
    let mut wait = FIRST_WAIT;
    let mut buffer = [0_u8; 128];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(MapError::Silent);
        }
        socket.send(request).await.map_err(|_| MapError::Io)?;
        let until = deadline.min(now + wait);
        loop {
            match timeout_at(until, socket.recv(&mut buffer)).await {
                Ok(Ok(length)) => {
                    if let Some(answer) = decode(&buffer[..length]) {
                        return Ok(answer);
                    }
                }
                // An ICMP error from a gateway that has no mapping service.
                Ok(Err(error))
                    if matches!(
                        error.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused
                    ) =>
                {
                    return Err(MapError::Silent);
                }
                Ok(Err(_)) => return Err(MapError::Io),
                Err(_) => break,
            }
        }
        wait *= 2;
    }
}

/// Asks `gateway` (its address with [`GATEWAY_PORT`]) to forward UDP `external_port` to
/// `internal_port` of this host, whose address on the gateway's network is `local`, for
/// `lifetime`. Gives up after `budget`; PCP gets two fifths of it, NAT-PMP the rest.
/// cancel-safe: yes — a cancelled call may leave a mapping that the gateway expires.
pub async fn map_udp(
    gateway: SocketAddr,
    local: IpAddr,
    internal_port: u16,
    external_port: u16,
    lifetime: Duration,
    budget: Duration,
) -> Result<Mapping, MapError> {
    let ports = (internal_port, external_port);
    let nonce = fresh_nonce();
    map_with(
        (nonce, gateway, local),
        ports,
        Transport::Udp,
        lifetime,
        budget,
        &mut None,
    )
    .await
    .map(|(mapping, _)| mapping)
    .map_err(|failure| failure.error)
}

/// Maps TCP `port` by PCP or NAT-PMP, then UPnP as fallback; each stage gets `budget`.
/// cancel-safe: yes — a cancelled call may leave a mapping that the gateway expires.
pub async fn map_tcp(
    gateway: Gateway,
    port: u16,
    lifetime: Duration,
    budget: Duration,
) -> Result<Mapping, MapError> {
    map_any_noting(gateway, port, lifetime, budget, Transport::Tcp, &mut None)
        .await
        .map(|(mapping, _)| mapping)
}

/// Maps `port` to the same external port at `gateway` by PCP or NAT-PMP, and when both fail by
/// UPnP; each stage gets `budget`. The error reported is the most telling of the failures.
/// cancel-safe: yes — a cancelled call may leave a mapping that the gateway expires.
pub async fn map_any(
    gateway: Gateway,
    port: u16,
    lifetime: Duration,
    budget: Duration,
) -> Result<Mapping, MapError> {
    map_any_noting(gateway, port, lifetime, budget, Transport::Udp, &mut None)
        .await
        .map(|(mapping, _)| mapping)
}

/// [`map_any`] that notes in `made` a grant as soon as the gateway gave it, before the follow-up
/// queries, so that a caller that drops this call can still release it.
/// cancel-safe: yes — see `made`.
async fn map_any_noting(
    gateway: Gateway,
    port: u16,
    lifetime: Duration,
    budget: Duration,
    transport: Transport,
    made: &mut Option<Mapping>,
) -> Result<(Mapping, Option<u32>), MapError> {
    let nonce = fresh_nonce();
    let ports = (port, port);
    let first = match map_with(
        (nonce, gateway.address, gateway.local),
        ports,
        transport,
        lifetime,
        budget,
        made,
    )
    .await
    {
        Ok(grant) => return Ok(grant),
        Err(failure) => failure.error,
    };
    match map_upnp_noting(gateway, port, lifetime, budget, transport, made).await {
        Ok(mapping) => Ok((mapping, None)),
        Err(second) if second.weight() > first.weight() => Err(second),
        Err(_) => Err(first),
    }
}

/// Maps `port` to the same external port by UPnP only: finds the gateway at `gateway.upnp` and
/// asks it. Gives up after `budget`.
/// cancel-safe: yes — a cancelled call may leave a mapping that the gateway expires.
pub async fn map_upnp(
    gateway: Gateway,
    port: u16,
    lifetime: Duration,
    budget: Duration,
) -> Result<Mapping, MapError> {
    map_upnp_noting(gateway, port, lifetime, budget, Transport::Udp, &mut None).await
}

async fn map_upnp_noting(
    gateway: Gateway,
    port: u16,
    lifetime: Duration,
    budget: Duration,
    transport: Transport,
    made: &mut Option<Mapping>,
) -> Result<Mapping, MapError> {
    let ports = (port, port);
    let (igd, external_port, external_ip, lease_deadline) = upnp::map_noting(
        (gateway.upnp, gateway.local, gateway.local, ports),
        transport,
        lifetime,
        budget,
        made,
    )
    .await?;
    Ok(upnp_mapping(
        igd,
        port,
        external_port,
        external_ip,
        transport,
        lifetime,
        lease_deadline,
    ))
}

fn upnp_mapping(
    igd: upnp::Igd,
    internal_port: u16,
    external_port: u16,
    external_ip: Option<IpAddr>,
    transport: Transport,
    lifetime: Duration,
    lease_deadline: Option<Instant>,
) -> Mapping {
    Mapping {
        protocol: Protocol::Upnp,
        internal_port,
        transport,
        external_port,
        external_ip,
        lifetime,
        details: MappingDetails {
            lease_deadline,
            nonce: [0; 12],
            igd: Some(Arc::new(igd)),
        },
    }
}

/// Renews `mapping` for `lifetime` more. A PCP or NAT-PMP mapping gets the same request with the
/// same nonce, asking for the external port the gateway assigned, and the answer replaces the
/// mapping; a UPnP mapping gets its request again at the endpoint it was made at.
/// cancel-safe: NO — a port that the gateway newly granted stays until its lease ends.
pub async fn renew(
    gateway: SocketAddr,
    local: IpAddr,
    mapping: &Mapping,
    lifetime: Duration,
    budget: Duration,
) -> Result<Mapping, MapError> {
    let mut made = None;
    let result = renew_into(gateway, local, mapping, lifetime, budget, &mut made).await;
    if result.is_err() {
        discard_relocation(gateway, local, mapping, made).await;
    }
    result
}

/// [`renew`] that leaves a port newly granted on the way in `made`, for a caller that can be
/// stopped meanwhile and gives it back itself with [`discard_relocation`].
pub(super) async fn renew_into(
    gateway: SocketAddr,
    local: IpAddr,
    mapping: &Mapping,
    lifetime: Duration,
    budget: Duration,
    made: &mut Option<Mapping>,
) -> Result<Mapping, MapError> {
    Box::pin(renew_noting(
        gateway, local, mapping, lifetime, budget, made,
    ))
    .await
    .map(|(mapping, _)| mapping)
    .map_err(|failure| failure.error)
}

/// Same-port grants belong to the held lease, never to rollback. IGDv2 release
/// verifies ownership again; verification and deletion share one budget.
pub(super) async fn discard_relocation(
    gateway: SocketAddr,
    local: IpAddr,
    held: &Mapping,
    made: Option<Mapping>,
) {
    if let Some(grant) = made.filter(|m| m.external_port != held.external_port) {
        let _ = timeout_at(
            Instant::now() + RELEASE_BUDGET,
            Box::pin(release(gateway, local, &grant)),
        )
        .await;
    }
}

/// cancel-safe: yes if the caller rolls back `made` on cancellation or failure.
async fn renew_noting(
    gateway: SocketAddr,
    local: IpAddr,
    mapping: &Mapping,
    lifetime: Duration,
    budget: Duration,
    made: &mut Option<Mapping>,
) -> Result<(Mapping, Option<u32>), MapFailure> {
    let ports = (mapping.internal_port, mapping.external_port);
    if let Some(igd) = &mapping.details.igd {
        let (external_port, lease_deadline, external_ip) = Box::pin(upnp::renew(
            igd,
            local,
            ports,
            mapping.transport,
            lifetime,
            budget,
            made,
        ))
        .await?;
        let renewed = Mapping {
            external_port,
            external_ip: external_ip.or(mapping.external_ip),
            lifetime,
            details: MappingDetails {
                lease_deadline,
                ..mapping.details.clone()
            },
            ..mapping.clone()
        };
        return Ok((renewed, None));
    }
    map_with(
        (mapping.details.nonce, gateway, local),
        ports,
        mapping.transport,
        lifetime,
        budget,
        &mut None,
    )
    .await
}

/// A mapping failure with the refusal epoch of the protocol that refused, when it gave one.
#[derive(Clone, Debug, PartialEq, Eq)]
struct MapFailure {
    error: MapError,
    refusal: Option<(Protocol, u32)>,
}

impl From<MapError> for MapFailure {
    fn from(error: MapError) -> Self {
        Self {
            error,
            refusal: None,
        }
    }
}

async fn map_with(
    (nonce, gateway, local): (pcp::Nonce, SocketAddr, IpAddr),
    (internal_port, external_port): (u16, u16),
    transport: Transport,
    lifetime: Duration,
    budget: Duration,
    made: &mut Option<Mapping>,
) -> Result<(Mapping, Option<u32>), MapFailure> {
    let socket = socket_for(gateway).await?;
    let seconds = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
    let started = Instant::now();
    let request = match transport {
        Transport::Udp => pcp::map_request(local, &nonce, internal_port, external_port, seconds),
        Transport::Tcp => {
            pcp::map_tcp_request(local, &nonce, internal_port, external_port, seconds)
        }
    };
    let pcp_deadline = started + budget * 2 / 5;
    let sent = Instant::now();
    match exchange(&socket, &request, pcp_deadline, |reply| {
        let decoded = match transport {
            Transport::Udp => pcp::decode(reply, &nonce, internal_port)?,
            Transport::Tcp => pcp::decode_tcp(reply, &nonce, internal_port)?,
        };
        let epoch = reply
            .get(8..12)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_be_bytes);
        Some((decoded, epoch))
    })
    .await
    {
        Ok((pcp::Reply::Granted(granted), _)) => {
            let mapping = Mapping {
                protocol: Protocol::Pcp,
                internal_port,
                transport,
                external_port: granted.external_port,
                external_ip: Some(granted.external_ip).filter(|ip| !ip.is_unspecified()),
                lifetime: Duration::from_secs(granted.lifetime.into()),
                details: MappingDetails {
                    lease_deadline: Some(sent + Duration::from_secs(granted.lifetime.into())),
                    nonce,
                    igd: None,
                },
            };
            return Ok((mapping, Some(granted.epoch)));
        }
        Ok((pcp::Reply::Refused(code), epoch)) => {
            return Err(MapFailure {
                error: MapError::Refused(code.into()),
                refusal: epoch.map(|epoch| (Protocol::Pcp, epoch)),
            });
        }
        Ok((pcp::Reply::NatPmpOnly, _)) | Err(MapError::Silent) => {}
        Err(error) => return Err(error.into()),
    }
    // NAT-PMP maps to the source of the packet: with a route that changed since the lookup that
    // is another address than the one the listener was checked against.
    if transport == Transport::Tcp
        && socket.local_addr().ok().map(|bound| bound.ip()) != Some(local)
    {
        return Err(MapError::Io.into());
    }
    let request = match transport {
        Transport::Udp => natpmp::map_request(internal_port, external_port, seconds),
        Transport::Tcp => natpmp::map_tcp_request(internal_port, external_port, seconds),
    };
    let sent = Instant::now();
    let granted = exchange(&socket, &request, started + budget, |reply| {
        let decoded = match transport {
            Transport::Udp => natpmp::decode_map(reply, internal_port)?,
            Transport::Tcp => natpmp::decode_tcp_map(reply, internal_port)?,
        };
        let epoch = u32::from_be_bytes([reply[4], reply[5], reply[6], reply[7]]);
        Some(decoded.map_err(|code| MapFailure {
            error: MapError::Refused(code),
            refusal: Some((Protocol::NatPmp, epoch)),
        }))
    })
    .await??;
    let lease_deadline = Some(sent + Duration::from_secs(granted.lifetime.into()));
    let mut mapping = Mapping {
        protocol: Protocol::NatPmp,
        internal_port,
        transport,
        external_port: granted.external_port,
        external_ip: None,
        lifetime: Duration::from_secs(granted.lifetime.into()),
        details: MappingDetails {
            lease_deadline,
            nonce,
            igd: None,
        },
    };
    let epoch = Some(granted.epoch);
    // Noted before the query of the external address, which a caller may not wait for.
    *made = Some(mapping.clone());
    mapping.external_ip = exchange(
        &socket,
        &natpmp::external_address_request(),
        Instant::now() + EXTERNAL_BUDGET,
        natpmp::decode_external,
    )
    .await
    .ok()
    .and_then(Result::ok)
    .map(IpAddr::V4);
    Ok((mapping, epoch))
}

/// Deletes `mapping` at `gateway`, once, within a short bound; a gateway that does not answer
/// still expires the mapping by its lifetime.
/// cancel-safe: yes.
pub async fn release(
    gateway: SocketAddr,
    local: IpAddr,
    mapping: &Mapping,
) -> Result<(), MapError> {
    let external_port = mapping.external_port;
    if let Some(igd) = &mapping.details.igd {
        return upnp::delete_for(
            igd,
            local,
            mapping.internal_port,
            external_port,
            mapping.transport,
            RELEASE_BUDGET,
        )
        .await;
    }
    let socket = socket_for(gateway).await?;
    let deadline = Instant::now() + RELEASE_BUDGET;
    let internal = mapping.internal_port;
    match mapping.protocol {
        Protocol::Pcp => {
            let request = match mapping.transport {
                Transport::Udp => pcp::map_request(local, &mapping.details.nonce, internal, 0, 0),
                Transport::Tcp => {
                    pcp::map_tcp_request(local, &mapping.details.nonce, internal, 0, 0)
                }
            };
            match exchange(&socket, &request, deadline, |reply| {
                match mapping.transport {
                    Transport::Udp => pcp::decode(reply, &mapping.details.nonce, internal),
                    Transport::Tcp => pcp::decode_tcp(reply, &mapping.details.nonce, internal),
                }
            })
            .await?
            {
                pcp::Reply::Granted(_) => Ok(()),
                pcp::Reply::Refused(code) => Err(MapError::Refused(code.into())),
                pcp::Reply::NatPmpOnly => Err(MapError::Refused(1)),
            }
        }
        Protocol::NatPmp => {
            let request = match mapping.transport {
                Transport::Udp => natpmp::map_request(internal, 0, 0),
                Transport::Tcp => natpmp::map_tcp_request(internal, 0, 0),
            };
            exchange(&socket, &request, deadline, |reply| {
                match mapping.transport {
                    Transport::Udp => natpmp::decode_map(reply, internal),
                    Transport::Tcp => natpmp::decode_tcp_map(reply, internal),
                }
            })
            .await?
            .map(|_| ())
            .map_err(MapError::Refused)
        }
        // A UPnP mapping carries its endpoint and was released above.
        Protocol::Upnp => Err(MapError::Unsupported),
    }
}
