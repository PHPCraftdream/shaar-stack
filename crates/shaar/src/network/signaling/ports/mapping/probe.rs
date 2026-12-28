//! The measurement behind `diag port-map`: one mapping at the home router, reported as tokens.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use super::{GATEWAY_PORT, map_udp, map_upnp, release, upnp};
use crate::config::address_scope::{Ipv4Scope, ipv4_scope, is_public_ip};
use crate::network::observe::SinkContext;
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

/// Strict error classes for read-only router-fact queries.
///
/// Errors do not contain router addresses or produce a router fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FactError {
    Malformed,
    WrongVersion,
    WrongOpcode,
    WrongSource,
    Refused(u16),
    Silent,
    Io,
}

impl fmt::Display for FactError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => out.write_str("malformed"),
            Self::WrongVersion => out.write_str("wrong-version"),
            Self::WrongOpcode => out.write_str("wrong-opcode"),
            Self::WrongSource => out.write_str("wrong-source"),
            Self::Refused(_) => out.write_str("refused"),
            Self::Silent => out.write_str("silent"),
            Self::Io => out.write_str("io"),
        }
    }
}

/// PCP ANNOUNCE confirms router presence and epoch without an external address or port tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcpAnnouncement {
    pub epoch: u32,
}

async fn fact_exchange<T>(
    gateway: SocketAddr,
    request: &[u8],
    decode: impl Fn(&[u8]) -> Result<T, FactError>,
) -> Result<T, FactError> {
    let bind_ip = if gateway.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .map_err(|_| FactError::Io)?;
    let deadline = Instant::now() + super::FIRST_WAIT;
    timeout_at(deadline, socket.send_to(request, gateway))
        .await
        .map_err(|_| FactError::Silent)?
        .map_err(|_| FactError::Io)?;
    let mut buffer = [0_u8; 128];
    let (length, source) = timeout_at(deadline, socket.recv_from(&mut buffer))
        .await
        .map_err(|_| FactError::Silent)?
        .map_err(|_| FactError::Io)?;
    if source != gateway {
        return Err(FactError::WrongSource);
    }
    decode(&buffer[..length])
}

fn decode_natpmp_fact(reply: &[u8]) -> Result<Ipv4Addr, FactError> {
    if reply.len() != 12 {
        return Err(FactError::Malformed);
    }
    if reply[0] != 0 {
        return Err(FactError::WrongVersion);
    }
    if reply[1] != 128 {
        return Err(FactError::WrongOpcode);
    }
    // The epoch is informational and is intentionally not exposed by this fact.
    let _epoch = u32::from_be_bytes([reply[4], reply[5], reply[6], reply[7]]);
    let code = u16::from_be_bytes([reply[2], reply[3]]);
    if code != 0 {
        return Err(FactError::Refused(code));
    }
    Ok(Ipv4Addr::new(reply[8], reply[9], reply[10], reply[11]))
}

fn decode_pcp_fact(reply: &[u8]) -> Result<PcpAnnouncement, FactError> {
    match super::pcp::decode_announce(reply) {
        Ok(epoch) => Ok(PcpAnnouncement { epoch }),
        Err(super::pcp::AnnounceError::Malformed) => Err(FactError::Malformed),
        Err(super::pcp::AnnounceError::WrongVersion) => Err(FactError::WrongVersion),
        Err(super::pcp::AnnounceError::WrongOpcode) => Err(FactError::WrongOpcode),
        Err(super::pcp::AnnounceError::Refused(code)) => Err(FactError::Refused(code.into())),
    }
}

/// Queries NAT-PMP for the external IPv4 address; this read-only query does not map or delete.
pub async fn query_natpmp_external(gateway: SocketAddr) -> Result<Ipv4Addr, FactError> {
    fact_exchange(
        gateway,
        &super::natpmp::external_address_request(),
        decode_natpmp_fact,
    )
    .await
}

/// Selects the local source address for the route to a gateway without sending a datagram.
async fn local_address_for(gateway: SocketAddr) -> Result<IpAddr, FactError> {
    let unspecified = if gateway.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let socket = UdpSocket::bind(SocketAddr::new(unspecified, 0))
        .await
        .map_err(|_| FactError::Io)?;
    socket.connect(gateway).await.map_err(|_| FactError::Io)?;
    Ok(socket.local_addr().map_err(|_| FactError::Io)?.ip())
}

/// Queries PCP ANNOUNCE for router presence and epoch only; no external tuple is returned.
pub async fn query_pcp_announce(gateway: SocketAddr) -> Result<PcpAnnouncement, FactError> {
    let client = local_address_for(gateway).await?;
    fact_exchange(
        gateway,
        &super::pcp::announce_request(client),
        decode_pcp_fact,
    )
    .await
}

/// Lifetime asked for by the measurement: short, so that a mapping that is not released expires
/// soon by itself.
pub const MEASURE_LIFETIME: Duration = Duration::from_secs(120);
/// Bound of the whole mapping request of the measurement.
pub const MEASURE_BUDGET: Duration = Duration::from_secs(3);

/// The gateway to ask, with its mapping port and its SSDP address, and the address of this host
/// on its network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gateway {
    /// Where PCP and NAT-PMP are asked.
    pub address: SocketAddr,
    /// Where the UPnP search is sent.
    pub upnp: SocketAddr,
    pub local: IpAddr,
}

/// The home router of this machine, when the system names one (a private address).
pub async fn home_gateway() -> Option<Gateway> {
    // The blocking lookup carries the role's sink explicitly: the blocking
    // thread has no thread-local role context of its own.
    let context = SinkContext::capture();
    let job = context.wrap_blocking(netwatch::interfaces::HomeRouter::new);
    let router = tokio::task::spawn_blocking(job).await.ok()??;
    Some(Gateway {
        address: SocketAddr::new(router.gateway, GATEWAY_PORT),
        upnp: SocketAddr::new(router.gateway, upnp::SSDP_PORT),
        local: router.my_ip?,
    })
}

/// Asks `gateway` for a mapping of `port` to the same external port, reports what happened and
/// deletes the mapping again. Prints tokens and counts; an address only with `show_address`.
/// cancel-safe: yes — a cancelled measurement leaves a mapping that expires in two minutes.
pub async fn measure(gateway: Option<Gateway>, port: u16, show_address: bool) -> Vec<String> {
    measure_within(gateway, port, show_address, MEASURE_BUDGET).await
}

/// [`measure`] with another bound for the mapping request.
pub async fn measure_within(
    gateway: Option<Gateway>,
    port: u16,
    show_address: bool,
    budget: Duration,
) -> Vec<String> {
    let Some(gateway) = gateway else {
        return vec!["port-map gateway=none".to_owned()];
    };
    let mut lines = Vec::with_capacity(4);
    lines.push(if show_address {
        format!("port-map gateway=found address={}", gateway.address.ip())
    } else {
        "port-map gateway=found".to_owned()
    });
    lines.push(format!(
        "port-map request internal={port} external={port} lifetime_s={}",
        MEASURE_LIFETIME.as_secs()
    ));
    let granted = map_udp(
        gateway.address,
        gateway.local,
        port,
        port,
        MEASURE_LIFETIME,
        budget,
    )
    .await;
    let mapping = match granted {
        Ok(mapping) => mapping,
        Err(error) => {
            lines.push(format!("port-map result={error}"));
            return lines;
        }
    };
    let mut line = format!(
        "port-map result=granted protocol={} external-port={} same-port={} lifetime_s={}",
        mapping.protocol.token(),
        mapping.external_port,
        if mapping.external_port == port {
            "yes"
        } else {
            "no"
        },
        mapping.lifetime.as_secs()
    );
    if let (true, Some(ip)) = (show_address, mapping.external_ip) {
        line.push_str(&format!(" external-address={ip}"));
    }
    lines.push(line);
    lines.push(
        match release(gateway.address, gateway.local, &mapping).await {
            Ok(()) => "port-map release=yes".to_owned(),
            Err(error) => format!("port-map release=no:{error}"),
        },
    );
    lines
}

/// The UPnP half of the measurement: one mapping by UPnP at `gateway`, reported as tokens that
/// start with `port-map upnp`, and deleted again. It says whether the external address the
/// gateway reports is public or private (a second NAT in front of the router), and shows the
/// address itself only with `show_address`. Nothing is printed for a missing gateway, which
/// [`measure`] already reports.
/// cancel-safe: yes — a cancelled measurement leaves a mapping that expires in two minutes.
pub async fn measure_upnp(
    gateway: Option<Gateway>,
    port: u16,
    show_address: bool,
    budget: Duration,
) -> Vec<String> {
    let Some(gateway) = gateway else {
        return Vec::new();
    };
    let mapping = match map_upnp(gateway, port, MEASURE_LIFETIME, budget).await {
        Ok(mapping) => mapping,
        Err(error) => return vec![format!("port-map upnp result={error}")],
    };
    let mut line = format!(
        "port-map upnp result=granted external-port={} same-port={} external-scope={}",
        mapping.external_port,
        if mapping.external_port == port {
            "yes"
        } else {
            "no"
        },
        mapping.external_ip.map_or("none", scope),
    );
    if let (true, Some(ip)) = (show_address, mapping.external_ip) {
        line.push_str(&format!(" external-address={ip}"));
    }
    let released = match release(gateway.address, gateway.local, &mapping).await {
        Ok(()) => "port-map upnp release=yes".to_owned(),
        Err(error) => format!("port-map upnp release=no:{error}"),
    };
    vec![line, released]
}

/// Whether an address can be reached from the internet: `private` for the ranges of a local or
/// carrier-grade network, which a gateway behind another NAT reports as its own, and for the
/// protocol-assignment and 6to4 relay blocks.
fn scope(address: IpAddr) -> &'static str {
    let private = match address {
        IpAddr::V4(v4) => matches!(
            ipv4_scope(v4),
            Ipv4Scope::Private
                | Ipv4Scope::Shared
                | Ipv4Scope::Loopback
                | Ipv4Scope::LinkLocal
                | Ipv4Scope::ProtocolAssignments
                | Ipv4Scope::SixToFourRelay
        ),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    };
    if private { "private" } else { "public" }
}

/// Result class from a pure comparison of optional router and DHT-vote addresses.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AddressComparison {
    Match,
    Mismatch,
    Unknown,
}

impl fmt::Debug for AddressComparison {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, out)
    }
}

impl fmt::Display for AddressComparison {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Match => "match",
            Self::Mismatch => "mismatch",
            Self::Unknown => "unknown",
        })
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        IpAddr::V4(ip) => IpAddr::V4(ip),
    }
}

/// Compares two public addresses without retaining or formatting either address.
pub fn compare_router_vote(router: Option<IpAddr>, vote: Option<IpAddr>) -> AddressComparison {
    let (Some(router), Some(vote)) = (router, vote) else {
        return AddressComparison::Unknown;
    };
    let (router, vote) = (canonical_ip(router), canonical_ip(vote));
    if !is_public_ip(router) || !is_public_ip(vote) {
        return AddressComparison::Unknown;
    }
    if router == vote {
        AddressComparison::Match
    } else {
        AddressComparison::Mismatch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_of_a_local_or_carrier_grade_network_is_private() {
        for text in [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.1.1",
            "127.0.0.1",
            "192.0.0.2",
            "192.88.99.1",
            "fd00::1",
            "::1",
        ] {
            assert_eq!(scope(text.parse().unwrap()), "private", "{text}");
        }
        for text in [
            "203.0.113.7",
            "100.63.255.255",
            "100.128.0.1",
            "8.8.8.8",
            "2001:db8::1",
        ] {
            assert_eq!(scope(text.parse().unwrap()), "public", "{text}");
        }
    }
}
