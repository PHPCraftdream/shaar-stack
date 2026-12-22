//! Asking a UPnP Internet Gateway Device for a UDP port mapping (leaf PORT-1, step 3b), the third
//! protocol after PCP and NAT-PMP. The gateway is found by unicast and IPv4 multicast SSDP
//! searches (or by a test-only fake endpoint); its description is read over HTTP, and the
//! mapping is made with SOAP actions `AddPortMapping`, `GetExternalIPAddress` and
//! `DeletePortMapping`. Only the gateway's own address is contacted: a description that points
//! elsewhere is refused. IPv6 retains its existing destination behavior.

#[cfg(test)]
mod chain_tests;
#[cfg(test)]
pub(crate) mod fake;
mod http;
#[cfg(test)]
mod tests;
mod xml;

use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};

use super::{FIRST_WAIT, MapError};

/// The UDP port of SSDP on the gateway.
pub(crate) const SSDP_PORT: u16 = 1900;
/// Per-call cap on received SSDP datagrams: 8 possible answers per M-SEARCH request × 2 requests
/// per round × 4 rounds = 64.
pub(super) const SSDP_RECEIVE_CAP: usize = 64;
/// Longest SSDP answer accepted; the receive buffer has one more byte, so a longer datagram
/// (Linux truncates it silently) is seen as too long and ignored on every platform.
const MAX_DATAGRAM: usize = 1500;
/// Windows `recv_from` raw error when a datagram exceeds the receive buffer.
const WSAEMSGSIZE: i32 = 10040;
const SEARCH_TARGET: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
/// The services that map ports, the preferred first.
const SERVICES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];
const MAPPING_NAME: &str = "shaar";
/// SOAP error: the gateway grants only mappings without a lease.
const ONLY_PERMANENT_LEASES: u16 = 725;
/// SOAP error: there is no such mapping, which a deletion wants anyway.
const NO_SUCH_ENTRY: u16 = 714;
/// Bound of the request for the external address that follows a grant.
const EXTERNAL_BUDGET: Duration = Duration::from_millis(500);

/// Test-only count of the logical SSDP search invocations, keyed by the fake endpoint's
/// `ssdp` address, so parallel tests against other fakes never interfere. The test fake
/// registers its endpoint before any mapping and unregisters it on drop, which bounds the
/// map to the endpoints that are actually alive.
#[cfg(test)]
static SEARCH_INVOCATIONS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<SocketAddr, usize>>,
> = std::sync::OnceLock::new();

#[cfg(test)]
type DatagramLog =
    std::collections::HashMap<(SocketAddr, SocketAddr), std::collections::VecDeque<SocketAddr>>;
#[cfg(test)]
static TEST_DATAGRAMS: std::sync::OnceLock<std::sync::Mutex<DatagramLog>> =
    std::sync::OnceLock::new();
#[cfg(test)]
static TEST_RESPONSE_SOURCES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<SocketAddr, IpAddr>>,
> = std::sync::OnceLock::new();

#[cfg(test)]
fn is_test_endpoint(ssdp: SocketAddr) -> bool {
    SEARCH_INVOCATIONS
        .get()
        .is_some_and(|map| map.lock().unwrap().contains_key(&ssdp))
}

#[cfg(not(test))]
fn is_test_endpoint(_: SocketAddr) -> bool {
    false
}

#[cfg(test)]
pub(super) fn note_search_endpoint(ssdp: SocketAddr) {
    SEARCH_INVOCATIONS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap()
        .insert(ssdp, 0);
}

#[cfg(test)]
pub(super) fn note_test_datagram(
    endpoint: SocketAddr,
    source: SocketAddr,
    destination: SocketAddr,
) {
    TEST_DATAGRAMS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap()
        .entry((endpoint, source))
        .or_default()
        .push_back(destination);
}

#[cfg(test)]
pub(super) fn take_test_datagram(endpoint: SocketAddr, source: SocketAddr) -> Option<SocketAddr> {
    TEST_DATAGRAMS.get().and_then(|datagrams| {
        datagrams
            .lock()
            .unwrap()
            .get_mut(&(endpoint, source))?
            .pop_front()
    })
}

#[cfg(test)]
pub(super) fn note_test_response_source(endpoint: SocketAddr, source: Option<IpAddr>) {
    let mut sources = TEST_RESPONSE_SOURCES
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap();
    if let Some(source) = source {
        sources.insert(endpoint, source);
    } else {
        sources.remove(&endpoint);
    }
}

#[cfg(test)]
fn response_ip(endpoint: SocketAddr, from: SocketAddr) -> IpAddr {
    TEST_RESPONSE_SOURCES
        .get()
        .and_then(|sources| sources.lock().unwrap().get(&endpoint).copied())
        .unwrap_or_else(|| from.ip())
}

#[cfg(not(test))]
fn response_ip(_: SocketAddr, from: SocketAddr) -> IpAddr {
    from.ip()
}

#[cfg(test)]
pub(super) fn forget_search_endpoint(ssdp: SocketAddr) {
    if let Some(map) = SEARCH_INVOCATIONS.get() {
        map.lock().unwrap().remove(&ssdp);
    }
    if let Some(map) = TEST_RESPONSE_SOURCES.get() {
        map.lock().unwrap().remove(&ssdp);
    }
    if let Some(map) = TEST_DATAGRAMS.get() {
        map.lock()
            .unwrap()
            .retain(|(endpoint, _), _| *endpoint != ssdp);
    }
}

/// The count of logical `search` invocations against `ssdp` so far; zero when the fake at
/// `ssdp` is gone or never registered.
#[cfg(test)]
pub(super) fn search_invocations(ssdp: SocketAddr) -> usize {
    SEARCH_INVOCATIONS
        .get()
        .and_then(|map| map.lock().unwrap().get(&ssdp).copied())
        .unwrap_or(0)
}

/// Counts exactly one logical search invocation; the retransmission loop below is excluded.
#[cfg(test)]
fn count_search_invocation(ssdp: SocketAddr) {
    let mut map = SEARCH_INVOCATIONS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap();
    *map.entry(ssdp).or_insert(0) += 1;
}

/// The control endpoint of the mapping service of one gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Igd {
    control: SocketAddr,
    path: String,
    pub(crate) service: &'static str,
}

/// Finds the mapping service of the gateway at `ssdp` (its address with [`SSDP_PORT`]).
/// cancel-safe: yes.
async fn discover(ssdp: SocketAddr, bind: IpAddr, deadline: Instant) -> Result<Igd, MapError> {
    let location = search(ssdp, bind, deadline).await?;
    let base = parse_url(&location)
        .filter(|(address, _)| address.ip() == ssdp.ip())
        .ok_or(MapError::Unsupported)?;
    let response = http::exchange(
        base.0,
        &http::request("GET", base.0, base.1, &[], ""),
        deadline,
    )
    .await?;
    if response.status != 200 {
        return Err(MapError::Unsupported);
    }
    let (control, path, service) = find_control(&response.body, base, ssdp.ip(), deadline)
        .await
        .ok_or(MapError::Unsupported)?;
    Ok(Igd {
        control,
        path,
        service,
    })
}

pub(super) fn ssdp_destination(ssdp: SocketAddr) -> SocketAddr {
    if ssdp.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), SSDP_PORT)
    } else {
        ssdp
    }
}

fn unicast_destination(ssdp: SocketAddr) -> SocketAddr {
    ssdp
}

fn search_destination(ssdp: SocketAddr, multicast: bool) -> SocketAddr {
    let destination = if multicast {
        ssdp_destination(ssdp)
    } else {
        unicast_destination(ssdp)
    };
    if cfg!(test) && is_test_endpoint(ssdp) {
        ssdp
    } else {
        destination
    }
}

/// The `LOCATION` of the first answer from the gateway address across unicast and multicast
/// searches; both destinations are sent before receiving answers, then waits double each round.
async fn search(ssdp: SocketAddr, bind: IpAddr, deadline: Instant) -> Result<String, MapError> {
    #[cfg(test)]
    count_search_invocation(ssdp);
    let bind = match bind {
        IpAddr::V4(address) => SocketAddr::new(IpAddr::V4(address), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind).await.map_err(|_| MapError::Io)?;
    let request = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:{SSDP_PORT}\r\n\
         MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {SEARCH_TARGET}\r\n\r\n"
    );
    let mut buffer = [0_u8; MAX_DATAGRAM + 1];
    let mut wait = FIRST_WAIT;
    let mut received = 0_usize;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(MapError::Silent);
        }
        // Unicast is sent first, so responders that answer it remain discoverable regardless
        // of the OS-selected multicast interface.
        for multicast in [false, true] {
            if multicast && !ssdp.is_ipv4() {
                break;
            }
            let target = search_destination(ssdp, multicast);
            #[cfg(test)]
            if is_test_endpoint(ssdp) {
                let intended = if multicast {
                    ssdp_destination(ssdp)
                } else {
                    unicast_destination(ssdp)
                };
                note_test_datagram(
                    ssdp,
                    socket.local_addr().map_err(|_| MapError::Io)?,
                    intended,
                );
            }
            timeout_at(deadline, socket.send_to(request.as_bytes(), target))
                .await
                .map_err(|_| MapError::Silent)?
                .map_err(|_| MapError::Io)?;
        }
        let until = deadline.min(now + wait);
        loop {
            if received >= SSDP_RECEIVE_CAP {
                return Err(MapError::Silent);
            }
            match timeout_at(until, socket.recv_from(&mut buffer)).await {
                Ok(Ok((length, from))) => {
                    received += 1;
                    if length <= MAX_DATAGRAM
                        && response_ip(ssdp, from) == ssdp.ip()
                        && let Some(location) = location(&buffer[..length])
                    {
                        return Ok(location);
                    }
                }
                Ok(Err(error)) if error.raw_os_error() == Some(WSAEMSGSIZE) => {
                    received += 1;
                }
                // Windows reports a closed port here; another search may still be answered.
                Ok(Err(error)) if error.kind() == ErrorKind::ConnectionReset => {}
                // An ICMP error from a gateway that has no SSDP service.
                Ok(Err(error)) if error.kind() == ErrorKind::ConnectionRefused => {
                    return Err(MapError::Silent);
                }
                Ok(Err(_)) => return Err(MapError::Io),
                Err(_) => break,
            }
        }
        wait *= 2;
    }
}

/// The `LOCATION` header of an SSDP answer with status 200.
fn location(datagram: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(datagram).ok()?;
    let mut lines = text.split("\r\n");
    let status = lines.next()?;
    if !status.starts_with("HTTP/1.") || status.split(' ').nth(1) != Some("200") {
        return None;
    }
    let mut st = None;
    let mut location = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("st") {
            if st.replace(value.trim()).is_some() {
                return None;
            }
        } else if name.eq_ignore_ascii_case("location")
            && location.replace(value.trim().to_owned()).is_some()
        {
            return None;
        }
    }
    (st == Some(SEARCH_TARGET)).then_some(location?)
}

/// The address and path of an `http://` URL whose host is an IP address.
fn parse_url(url: &str) -> Option<(SocketAddr, &str)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    let address = authority.parse::<SocketAddr>().ok().or_else(|| {
        authority
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 80))
    })?;
    path.bytes()
        .all(|byte| byte.is_ascii_graphic())
        .then_some((address, path))
}

/// The control URL of the most preferred mapping service in the description `xml`, resolved
/// against `base` (the description's own address and path, or its `URLBase` when that names the
/// gateway). A URL that names another host is refused.
async fn find_control(
    xml: &str,
    base: (SocketAddr, &str),
    gateway: IpAddr,
    deadline: Instant,
) -> Option<(SocketAddr, String, &'static str)> {
    let url_base = xml::text(xml, "URLBase");
    let base = match url_base.as_deref() {
        Some(url) => parse_url(url).filter(|(address, _)| address.ip() == gateway)?,
        None => base,
    };
    let services: Vec<_> = SERVICES
        .into_iter()
        .filter_map(|service| {
            xml::elements(xml, "service")
                .find(|block| xml::text(block, "serviceType").as_deref() == Some(service))
                .and_then(|block| xml::text(block, "controlURL"))
                .and_then(|url| resolve(&url, base, gateway))
                .map(|(address, path)| Igd {
                    control: address,
                    path,
                    service,
                })
        })
        .collect();
    if services.len() <= 1 {
        return services
            .into_iter()
            .next()
            .map(|igd| (igd.control, igd.path, igd.service));
    }
    for service in &services {
        let until = deadline.min(Instant::now() + Duration::from_millis(250));
        if Instant::now() >= until {
            break;
        }
        let status = status_info(service, until).await;
        if status.as_deref() == Some("Connected") {
            return Some((service.control, service.path.clone(), service.service));
        }
    }
    services
        .into_iter()
        .next()
        .map(|igd| (igd.control, igd.path, igd.service))
}

async fn status_info(igd: &Igd, deadline: Instant) -> Option<String> {
    let until = deadline.min(Instant::now() + Duration::from_millis(250));
    let body = soap(igd, "GetStatusInfo", "", until).await.ok()?;
    xml::text(&body, "NewConnectionStatus")
}

fn resolve(url: &str, base: (SocketAddr, &str), gateway: IpAddr) -> Option<(SocketAddr, String)> {
    if url.starts_with("http://") {
        let (address, path) = parse_url(url)?;
        return (address.ip() == gateway).then(|| (address, path.to_owned()));
    }
    if url.contains("://") || !url.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    if url.starts_with('/') {
        return Some((base.0, url.to_owned()));
    }
    let directory = &base.1[..=base.1.rfind('/')?];
    Some((base.0, format!("{directory}{url}")))
}

/// Finds the gateway and asks it to forward UDP `external` to `internal` of `client` for
/// `lifetime`; gives up after `budget`. `bind` is the address the SSDP search socket binds
/// to; `client` is the internal client the SOAP actions name; they differ only on a chain.
/// cancel-safe: yes — a cancelled call may leave a mapping that the gateway expires.
pub(crate) async fn map(
    ssdp: SocketAddr,
    bind: IpAddr,
    client: IpAddr,
    ports: (u16, u16),
    lifetime: Duration,
    budget: Duration,
) -> Result<(Igd, u16, Option<IpAddr>, Option<Instant>), MapError> {
    let deadline = Instant::now() + budget;
    let igd = discover(ssdp, bind, deadline).await?;
    let (external_port, lease_deadline) = add(&igd, client, ports, lifetime, deadline).await?;
    let external = external_address(&igd, Instant::now() + EXTERNAL_BUDGET).await;
    Ok((igd, external_port, external, lease_deadline))
}

/// Asks again for a mapping that [`map`] made: the same request, which the gateway reads as a
/// renewal. cancel-safe: yes.
pub(super) async fn renew(
    igd: &Igd,
    local: IpAddr,
    ports: (u16, u16),
    lifetime: Duration,
    budget: Duration,
) -> Result<(u16, Option<Instant>), MapError> {
    add(igd, local, ports, lifetime, Instant::now() + budget).await
}

/// Deletes the mapping of `external_port`; a mapping that is already gone counts as deleted.
/// cancel-safe: yes.
pub(super) async fn delete(
    igd: &Igd,
    local: IpAddr,
    internal_port: u16,
    external_port: u16,
    budget: Duration,
) -> Result<(), MapError> {
    if is_v2(igd) {
        match verify_entry(
            igd,
            local,
            internal_port,
            external_port,
            Instant::now() + budget,
        )
        .await
        {
            Ok(()) => {}
            Err(MapError::Refused(NO_SUCH_ENTRY)) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
    let arguments = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>"
    );
    match soap(
        igd,
        "DeletePortMapping",
        &arguments,
        Instant::now() + budget,
    )
    .await
    {
        Ok(_) | Err(MapError::Refused(NO_SUCH_ENTRY)) => Ok(()),
        Err(error) => Err(error),
    }
}

async fn add(
    igd: &Igd,
    local: IpAddr,
    (internal, external): (u16, u16),
    lifetime: Duration,
    deadline: Instant,
) -> Result<(u16, Option<Instant>), MapError> {
    let seconds = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
    match add_port_mapping(igd, local, internal, external, seconds, deadline).await {
        Ok((sent, granted_lease)) => {
            if is_v2(igd) {
                verify_entry(igd, local, internal, external, deadline).await?;
            }
            Ok((
                external,
                (granted_lease != 0).then(|| sent + Duration::from_secs(granted_lease.into())),
            ))
        }
        Err(MapError::Refused(718)) if is_v2(igd) => {
            add_any(igd, local, internal, seconds, deadline).await
        }
        Err(error) => Err(error),
    }
}

async fn add_port_mapping(
    igd: &Igd,
    local: IpAddr,
    internal: u16,
    external: u16,
    lease: u32,
    deadline: Instant,
) -> Result<(Instant, u32), MapError> {
    let mut lease = lease;
    loop {
        let arguments = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external}</NewExternalPort>\
             <NewProtocol>UDP</NewProtocol><NewInternalPort>{internal}</NewInternalPort>\
             <NewInternalClient>{local}</NewInternalClient><NewEnabled>1</NewEnabled>\
             <NewPortMappingDescription>{MAPPING_NAME}</NewPortMappingDescription>\
             <NewLeaseDuration>{lease}</NewLeaseDuration>"
        );
        let sent = Instant::now();
        match soap(igd, "AddPortMapping", &arguments, deadline).await {
            Ok(_) => return Ok((sent, lease)),
            Err(MapError::Refused(ONLY_PERMANENT_LEASES)) if lease != 0 => lease = 0,
            Err(error) => return Err(error),
        }
    }
}

async fn add_any(
    igd: &Igd,
    local: IpAddr,
    internal: u16,
    lease: u32,
    deadline: Instant,
) -> Result<(u16, Option<Instant>), MapError> {
    let mut lease = lease;
    for _ in 0..3 {
        let arguments = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>0</NewExternalPort>\
             <NewProtocol>UDP</NewProtocol><NewInternalPort>{internal}</NewInternalPort>\
             <NewInternalClient>{local}</NewInternalClient><NewEnabled>1</NewEnabled>\
             <NewPortMappingDescription>{MAPPING_NAME}</NewPortMappingDescription>\
             <NewLeaseDuration>{lease}</NewLeaseDuration>"
        );
        let sent = Instant::now();
        match soap(igd, "AddAnyPortMapping", &arguments, deadline).await {
            Ok(body) => {
                let port = parse_reserved_port(&body)?;
                verify_entry(igd, local, internal, port, deadline).await?;
                return Ok((
                    port,
                    (lease != 0).then(|| sent + Duration::from_secs(lease.into())),
                ));
            }
            Err(MapError::Refused(ONLY_PERMANENT_LEASES)) if lease != 0 => lease = 0,
            Err(MapError::Refused(718)) => {}
            Err(error) => return Err(error),
        }
    }
    Err(MapError::Refused(718))
}

fn parse_reserved_port(body: &str) -> Result<u16, MapError> {
    let value = xml::text(body, "NewReservedPort").ok_or(MapError::InvalidReservedPort)?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(MapError::InvalidReservedPort);
    }
    let port = value
        .parse::<u16>()
        .map_err(|_| MapError::InvalidReservedPort)?;
    if port == 0 {
        return Err(MapError::InvalidReservedPort);
    }
    Ok(port)
}

async fn verify_entry(
    igd: &Igd,
    local: IpAddr,
    internal: u16,
    external: u16,
    deadline: Instant,
) -> Result<(), MapError> {
    let arguments = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>"
    );
    let body = soap(igd, "GetSpecificPortMappingEntry", &arguments, deadline)
        .await
        .map_err(|error| match error {
            MapError::Refused(code) => MapError::Refused(code),
            _ => MapError::UnverifiableMapping,
        })?;
    let client = xml::text(&body, "NewInternalClient");
    let port = xml::text(&body, "NewInternalPort").and_then(|value| value.parse::<u16>().ok());
    match (client, port) {
        (Some(client), Some(port)) if client == local.to_string() && port == internal => Ok(()),
        (Some(_), Some(_)) => Err(MapError::ForeignMapping),
        _ => Err(MapError::UnverifiableMapping),
    }
}

fn is_v2(igd: &Igd) -> bool {
    igd.service.ends_with("Connection:2")
}
async fn external_address(igd: &Igd, deadline: Instant) -> Option<IpAddr> {
    let body = soap(igd, "GetExternalIPAddress", "", deadline).await.ok()?;
    let address: IpAddr = xml::text(&body, "NewExternalIPAddress")?.parse().ok()?;
    (!address.is_unspecified()).then_some(address)
}

/// One SOAP action; a refusal carries the gateway's `errorCode`, or the HTTP status without one.
async fn soap(
    igd: &Igd,
    action: &str,
    arguments: &str,
    deadline: Instant,
) -> Result<String, MapError> {
    let service = igd.service;
    let body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"\
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{service}\">{arguments}</u:{action}></s:Body></s:Envelope>"
    );
    let headers = [
        "Content-Type: text/xml; charset=\"utf-8\"".to_owned(),
        format!("SOAPAction: \"{service}#{action}\""),
    ];
    let request = http::request("POST", igd.control, &igd.path, &headers, &body);
    let response = http::exchange(igd.control, &request, deadline).await?;
    if response.status == 200 {
        return Ok(response.body);
    }
    let code = xml::text(&response.body, "errorCode")
        .and_then(|code| code.parse().ok())
        .unwrap_or(response.status);
    Err(MapError::Refused(code))
}
