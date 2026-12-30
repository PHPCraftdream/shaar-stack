//! The entries of a gateway's mapping table: adding, reading back and deleting one.

use std::{net::IpAddr, time::Duration};

use tokio::time::Instant;

use super::super::{MapError, Mapping, Transport, upnp_mapping};
use super::{Igd, NO_SUCH_ENTRY, soap, xml};

const MAPPING_NAME: &str = "shaar";
/// SOAP error: the gateway grants only mappings without a lease.
const ONLY_PERMANENT_LEASES: u16 = 725;

/// Deletes the mapping of `external_port`; a mapping that is already gone counts as deleted.
/// cancel-safe: yes.
#[cfg(test)]
pub(in super::super) async fn delete(
    igd: &Igd,
    local: IpAddr,
    internal_port: u16,
    external_port: u16,
    budget: Duration,
) -> Result<(), MapError> {
    delete_for(
        igd,
        local,
        internal_port,
        external_port,
        Transport::Udp,
        budget,
    )
    .await
}

pub(in super::super) async fn delete_for(
    igd: &Igd,
    local: IpAddr,
    internal_port: u16,
    external_port: u16,
    transport: Transport,
    budget: Duration,
) -> Result<(), MapError> {
    if is_v2(igd) {
        match verify_entry(
            igd,
            local,
            internal_port,
            external_port,
            transport,
            Instant::now() + budget,
        )
        .await
        {
            Ok(()) => {}
            Err(MapError::Refused(NO_SUCH_ENTRY)) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
    remove_for(igd, external_port, transport, budget).await
}

/// Deletes without reading the entry back: only for a port that this client was just granted.
pub(super) async fn remove_for(
    igd: &Igd,
    external_port: u16,
    transport: Transport,
    budget: Duration,
) -> Result<(), MapError> {
    let arguments = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>{}</NewProtocol>",
        transport.token()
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

pub(super) async fn add(
    igd: &Igd,
    local: IpAddr,
    (internal, external): (u16, u16),
    transport: Transport,
    lifetime: Duration,
    deadline: Instant,
    made: &mut Option<Mapping>,
) -> Result<(u16, Option<Instant>), MapError> {
    let seconds = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
    match add_port_mapping(igd, local, internal, external, transport, seconds, deadline).await {
        Ok((sent, granted_lease)) => {
            let end =
                (granted_lease != 0).then(|| sent + Duration::from_secs(granted_lease.into()));
            let noted = upnp_mapping(
                igd.clone(),
                internal,
                external,
                None,
                transport,
                lifetime,
                end,
            );
            *made = Some(noted);
            if is_v2(igd) {
                verify_entry(igd, local, internal, external, transport, deadline).await?;
            }
            Ok((external, end))
        }
        Err(MapError::Refused(718)) if is_v2(igd) => {
            // The router has refused this port: silence about another one does not undo that.
            add_any(igd, local, internal, transport, lifetime, deadline, made)
                .await
                .map_err(|error| match error {
                    MapError::Silent | MapError::Io => MapError::Refused(718),
                    other => other,
                })
        }
        Err(error) => Err(error),
    }
}

async fn add_port_mapping(
    igd: &Igd,
    local: IpAddr,
    internal: u16,
    external: u16,
    transport: Transport,
    lease: u32,
    deadline: Instant,
) -> Result<(Instant, u32), MapError> {
    let mut lease = lease;
    loop {
        let arguments = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external}</NewExternalPort>\
             <NewProtocol>{}</NewProtocol><NewInternalPort>{internal}</NewInternalPort>\
             <NewInternalClient>{local}</NewInternalClient><NewEnabled>1</NewEnabled>\
             <NewPortMappingDescription>{MAPPING_NAME}</NewPortMappingDescription>\
             <NewLeaseDuration>{lease}</NewLeaseDuration>",
            transport.token(),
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
    transport: Transport,
    lifetime: Duration,
    deadline: Instant,
    made: &mut Option<Mapping>,
) -> Result<(u16, Option<Instant>), MapError> {
    let mut lease = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
    for _ in 0..3 {
        let arguments = format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>0</NewExternalPort>\
             <NewProtocol>{}</NewProtocol><NewInternalPort>{internal}</NewInternalPort>\
             <NewInternalClient>{local}</NewInternalClient><NewEnabled>1</NewEnabled>\
             <NewPortMappingDescription>{MAPPING_NAME}</NewPortMappingDescription>\
             <NewLeaseDuration>{lease}</NewLeaseDuration>",
            transport.token(),
        );
        let sent = Instant::now();
        match soap(igd, "AddAnyPortMapping", &arguments, deadline).await {
            Ok(body) => {
                let port = parse_reserved_port(&body)?;
                let end = (lease != 0).then(|| sent + Duration::from_secs(lease.into()));
                let noted =
                    upnp_mapping(igd.clone(), internal, port, None, transport, lifetime, end);
                *made = Some(noted);
                verify_entry(igd, local, internal, port, transport, deadline).await?;
                return Ok((port, end));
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
    transport: Transport,
    deadline: Instant,
) -> Result<(), MapError> {
    let arguments = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external}</NewExternalPort>\
         <NewProtocol>{}</NewProtocol>",
        transport.token()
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
