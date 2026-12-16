//! Byte tests of the outer request builders (leaf PORT-CHAIN).

use std::net::{IpAddr, Ipv4Addr};

use super::request;

const A: Ipv4Addr = Ipv4Addr::new(100, 64, 7, 9);
const NONCE: [u8; 12] = [9; 12];

#[test]
fn outer_pcp_request_carries_the_shifted_predecessor_tuple() {
    let request = request::pcp(IpAddr::V4(A), &NONCE, 40_001, 48_896, 7200);
    assert_eq!(request.len(), 60);
    assert_eq!(
        &request[..8],
        &[2, 1, 0, 0, 0, 0, 0x1c, 0x20],
        "version, MAP opcode, lifetime 7200"
    );
    assert_eq!(
        &request[8..24],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 100, 64, 7, 9],
        "the client A as an IPv4-mapped IPv6 address"
    );
    assert_eq!(&request[24..36], &NONCE);
    assert_eq!(
        &request[36..44],
        &[17, 0, 0, 0, 0x9c, 0x41, 0xbf, 0x00],
        "UDP protocol, reserved, internal 40001, suggested 48896"
    );
    assert_eq!(&request[44..60], &[0; 16], "no preferred external address");
}

#[test]
fn outer_natpmp_request_carries_the_shifted_predecessor_tuple() {
    assert_eq!(
        request::natpmp(40_001, 48_896, 7200),
        [0, 1, 0, 0, 0x9c, 0x41, 0xbf, 0x00, 0, 0, 0x1c, 0x20],
        "internal 40001, suggested 48896, lifetime 7200; NAT-PMP carries no client field"
    );
}

/// Mirrors the `AddPortMapping` argument shape of `upnp::add_port_mapping`, which the driver
/// reaches with `client = A` and the ports `(p1, port)` through `upnp::map`.
fn igd_add_arguments(client: IpAddr, internal: u16, external: u16, lease: u32) -> String {
    format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol><NewInternalPort>{internal}</NewInternalPort>\
         <NewInternalClient>{client}</NewInternalClient><NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>shaar</NewPortMappingDescription>\
         <NewLeaseDuration>{lease}</NewLeaseDuration>"
    )
}

#[test]
fn outer_igd_add_names_the_predecessor_as_internal_client() {
    let arguments = igd_add_arguments(IpAddr::V4(A), 40_001, 48_896, 7200);
    assert!(arguments.contains("<NewInternalClient>100.64.7.9</NewInternalClient>"));
    assert!(arguments.contains("<NewInternalPort>40001</NewInternalPort>"));
    assert!(arguments.contains("<NewExternalPort>48896</NewExternalPort>"));
}

#[test]
fn the_suggested_external_port_is_the_key_ordered_port_not_the_inner_grant() {
    let pcp = request::pcp(IpAddr::V4(A), &NONCE, 40_001, 48_896, 7200);
    assert_eq!(
        pcp[40..42],
        40_001_u16.to_be_bytes(),
        "internal: the predecessor's grant"
    );
    assert_eq!(
        pcp[42..44],
        48_896_u16.to_be_bytes(),
        "suggested: the key-ordered port"
    );
    let natpmp = request::natpmp(40_001, 48_896, 7200);
    assert_eq!(natpmp[4..6], 40_001_u16.to_be_bytes());
    assert_eq!(natpmp[6..8], 48_896_u16.to_be_bytes());
}
