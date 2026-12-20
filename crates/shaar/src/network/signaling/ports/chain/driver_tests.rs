//! Driver tests of the chain step against fake gateways on the loopback.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{net::UdpSocket, time::Instant};

use super::{AttemptBudget, ChainOutcome, next_gateway};
use crate::network::signaling::ports::mapping::upnp::fake::{self as igd_fake, Script};
use crate::network::signaling::ports::{
    mapping::{Gateway, Mapping, MappingDetails, Protocol},
    trace::{Hop, classify},
};

const A: Ipv4Addr = Ipv4Addr::new(100, 64, 7, 9);
const P1: u16 = 40_001;
const PORT: u16 = 48_896;
const LIFETIME: Duration = Duration::from_secs(7200);
/// The observed hop address of the tests: a private router behind the first gateway.
const HOP: Ipv4Addr = Ipv4Addr::new(192, 168, 7, 1);
const NONCE: [u8; 12] = [9; 12];

fn is_pcp(request: &[u8]) -> bool {
    request.first() == Some(&2)
}

/// The PCP answer to a MAP request: the request's own nonce and ports.
fn pcp_answer(request: &[u8], code: u8, external_port: u16) -> Vec<u8> {
    let mut reply = request.to_vec();
    reply[1] = 0x81;
    reply[3] = code;
    reply[4..8].copy_from_slice(&7200_u32.to_be_bytes());
    reply[42..44].copy_from_slice(&external_port.to_be_bytes());
    reply[44..60].copy_from_slice(&Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped().octets());
    reply
}

fn natpmp_map_answer(request: &[u8], code: u16, external_port: u16) -> Vec<u8> {
    let mut reply = vec![0_u8; 16];
    reply[1] = 129;
    reply[2..4].copy_from_slice(&code.to_be_bytes());
    reply[8..10].copy_from_slice(&request[4..6]);
    reply[10..12].copy_from_slice(&external_port.to_be_bytes());
    reply[12..16].copy_from_slice(&3600_u32.to_be_bytes());
    reply
}

fn natpmp_external_answer() -> Vec<u8> {
    let mut reply = vec![0_u8; 12];
    reply[1] = 128;
    reply[8..12].copy_from_slice(&Ipv4Addr::new(203, 0, 113, 7).octets());
    reply
}

/// Speaks NAT-PMP only: a PCP request gets "unsupported version".
fn natpmp_only(request: &[u8]) -> Vec<Vec<u8>> {
    if is_pcp(request) {
        vec![vec![0, 129, 0, 1, 0, 0, 0, 0]]
    } else if request.len() == 2 {
        vec![natpmp_external_answer()]
    } else {
        vec![natpmp_map_answer(request, 0, 50_002)]
    }
}

/// Speaks NAT-PMP only and ignores PCP: a router that drops unknown UDP/5351.
fn natpmp_with_silent_pcp(request: &[u8]) -> Vec<Vec<u8>> {
    if is_pcp(request) {
        Vec::new()
    } else if request.len() == 2 {
        vec![natpmp_external_answer()]
    } else {
        vec![natpmp_map_answer(request, 0, 50_002)]
    }
}

/// The production budget's shape with a scaled first wait: 16 datagrams, 4096
/// bytes, and one window of eight first waits.
fn production_budget(contact: (SocketAddr, SocketAddr), first_wait: Duration) -> AttemptBudget {
    AttemptBudget {
        max_packets: 16,
        max_out_bytes: 4096,
        first_wait,
        deadline: Instant::now() + first_wait * 8,
        contact: Some(contact),
    }
}

/// The NAT-PMP map requests among the recorded datagrams (version 0, 12 bytes).
fn natpmp_maps(requests: &[Vec<u8>]) -> usize {
    requests
        .iter()
        .filter(|request| request.first() == Some(&0) && request.len() == 12)
        .count()
}

/// A gateway on the loopback that records every datagram and answers with the
/// datagrams `reply_of` returns. With `spoof`, the answers leave from another
/// socket, so the driver's connected socket never receives them.
struct Fake {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fake {
    fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().unwrap().clone()
    }
}

async fn fake(reply_of: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static, spoof: bool) -> Fake {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&requests);
    let spoofer = if spoof {
        Some(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap())
    } else {
        None
    };
    let task = tokio::spawn(async move {
        let mut buffer = [0_u8; 128];
        loop {
            let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            let request = buffer[..length].to_vec();
            seen.lock().unwrap().push(request.clone());
            let replies = reply_of(&request);
            let sender = match &spoofer {
                Some(sender) => sender,
                None => &socket,
            };
            for reply in replies {
                let _ = sender.send_to(&reply, from).await;
            }
        }
    });
    Fake {
        address,
        requests,
        task,
    }
}

/// The first gateway R1 of the tests: a fictional router whose granted tuple the inner
/// grant carries; only its `local` address is real, because the driver binds to it.
fn first_gateway() -> Gateway {
    Gateway {
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 53_51),
        upnp: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 1900),
        local: IpAddr::V4(Ipv4Addr::LOCALHOST),
    }
}

fn inner_grant(lease: Option<Instant>) -> Mapping {
    Mapping {
        protocol: Protocol::Pcp,
        internal_port: PORT,
        external_port: P1,
        external_ip: Some(IpAddr::V4(A)),
        lifetime: LIFETIME,
        details: MappingDetails {
            lease_deadline: lease,
            nonce: [7; 12],
            igd: None,
        },
    }
}

fn live_inner() -> Mapping {
    inner_grant(Some(Instant::now() + LIFETIME))
}

fn budget(
    first_wait: Duration,
    seconds: u64,
    max_packets: u32,
    max_out_bytes: u32,
) -> AttemptBudget {
    AttemptBudget {
        max_packets,
        max_out_bytes,
        first_wait,
        deadline: Instant::now() + Duration::from_secs(seconds),
        contact: None,
    }
}

/// The budget of a step whose hop is the loopback `gateway`: its one UDP port stands in for
/// the hop's PCP/NAT-PMP port and SSDP port.
fn budget_at(
    gateway: &Fake,
    first_wait: Duration,
    seconds: u64,
    max_packets: u32,
    max_out_bytes: u32,
) -> AttemptBudget {
    AttemptBudget {
        contact: Some((gateway.address, gateway.address)),
        ..budget(first_wait, seconds, max_packets, max_out_bytes)
    }
}

fn hop(addr: Ipv4Addr) -> Option<Hop> {
    Some(Hop {
        ttl: 2,
        addr,
        class: classify(addr),
    })
}

fn zero() -> Duration {
    Duration::ZERO
}

#[tokio::test]
async fn a_refused_outer_request_reports_refused_and_stops() {
    let gateway = fake(|request| vec![pcp_answer(request, 2, 0)], false).await;
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(HOP),
        LIFETIME,
        budget_at(&gateway, Duration::from_millis(500), 5, 16, 4096),
        NONCE,
    )
    .await;
    assert_eq!(
        outcome,
        ChainOutcome::Refused {
            protocol: Protocol::Pcp,
            code: 2
        }
    );
    let requests = gateway.requests();
    assert!(!requests.is_empty());
    assert!(
        requests.iter().all(|request| is_pcp(request)),
        "an explicit refusal stops the step: no NAT-PMP datagram"
    );
}

#[tokio::test]
async fn a_reply_from_a_foreign_source_is_ignored() {
    // The replies leave from another socket, so the driver's connected socket drops them.
    // Only a PCP datagram is answered: the NAT-PMP slice sends 12-byte requests.
    let gateway = fake(
        |request| {
            if is_pcp(request) {
                vec![pcp_answer(request, 0, 50_003)]
            } else {
                Vec::new()
            }
        },
        true,
    )
    .await;
    // The UPnP leg of the last third searches a silent registered endpoint.
    let silent = igd_fake::start(Script {
        ssdp_answers: false,
        ..Script::standard()
    })
    .await;
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(HOP),
        LIFETIME,
        AttemptBudget {
            deadline: Instant::now() + Duration::from_millis(50),
            contact: Some((gateway.address, silent.ssdp)),
            ..budget_at(&gateway, Duration::from_millis(2), 1, 64, 4096)
        },
        NONCE,
    )
    .await;
    assert_eq!(
        outcome,
        ChainOutcome::SilentHop,
        "answers from a foreign source are never received"
    );
    assert!(
        !gateway.requests().is_empty(),
        "the PCP request reached the fake"
    );
}

#[tokio::test]
async fn natpmp_only_outer_hop_is_tried_after_pcp_unsupported_version() {
    let gateway = fake(natpmp_only, false).await;
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(HOP),
        LIFETIME,
        budget_at(&gateway, Duration::from_millis(500), 5, 16, 4096),
        NONCE,
    )
    .await;
    let ChainOutcome::Mapped { depth, grants } = outcome else {
        panic!("the NAT-PMP-only outer hop grants: {outcome:?}")
    };
    assert_eq!(depth, 2);
    assert_eq!(grants.len(), 2);
    // Inside-out: the inner grant first, unchanged.
    assert_eq!(grants[0].gateway, first_gateway().address);
    assert_eq!(grants[0].mapping.external_port, P1);
    // The outer grant at the hop address, granted in NAT-PMP.
    assert_eq!(grants[1].gateway, SocketAddr::new(IpAddr::V4(HOP), 53_51));
    assert_eq!(grants[1].mapping.protocol, Protocol::NatPmp);
    assert_eq!(grants[1].mapping.internal_port, P1);
    assert_eq!(grants[1].mapping.external_port, 50_002);
    assert_eq!(
        grants[1].mapping.external_ip,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
    );
    // The fake received the shifted tuple: internal p1, suggested the key-ordered port.
    let requests = gateway.requests();
    let natpmp = requests
        .iter()
        .find(|request| !is_pcp(request) && request.len() == 12)
        .expect("the outer NAT-PMP map request was sent");
    assert_eq!(
        &natpmp[4..6],
        &P1.to_be_bytes(),
        "the shifted internal port"
    );
    assert_eq!(
        &natpmp[6..8],
        &PORT.to_be_bytes(),
        "the key-ordered suggested port"
    );
    // Inside-out: hop 1 claims the local address it was mapped from, hop 2
    // claims the inner grant's external address A (the address the outer
    // router sees).
    assert_eq!(grants[0].client, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(grants[1].client, IpAddr::V4(A));
}

#[tokio::test]
async fn a_pcp_policy_refusal_does_not_fall_through_to_natpmp() {
    let gateway = fake(|request| vec![pcp_answer(request, 13, 0)], false).await;
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(HOP),
        LIFETIME,
        budget_at(&gateway, Duration::from_millis(500), 5, 16, 4096),
        NONCE,
    )
    .await;
    assert_eq!(
        outcome,
        ChainOutcome::Refused {
            protocol: Protocol::Pcp,
            code: 13
        }
    );
    assert!(
        !gateway.requests().is_empty(),
        "the PCP request reached the fake"
    );
    assert!(
        gateway.requests().iter().all(|request| is_pcp(request)),
        "a policy refusal never falls through: no NAT-PMP datagram"
    );
}

#[tokio::test]
async fn a_bounded_silent_hop_is_no_mapping_service() {
    let gateway = fake(|_| Vec::new(), false).await;
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(HOP),
        LIFETIME,
        budget_at(&gateway, zero(), 30, 16, 4096),
        NONCE,
    )
    .await;
    assert_eq!(outcome, ChainOutcome::NoMappingService);
    assert!(
        gateway.requests().len() <= 16,
        "the packet budget bounds the silence"
    );
}

#[tokio::test]
async fn the_packet_budget_is_enforced() {
    let gateway = fake(|_| Vec::new(), false).await;
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(HOP),
        LIFETIME,
        budget_at(&gateway, zero(), 30, 5, 4096),
        NONCE,
    )
    .await;
    assert_eq!(outcome, ChainOutcome::NoMappingService);
    assert!(gateway.requests().len() <= 5);
    // The byte budget alone also stops the step: one 60-byte PCP request exhausts 61 bytes.
    let gateway = fake(|_| Vec::new(), false).await;
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(HOP),
        LIFETIME,
        budget_at(&gateway, zero(), 30, 16, 61),
        NONCE,
    )
    .await;
    assert_eq!(outcome, ChainOutcome::NoMappingService);
    assert!(gateway.requests().len() <= 1);
}

#[tokio::test]
async fn a_missing_inner_grant_sends_zero_packets() {
    let gateway = fake(|request| vec![pcp_answer(request, 0, 50_003)], false).await;
    for inner in [
        inner_grant(None),
        inner_grant(Some(Instant::now())), // a deadline already reached
    ] {
        let outcome = next_gateway(
            first_gateway(),
            &inner,
            PORT,
            hop(HOP),
            LIFETIME,
            budget_at(&gateway, zero(), 5, 16, 4096),
            NONCE,
        )
        .await;
        assert_eq!(outcome, ChainOutcome::NoHop);
    }
    assert!(
        gateway.requests().is_empty(),
        "a dead inner grant ends the step before any socket sends"
    );
}

#[tokio::test]
async fn a_public_hop_is_a_public_boundary_before_any_packet() {
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(Ipv4Addr::new(8, 8, 8, 8)),
        LIFETIME,
        budget(zero(), 5, 16, 4096),
        NONCE,
    )
    .await;
    assert_eq!(
        outcome,
        ChainOutcome::PublicBoundary(Ipv4Addr::new(8, 8, 8, 8))
    );
}

#[tokio::test]
async fn an_off_link_link_local_hop_is_ambiguous_before_any_packet() {
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(Ipv4Addr::new(169, 254, 9, 9)),
        LIFETIME,
        budget(zero(), 5, 16, 4096),
        NONCE,
    )
    .await;
    assert_eq!(outcome, ChainOutcome::Ambiguous);
}

#[tokio::test]
async fn an_other_class_hop_is_ambiguous() {
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(Ipv4Addr::LOCALHOST),
        LIFETIME,
        budget(zero(), 5, 16, 4096),
        NONCE,
    )
    .await;
    assert_eq!(outcome, ChainOutcome::Ambiguous);
}

#[tokio::test]
async fn a_hop_equal_to_the_first_gateway_or_to_the_inner_address_is_ambiguous() {
    for addr in [Ipv4Addr::new(192, 168, 0, 1), A] {
        let outcome = next_gateway(
            first_gateway(),
            &live_inner(),
            PORT,
            hop(addr),
            LIFETIME,
            budget(zero(), 5, 16, 4096),
            NONCE,
        )
        .await;
        assert_eq!(outcome, ChainOutcome::Ambiguous, "{addr}");
    }
}

#[tokio::test]
async fn a_silent_udp_hop_falls_through_to_upnp_which_names_the_predecessor() {
    // Nothing listens on the PCP/NAT-PMP port: both UDP protocols end at once and UPnP is asked.
    let unused = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let closed = unused.local_addr().unwrap();
    drop(unused);
    let igd = igd_fake::start(Script::standard()).await;
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(HOP),
        LIFETIME,
        AttemptBudget {
            contact: Some((closed, igd.ssdp)),
            ..budget(Duration::from_millis(2), 5, 16, 4096)
        },
        NONCE,
    )
    .await;
    let ChainOutcome::Mapped { depth, grants } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(
        (depth, grants[1].gateway),
        (2, SocketAddr::new(IpAddr::V4(HOP), 53_51))
    );
    assert_eq!(
        (
            grants[1].mapping.protocol,
            grants[1].mapping.internal_port,
            grants[1].mapping.external_port
        ),
        (Protocol::Upnp, P1, PORT)
    );
    let add = igd
        .posts()
        .into_iter()
        .find(|post| post.action.ends_with("#AddPortMapping"))
        .expect("AddPortMapping");
    assert!(
        add.body.contains(
            "<NewInternalClient>100.64.7.9</NewInternalClient><NewEnabled>1</NewEnabled>"
        ),
        "{}",
        add.body
    );
    assert!(
        add.body
            .contains("<NewInternalPort>40001</NewInternalPort>")
            && add
                .body
                .contains("<NewExternalPort>48896</NewExternalPort>")
    );
    // Inside-out: hop 1 claims the local address it was mapped from, hop 2
    // claims the inner grant's external address A (the address the outer
    // router sees).
    assert_eq!(grants[0].client, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(grants[1].client, IpAddr::V4(A));
}

#[tokio::test]
async fn a_hop_silent_to_pcp_is_mapped_through_natpmp_by_the_production_budget() {
    let gateway = fake(natpmp_with_silent_pcp, false).await;
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(HOP),
        LIFETIME,
        production_budget(
            (gateway.address, gateway.address),
            Duration::from_millis(100),
        ),
        NONCE,
    )
    .await;
    let ChainOutcome::Mapped { depth, grants } = outcome else {
        panic!("the NAT-PMP-only outer hop grants: {outcome:?}")
    };
    assert_eq!((depth, grants.len()), (2, 2));
    assert_eq!(grants[1].gateway, SocketAddr::new(IpAddr::V4(HOP), 53_51));
    let granted = &grants[1].mapping;
    assert_eq!(granted.protocol, Protocol::NatPmp);
    assert_eq!((granted.internal_port, granted.external_port), (P1, 50_002));
    assert_eq!(
        granted.external_ip,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
    );
    let requests = gateway.requests();
    // With first wait w the PCP sends leave at 0, then w; the next would leave
    // at 3w, past the 8w/3 slice.
    // A stalled runner may drop a retransmission or add one: the invariant is
    // the bound, not the exact count.
    let pcp = requests.iter().filter(|request| is_pcp(request)).count();
    assert!(
        (1..=2).contains(&pcp),
        "at most two PCP datagrams fit in the first third: {pcp}"
    );
    let maps = natpmp_maps(&requests);
    assert!((1..=2).contains(&maps), "NAT-PMP maps stay bounded: {maps}");
    assert!(requests.len() <= 16, "the packet budget still bounds it");
}

#[tokio::test]
async fn a_hop_silent_to_pcp_and_natpmp_is_a_silent_hop_with_bounded_sends() {
    let gateway = fake(|_| Vec::new(), false).await;
    let silent = igd_fake::start(Script {
        ssdp_answers: false,
        ..Script::standard()
    })
    .await;
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(HOP),
        LIFETIME,
        production_budget((gateway.address, silent.ssdp), Duration::from_millis(100)),
        NONCE,
    )
    .await;
    assert_eq!(outcome, ChainOutcome::SilentHop);
    let requests = gateway.requests();
    // The sends leave at 0 and w inside the first third and at 8w/3 and 11w/3
    // inside the second; a stall can only remove one of them.
    let pcp = requests.iter().filter(|request| is_pcp(request)).count();
    assert!((1..=2).contains(&pcp), "PCP stays inside its third: {pcp}");
    let maps = natpmp_maps(&requests);
    assert!(
        (1..=2).contains(&maps),
        "NAT-PMP stays inside its third: {maps}"
    );
    assert!(requests.len() <= 16, "the packet budget still bounds it");
    assert!(silent.searches() > 0, "UPnP is entered with the last third");
}

#[tokio::test]
async fn a_hop_silent_to_udp_is_mapped_through_upnp_by_the_production_budget() {
    let gateway = fake(|_| Vec::new(), false).await;
    let igd = igd_fake::start(Script::standard()).await;
    let outcome = next_gateway(
        first_gateway(),
        &live_inner(),
        PORT,
        hop(HOP),
        LIFETIME,
        production_budget((gateway.address, igd.ssdp), Duration::from_millis(100)),
        NONCE,
    )
    .await;
    let ChainOutcome::Mapped { depth, grants } = outcome else {
        panic!("the UPnP-only outer hop grants: {outcome:?}")
    };
    assert_eq!((depth, grants.len()), (2, 2));
    assert_eq!(grants[1].gateway, SocketAddr::new(IpAddr::V4(HOP), 53_51));
    let granted = &grants[1].mapping;
    assert_eq!(
        (
            granted.protocol,
            granted.internal_port,
            granted.external_port
        ),
        (Protocol::Upnp, P1, PORT)
    );
    let requests = gateway.requests();
    let pcp = requests.iter().filter(|request| is_pcp(request)).count();
    assert!((1..=2).contains(&pcp), "PCP stays inside its third: {pcp}");
    let maps = natpmp_maps(&requests);
    assert!(
        (1..=2).contains(&maps),
        "NAT-PMP stays inside its third: {maps}"
    );
    let add = igd
        .posts()
        .into_iter()
        .find(|post| post.action.ends_with("#AddPortMapping"))
        .expect("AddPortMapping");
    assert!(
        add.body
            .contains("<NewInternalClient>100.64.7.9</NewInternalClient>"),
        "{}",
        add.body
    );
}
