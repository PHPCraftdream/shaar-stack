use super::super::*;
use super::fake;
use std::net::Ipv4Addr;

#[tokio::test]
async fn natpmp_external_address_is_read_without_map_or_delete() {
    let gateway = fake(|_, _| {
        let mut reply = vec![0; 12];
        reply[1] = 128;
        reply[4..8].copy_from_slice(&123_u32.to_be_bytes());
        reply[8..12].copy_from_slice(&[8, 8, 8, 8]);
        vec![reply]
    })
    .await;
    let result = query_natpmp_external(gateway.address).await.unwrap();
    assert_eq!(result, Ipv4Addr::new(8, 8, 8, 8));
    assert_eq!(gateway.requests(), [vec![0, 0]]);
}

#[tokio::test]
async fn pcp_announce_is_presence_and_epoch_only() {
    let gateway = fake(|_, request| {
        assert_eq!(request.len(), 24);
        assert_eq!(&request[..8], [2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            &request[8..24],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]
        );
        let mut reply = request.to_vec();
        reply[1] = 128;
        reply[8..12].copy_from_slice(&100_u32.to_be_bytes());
        reply[12..24].fill(0);
        vec![reply]
    })
    .await;
    let announcement = query_pcp_announce(gateway.address).await.unwrap();
    assert_eq!(announcement.epoch, 100);
    assert_eq!(gateway.requests().len(), 1);
}

#[tokio::test]
async fn nat_pmp_keeper_retains_then_replaces_a_missing_external_address() {
    let _flake = crate::startup::facade::tests::Flake959Guard::new(
        "nat_pmp_external_address_retention",
        || "live NAT-PMP keeper; silent address lookup then updated address".to_owned(),
    );
    let mut map_requests = 0;
    let gateway = fake(move |index, request| {
        if request.first() == Some(&0) && request.get(1) == Some(&1) {
            if request.get(8..12) != Some(&[0; 4]) {
                map_requests += 1;
            }
            let mut replies = super::natpmp_only(index, request);
            for reply in &mut replies {
                reply[12..16].copy_from_slice(&request[8..12]);
            }
            return replies;
        }
        if request.first() == Some(&0) && request.get(1) == Some(&0) {
            return match map_requests {
                1 => super::natpmp_only(index, request),
                2 => Vec::new(),
                _ => {
                    let mut reply = vec![0; 12];
                    reply[1] = 128;
                    reply[8..12].copy_from_slice(&[203, 0, 113, 8]);
                    vec![reply]
                }
            };
        }
        super::natpmp_only(index, request)
    })
    .await;
    let keeper =
        super::super::Keeper::start(super::gateway_of(&gateway), super::INTERNAL, super::FAST);
    let mut state = keeper.watch();
    let initial = super::mapped_matching(&mut state, |_| true).await;
    assert_eq!(
        initial.external_ip,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
    );

    tokio::time::timeout(Duration::from_secs(5), state.changed())
        .await
        .expect("renewal with silent address lookup arrives")
        .expect("keeper remains alive");
    let retained = match &*state.borrow_and_update() {
        super::super::State::Mapped(mapping) => mapping.clone(),
        other => panic!("expected retained live mapping, got {other:?}"),
    };
    assert_eq!(retained.external_ip, initial.external_ip);
    assert_ne!(
        retained.details.lease_deadline,
        initial.details.lease_deadline
    );

    tokio::time::timeout(Duration::from_secs(5), state.changed())
        .await
        .expect("renewal with new address arrives")
        .expect("keeper remains alive");
    let replaced = match &*state.borrow_and_update() {
        super::super::State::Mapped(mapping) => mapping.clone(),
        other => panic!("expected renewed live mapping, got {other:?}"),
    };
    assert_eq!(
        replaced.external_ip,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)))
    );
    assert_ne!(replaced.external_ip, initial.external_ip);
    keeper.stop().await;
}

fn epoch_step(base: u32, next: u32, seconds: u64) -> EpochObservation {
    let mut epoch = PcpEpoch::new();
    assert_eq!(
        epoch.observe(base, Duration::ZERO),
        EpochObservation::Unchanged
    );
    epoch.observe(next, Duration::from_secs(seconds))
}

#[test]
fn pcp_epoch_classifies_valid_advances_and_tolerated_steps() {
    // First observation has no baseline and is accepted as Unchanged.
    let mut epoch = PcpEpoch::new();
    assert_eq!(
        epoch.observe(100, Duration::ZERO),
        EpochObservation::Unchanged
    );
    // 60s/+60: client 60, server 60; 62<60-3=57 false, 62<57 false: valid advance.
    assert_eq!(epoch_step(100, 160, 60), EpochObservation::Advanced);
    // 60s/+61: 62<61-3=58 false, 63<60-3=57 false: valid advance.
    assert_eq!(epoch_step(100, 161, 60), EpochObservation::Advanced);
    // -1 over 1s: client 1, server -1; 3<-1 false (trunc), 1<1 false: Unchanged.
    assert_eq!(epoch_step(101, 100, 1), EpochObservation::Unchanged);
    // 0 over 1s: client 1, server 0; 1+2=3<0-0=0 false, 0+2=2<1-1/16=1 false: Unchanged.
    assert_eq!(epoch_step(100, 100, 1), EpochObservation::Unchanged);
    // zero/zero: client 0, server 0; 0+2=2<0-0=0 false, 0+2=2<0-0=0 false: Unchanged.
    assert_eq!(epoch_step(100, 100, 0), EpochObservation::Unchanged);
    // First equality boundary: 58s/+64; 60<64-4=60 false, 66<55 false: strictly
    // equal boundary is valid. Advanced.
    assert_eq!(epoch_step(100, 164, 58), EpochObservation::Advanced);
    // Second equality boundary: 64s/+58; 66<55 false, 60<64-4=60 false: strictly
    // equal boundary is valid. Advanced.
    assert_eq!(epoch_step(100, 158, 64), EpochObservation::Advanced);
}

#[test]
fn pcp_epoch_invalidates_inconsistent_epochs_and_replaces_the_baseline() {
    // An elapsed time at the end of the integer range cannot overflow the arithmetic: the delta
    // is clamped to 2^40, and 60+2 < 2^40 - 2^36 holds, so the epoch is invalid.
    assert_eq!(
        epoch_step(100, 160, u64::MAX),
        EpochObservation::GrantInvalidated
    );
    assert_eq!(
        epoch_step(100, 160, (1_u64 << 63) - 1),
        EpochObservation::GrantInvalidated
    );
    // +1000 over 10s: client 10, server 1000; 12<1000-62=938 true: invalid.
    assert_eq!(
        epoch_step(100, 1100, 10),
        EpochObservation::GrantInvalidated
    );
    // Restart 101->7 over 100s: server -94, -94/16=-5 truncated;
    // 102<-94+5=-89 false, -92<100-6=94 true: invalid.
    assert_eq!(epoch_step(101, 7, 100), EpochObservation::GrantInvalidated);
    let mut epoch = PcpEpoch::new();
    assert_eq!(
        epoch.observe(101, Duration::ZERO),
        EpochObservation::Unchanged
    );
    assert_eq!(
        epoch.observe(7, Duration::from_secs(100)),
        EpochObservation::GrantInvalidated
    );
    // After invalidation 7 is the baseline: 7->8 over 1s has client 1, server 1;
    // 3<1 false, 3<1 false: Advanced (against 101, -93 over 1s would be invalid).
    assert_eq!(
        epoch.observe(8, Duration::from_secs(1)),
        EpochObservation::Advanced
    );
    // A valid observation also becomes the new baseline: 100->160 over 60s has
    // client 60, server 60; 62<60-3=57 false, 62<57 false: Advanced.
    let mut baseline = PcpEpoch::new();
    assert_eq!(
        baseline.observe(100, Duration::ZERO),
        EpochObservation::Unchanged
    );
    assert_eq!(
        baseline.observe(160, Duration::from_secs(60)),
        EpochObservation::Advanced
    );
    // Then 160->220 over 60s (baseline 160): client 60, server 60; 62<57 false,
    // 62<57 false: Advanced (against 100, server 120 would be invalid).
    assert_eq!(
        baseline.observe(220, Duration::from_secs(60)),
        EpochObservation::Advanced
    );
}

#[test]
fn address_comparison_filters_public_addresses_and_formats_variants() {
    let ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let other = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    assert_eq!(
        compare_router_vote(Some(ip), Some(ip)),
        AddressComparison::Match
    );
    assert_eq!(
        compare_router_vote(Some(ip), Some(other)),
        AddressComparison::Mismatch
    );
    assert_eq!(
        compare_router_vote(None, Some(ip)),
        AddressComparison::Unknown
    );
    assert_eq!(
        compare_router_vote(Some(ip), None),
        AddressComparison::Unknown
    );
    assert_eq!(
        compare_router_vote(Some(ip), Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))),
        AddressComparison::Unknown
    );
    assert_eq!(
        compare_router_vote(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), Some(ip)),
        AddressComparison::Unknown
    );
    assert_eq!(
        compare_router_vote(Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), Some(ip)),
        AddressComparison::Unknown
    );
    assert_eq!(
        compare_router_vote(
            Some("2001:db8::1".parse().unwrap()),
            Some("8.8.8.8".parse().unwrap())
        ),
        AddressComparison::Unknown
    );
    assert_eq!(
        compare_router_vote(
            Some("3fff::1".parse().unwrap()),
            Some("8.8.8.8".parse().unwrap())
        ),
        AddressComparison::Unknown
    );
    let mapped_public = IpAddr::V6(Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped());
    let mapped_private = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 1).to_ipv6_mapped());
    assert_eq!(
        compare_router_vote(Some(mapped_public), Some(ip)),
        AddressComparison::Match
    );
    assert_eq!(
        compare_router_vote(Some(mapped_public), Some(other)),
        AddressComparison::Mismatch
    );
    assert_eq!(
        compare_router_vote(Some(mapped_private), Some(mapped_private)),
        AddressComparison::Unknown
    );
    // 192.0.1.0/24 is ordinary space (only 192.0.0.0/24 and 192.0.2.0/24 are special).
    let ordinary: IpAddr = "192.0.1.1".parse().unwrap();
    assert_eq!(
        compare_router_vote(Some(ordinary), Some(ordinary)),
        AddressComparison::Match
    );
    for special in ["192.0.0.1", "192.0.2.1"] {
        let special: IpAddr = special.parse().unwrap();
        assert_eq!(
            compare_router_vote(Some(special), Some(special)),
            AddressComparison::Unknown
        );
    }
    let six_to_four: IpAddr = "2002::".parse().unwrap();
    assert_eq!(
        compare_router_vote(Some(six_to_four), Some(six_to_four)),
        AddressComparison::Unknown
    );
    let global_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
    assert_eq!(
        compare_router_vote(Some(global_v6), Some(global_v6)),
        AddressComparison::Match
    );
    // AddressComparison carries no addresses, so its API cannot format inputs.
    for (value, text) in [
        (AddressComparison::Match, "match"),
        (AddressComparison::Mismatch, "mismatch"),
        (AddressComparison::Unknown, "unknown"),
    ] {
        assert_eq!(format!("{value:?}"), text);
        assert_eq!(format!("{value}"), text);
    }
}

fn pcp_reply(version: u8, opcode: u8, result: u8) -> Vec<u8> {
    let mut reply = vec![0; 24];
    reply[0] = version;
    reply[1] = opcode;
    reply[3] = result;
    reply
}

#[tokio::test]
async fn strict_query_errors_never_yield_a_fact() {
    let short = fake(|_, _| vec![vec![0, 128]]).await;
    assert_eq!(
        query_natpmp_external(short.address).await,
        Err(FactError::Malformed)
    );

    let wrong_version_natpmp = fake(|_, _| {
        let mut reply = vec![0; 12];
        reply[0] = 1;
        reply[1] = 128;
        reply[4..8].copy_from_slice(&123_u32.to_be_bytes());
        reply[8..12].copy_from_slice(&[8, 8, 8, 8]);
        vec![reply]
    })
    .await;
    assert_eq!(
        query_natpmp_external(wrong_version_natpmp.address).await,
        Err(FactError::WrongVersion)
    );

    let wrong_opcode = fake(|_, _| vec![vec![0, 129, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]]).await;
    assert_eq!(
        query_natpmp_external(wrong_opcode.address).await,
        Err(FactError::WrongOpcode)
    );

    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let receiver = UdpSocket::bind(address).await.unwrap();
    let gateway_address = receiver.local_addr().unwrap();
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let responder = tokio::spawn(async move {
        let mut request = [0_u8; 16];
        let (_, client) = receiver.recv_from(&mut request).await.unwrap();
        sender
            .send_to(&[0, 128, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8], client)
            .await
            .unwrap();
    });
    assert_eq!(
        query_natpmp_external(gateway_address).await,
        Err(FactError::WrongSource)
    );
    responder.await.unwrap();

    let truncated_pcp = fake(|_, _| {
        vec![vec![
            2, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]]
    })
    .await;
    assert_eq!(
        query_pcp_announce(truncated_pcp.address).await,
        Err(FactError::Malformed)
    );

    let bad_version = fake(|_, _| vec![pcp_reply(1, 128, 0)]).await;
    assert_eq!(
        query_pcp_announce(bad_version.address).await,
        Err(FactError::WrongVersion)
    );
    let bad_opcode = fake(|_, _| vec![pcp_reply(2, 129, 0)]).await;
    assert_eq!(
        query_pcp_announce(bad_opcode.address).await,
        Err(FactError::WrongOpcode)
    );
    let reserved_result = fake(|_, _| {
        let mut reply = pcp_reply(2, 128, 0);
        reply[2] = 1;
        vec![reply]
    })
    .await;
    assert_eq!(
        query_pcp_announce(reserved_result.address).await,
        Err(FactError::Malformed)
    );

    let refused_pcp = fake(|_, _| vec![pcp_reply(2, 128, 2)]).await;
    assert_eq!(
        query_pcp_announce(refused_pcp.address).await,
        Err(FactError::Refused(2))
    );

    let refused = fake(|_, _| vec![vec![0, 128, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]]).await;
    assert_eq!(
        query_natpmp_external(refused.address).await,
        Err(FactError::Refused(2))
    );
}
