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
async fn pcp_announce_is_presence_and_epoch_only_and_lower_epoch_resets() {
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
    let mut epoch = PcpEpoch::new(100);
    assert_eq!(epoch.observe(101), EpochObservation::Advanced);
    assert_eq!(epoch.observe(7), EpochObservation::GrantInvalidated);
    assert_eq!(gateway.requests().len(), 1);
}

#[test]
fn address_comparison_is_private_and_does_not_format_addresses() {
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
    let formatted = format!(
        "{:?} {}",
        AddressComparison::Match,
        AddressComparison::Match
    );
    assert_eq!(formatted, "match match");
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
