// Leaf LOG-1: the keeper's one line per change of the outcome class.

use super::super::Transport;
use super::super::keeper::{Outcome, outcome_line};
use super::super::*;
use super::{
    EXTERNAL_IP, FAST, INTERNAL, LIFETIME, LOCAL, fake, gateway_of, is_pcp, mapped, pcp_answer,
};

fn granted(protocol: Protocol, lifetime: Duration) -> Result<Mapping, MapError> {
    Ok(Mapping {
        protocol,
        internal_port: INTERNAL,
        transport: Transport::Udp,
        external_port: 51_234,
        external_ip: Some(IpAddr::V4(EXTERNAL_IP)),
        lifetime,
        details: MappingDetails {
            lease_deadline: Some(tokio::time::Instant::now() + lifetime),
            nonce: fresh_nonce(),
            igd: None,
        },
    })
}

#[test]
fn the_first_grant_prints_one_line_with_the_protocol_and_the_lifetime() {
    let result = granted(Protocol::Pcp, Duration::from_secs(5_400));
    assert_eq!(
        outcome_line(None, &result).as_deref(),
        Some("shaar: router mapping outcome=granted protocol=pcp lifetime_s=5400")
    );
    for (protocol, token) in [(Protocol::NatPmp, "nat-pmp"), (Protocol::Upnp, "upnp")] {
        let line = outcome_line(None, &granted(protocol, LIFETIME)).unwrap();
        assert!(line.contains(&format!("protocol={token} ")), "{line}");
    }
}

#[test]
fn a_renewal_or_a_repeat_of_the_same_class_prints_nothing() {
    let first = granted(Protocol::Pcp, Duration::from_secs(5_400));
    let renewed = granted(Protocol::Pcp, Duration::from_secs(1_800));
    assert_eq!(outcome_line(Some(Outcome::of(&first)), &renewed), None);
    for error in [
        MapError::Refused(2),
        MapError::Silent,
        MapError::Unsupported,
        MapError::Io,
        MapError::NoGateway,
    ] {
        let failed = Err(error);
        assert!(outcome_line(None, &failed).is_some());
        assert_eq!(outcome_line(Some(Outcome::of(&failed)), &failed), None);
    }
}

#[test]
fn granted_then_refused_prints_one_line_with_the_reason() {
    let first = granted(Protocol::Upnp, LIFETIME);
    let previous = Some(Outcome::of(&first));
    let expected = [
        (MapError::Refused(2), "refused:2"),
        (MapError::Silent, "silent"),
        (MapError::Unsupported, "unsupported"),
        (MapError::Io, "io"),
        (MapError::NoGateway, "no-gateway"),
    ];
    for (error, reason) in expected {
        assert_eq!(
            outcome_line(previous, &Err(error)),
            Some(format!(
                "shaar: router mapping outcome=unavailable reason={reason}"
            ))
        );
    }
}

#[test]
fn a_changed_reason_or_a_grant_after_a_failure_prints_again() {
    let silent = Some(Outcome::of(&Err(MapError::Silent)));
    assert!(outcome_line(silent, &Err(MapError::Refused(3))).is_some());
    let refused = Some(Outcome::of(&Err(MapError::Refused(2))));
    assert!(outcome_line(refused, &Err(MapError::Refused(3))).is_some());
    let line = outcome_line(refused, &granted(Protocol::NatPmp, LIFETIME)).unwrap();
    assert!(line.contains("outcome=granted"), "{line}");
    // Another protocol is another class.
    let pcp = Some(Outcome::of(&granted(Protocol::Pcp, LIFETIME)));
    assert!(outcome_line(pcp, &granted(Protocol::Upnp, LIFETIME)).is_some());
}

#[test]
fn a_line_never_names_an_address_or_a_port() {
    let result = granted(Protocol::Pcp, Duration::from_secs(5_400));
    let line = outcome_line(None, &result).unwrap();
    for secret in [
        INTERNAL.to_string(),
        "51234".to_owned(),
        EXTERNAL_IP.to_string(),
        "203".to_owned(),
    ] {
        assert!(!line.contains(&secret), "{secret} in {line}");
    }
}

#[tokio::test]
async fn a_router_mapping_starts_only_where_there_is_something_to_map() {
    let gateway = fake(|_, request| vec![pcp_answer(request, 0, INTERNAL)]).await;
    let setting = RouterMapping::Gateway(gateway_of(&gateway), FAST);
    let bound = |port| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    assert!(RouterMapping::Off.start(bound(INTERNAL)).is_none());
    assert!(
        setting.start(bound(0)).is_none(),
        "port zero has nothing to map"
    );
    // The home router is not asked for an endpoint that is bound to loopback.
    let loopback = SocketAddr::new(LOCAL, INTERNAL);
    assert!(RouterMapping::HomeRouter.start(loopback).is_none());
    assert_eq!(RouterMapping::default(), RouterMapping::Off);
    assert!(gateway.requests().is_empty());

    let keeper = setting
        .start(bound(INTERNAL))
        .expect("a keeper for a bound port");
    let mapping = mapped(&keeper).await;
    assert_eq!(mapping.internal_port, INTERNAL);
    keeper.stop().await;
    let requests = gateway.requests();
    let is_map = |request: &[u8]| {
        is_pcp(request) && request.len() == 60 && request[1] == 1 && request[36] == 17
    };
    assert!(
        requests.iter().any(|request| {
            is_map(request)
                && request[4..8] != [0, 0, 0, 0]
                && request[40..42] == INTERNAL.to_be_bytes()
        }),
        "a MAP request for the bound port"
    );
    assert!(
        requests
            .iter()
            .any(|r| is_map(r) && r[4..8] == [0, 0, 0, 0]),
        "stopping deletes it"
    );
}
