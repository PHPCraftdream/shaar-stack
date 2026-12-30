//! The UPnP leg of the chain, of the keeper and of the measurement: a fake UPnP gateway next to
//! a fake PCP port that is silent or answers.

use std::time::Duration;
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Instant as StdInstant,
};

use super::super::{
    DEFAULT_TIMING, Gateway, Keeper, MapError, Protocol, State, Timing, map_any, map_upnp,
    measure_upnp, release, renew,
    tests::{fake as pcp_fake, pcp_answer},
};
use super::fake::{self, Script};

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const INTERNAL: u16 = 48_896;
const LIFETIME: Duration = Duration::from_secs(7200);
const BUDGET: Duration = Duration::from_secs(2);
const SHORT: Duration = Duration::from_millis(600);
const WAIT: Duration = Duration::from_secs(10);

fn gateway(pcp: &super::super::tests::Fake, upnp: &fake::Fake) -> Gateway {
    Gateway {
        address: pcp.address,
        upnp: upnp.ssdp,
        local: LOCAL,
    }
}

async fn silent_pcp() -> super::super::tests::Fake {
    pcp_fake(|_, _| Vec::new()).await
}

#[tokio::test]
async fn the_chain_falls_back_to_upnp_when_pcp_and_nat_pmp_are_silent() {
    let pcp = silent_pcp().await;
    let upnp = fake::start(Script::standard()).await;
    let mapping = map_any(gateway(&pcp, &upnp), INTERNAL, LIFETIME, SHORT)
        .await
        .unwrap();
    assert_eq!(mapping.protocol, Protocol::Upnp);
    assert_eq!(
        (mapping.internal_port, mapping.external_port),
        (INTERNAL, INTERNAL)
    );
    assert_eq!(mapping.external_ip, Some(IpAddr::V4(fake::EXTERNAL)));
    assert_eq!(mapping.lifetime, LIFETIME);
    assert!(
        !pcp.requests().is_empty(),
        "PCP and NAT-PMP were asked first"
    );
}

#[tokio::test]
async fn a_pcp_grant_ends_the_chain_before_upnp_is_asked() {
    let pcp = pcp_fake(|_, request| vec![pcp_answer(request, 0, INTERNAL)]).await;
    let upnp = fake::start(Script::standard()).await;
    let mapping = map_any(gateway(&pcp, &upnp), INTERNAL, LIFETIME, BUDGET)
        .await
        .unwrap();
    assert_eq!(mapping.protocol, Protocol::Pcp);
    assert_eq!(super::search_invocations(upnp.ssdp), 0);
    assert!(upnp.gets().is_empty() && upnp.posts().is_empty());
}

#[tokio::test]
async fn the_chain_reports_the_most_telling_of_its_errors() {
    let silent_upnp = Script {
        ssdp_answers: false,
        ..Script::standard()
    };
    let refusing_upnp = Script {
        soap: Box::new(|_, _| fake::fault(718)),
        ..Script::standard()
    };
    let no_service = Script {
        description: fake::description(&[]),
        ..Script::standard()
    };
    let cases = [
        (true, silent_upnp, MapError::Refused(2)),
        (false, refusing_upnp, MapError::Refused(718)),
        (false, no_service, MapError::Unsupported),
        (
            false,
            Script {
                ssdp_answers: false,
                ..Script::standard()
            },
            MapError::Silent,
        ),
    ];
    for (pcp_refuses, script, expected) in cases {
        let pcp = if pcp_refuses {
            pcp_fake(|_, request| vec![pcp_answer(request, 2, 0)]).await
        } else {
            silent_pcp().await
        };
        let upnp = fake::start(script).await;
        let result = map_any(gateway(&pcp, &upnp), INTERNAL, LIFETIME, SHORT).await;
        assert_eq!(result, Err(expected));
    }
}

#[tokio::test]
async fn a_upnp_mapping_is_renewed_and_released_at_its_own_endpoint() {
    let pcp = silent_pcp().await;
    let upnp = fake::start(Script::standard()).await;
    let gateway = gateway(&pcp, &upnp);
    let mapping = map_upnp(gateway, INTERNAL, LIFETIME, BUDGET).await.unwrap();
    let gets_at_map = upnp.gets();
    assert!(
        !gets_at_map.is_empty(),
        "the initial discovery fetched the description"
    );
    let searches_at_map = super::search_invocations(upnp.ssdp);
    assert!(searches_at_map >= 1, "{searches_at_map}");
    let renewed = renew(
        gateway.address,
        LOCAL,
        &mapping,
        Duration::from_secs(3600),
        BUDGET,
    )
    .await
    .unwrap();
    assert_eq!(renewed.protocol, Protocol::Upnp);
    assert_eq!(renewed.lifetime, Duration::from_secs(3600));
    assert_eq!(renewed.external_ip, mapping.external_ip);
    release(gateway.address, LOCAL, &renewed).await.unwrap();
    assert_eq!(
        upnp.actions(),
        [
            "AddPortMapping",
            "GetExternalIPAddress",
            "AddPortMapping",
            "GetExternalIPAddress",
            "DeletePortMapping"
        ]
    );
    assert_eq!(
        upnp.gets(),
        gets_at_map,
        "the renewal and the release do not search again"
    );
    assert_eq!(
        super::search_invocations(upnp.ssdp),
        searches_at_map,
        "no fresh SSDP search after the initial discovery, retries included"
    );
    assert!(pcp.requests().is_empty(), "the PCP port is not asked");
}

/// The pace of the keeper test: the lifetime is two seconds, so a renewal comes after one.
const FAST: Timing = Timing {
    lifetime: Duration::from_secs(2),
    request_budget: Duration::from_millis(300),
    min_renew: Duration::from_millis(50),
    retry: Duration::from_millis(100),
    silent_retry: Duration::from_millis(100),
    recheck: Duration::from_secs(60),
};

/// A test-only gateway script for the lease-expiry race: the first `AddPortMapping` (the
/// initial grant) succeeds with a finite lease, every later finite-lease `AddPortMapping`
/// (a renewal) is refused with UPnP error 725 `OnlyPermanentLeasesSupported`, and the
/// product's permanent zero-lease fallback succeeds. Everything else is standard. The
/// decision is semantic — a counter that only `AddPortMapping` advances — never an index
/// into the packet log.
fn expiry_race_script() -> Script {
    let adds = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let standard_soap = Script::standard().soap;
    Script {
        soap: Box::new(move |name, body| {
            if name == "AddPortMapping" {
                let seen = adds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let permanent = body.contains("<NewLeaseDuration>0</NewLeaseDuration>");
                if seen >= 1 && !permanent {
                    return fake::fault(725);
                }
            }
            standard_soap(name, body)
        }),
        ..Script::standard()
    }
}

#[tokio::test]
async fn the_keeper_holds_a_upnp_mapping_renews_it_and_deletes_it_on_stop() {
    let pcp = silent_pcp().await;
    let upnp = fake::start(expiry_race_script()).await;
    let keeper = Keeper::start(gateway(&pcp, &upnp), INTERNAL, FAST);
    let mut watch = keeper.watch();
    let mapped = tokio::time::timeout(
        Duration::from_secs(5),
        watch.wait_for(|state| matches!(state, State::Mapped(_))),
    )
    .await
    .expect("mapped in time")
    .expect("keeper alive")
    .clone();
    let mapping = match mapped {
        State::Mapped(mapping) => mapping,
        other => panic!("{other:?}"),
    };
    let gets_at_map = upnp.gets();
    assert!(
        !gets_at_map.is_empty(),
        "the initial discovery fetched the description"
    );
    let searches_at_map = super::search_invocations(upnp.ssdp);
    assert!(searches_at_map >= 1, "{searches_at_map}");
    assert_eq!(mapping.protocol, Protocol::Upnp);
    let initial_deadline = mapping.details.lease_deadline;
    assert!(
        initial_deadline.is_some(),
        "the first grant carries a finite lease"
    );
    let renewed = tokio::time::timeout(
        Duration::from_secs(5),
        watch.wait_for(|state| {
            matches!(
                state,
                State::Mapped(m) if m.details.lease_deadline != initial_deadline
            )
        }),
    )
    .await
    .expect("renewed in time")
    .expect("keeper alive")
    .clone();
    let State::Mapped(renewed) = renewed else {
        panic!("expected renewed mapping")
    };
    assert_eq!(renewed.protocol, Protocol::Upnp);
    assert!(
        renewed.details.lease_deadline.is_none(),
        "the renewal fell back to a permanent zero lease: {:?}",
        renewed.details.lease_deadline
    );
    keeper.stop().await;
    let actions = upnp.actions();
    assert_eq!(actions.first().map(String::as_str), Some("AddPortMapping"));
    assert!(
        actions.contains(&"DeletePortMapping".to_owned()),
        "the permanent mapping is deleted on stop: {actions:?}"
    );
    assert!(
        actions.iter().filter(|a| *a == "AddPortMapping").count() >= 3,
        "initial grant, refused renewal and zero-lease fallback: {actions:?}"
    );
    let adds = upnp.posts();
    assert!(
        adds.iter().any(|post| {
            post.action.ends_with("#AddPortMapping")
                && post.body.contains("<NewLeaseDuration>0</NewLeaseDuration>")
        }),
        "the permanent fallback re-Added with a zero lease: {adds:?}"
    );
    assert_eq!(upnp.gets(), gets_at_map, "a renewal does not search again");
    assert_eq!(
        super::search_invocations(upnp.ssdp),
        searches_at_map,
        "the keeper starts no fresh SSDP search after the discovery, retries included"
    );
}

#[tokio::test]
async fn the_measurement_names_the_scope_of_the_external_address_and_deletes_the_mapping() {
    let pcp = silent_pcp().await;
    let upnp = fake::start(Script::standard()).await;
    let lines = measure_upnp(Some(gateway(&pcp, &upnp)), INTERNAL, false, BUDGET).await;
    assert_eq!(
        lines,
        [
            "port-map upnp result=granted external-port=48896 same-port=yes external-scope=public",
            "port-map upnp release=yes",
        ]
    );
    assert!(!lines.join("\n").contains("203.0.113.7"));
    let shown = measure_upnp(Some(gateway(&pcp, &upnp)), INTERNAL, true, BUDGET).await;
    assert!(
        shown[0].ends_with(" external-address=203.0.113.7"),
        "{shown:?}"
    );

    let behind_another_nat = Script {
        soap: Box::new(|name, body| {
            if name == "GetExternalIPAddress" {
                (
                    200,
                    fake::answer(
                        name,
                        "<NewExternalIPAddress>10.64.0.9</NewExternalIPAddress>",
                    ),
                )
            } else {
                (Script::standard().soap)(name, body)
            }
        }),
        ..Script::standard()
    };
    let upnp = fake::start(behind_another_nat).await;
    let lines = measure_upnp(Some(gateway(&pcp, &upnp)), INTERNAL, false, BUDGET).await;
    assert!(lines[0].ends_with("external-scope=private"), "{lines:?}");
}

#[tokio::test]
async fn the_measurement_names_a_refusal_silence_and_a_missing_gateway() {
    let pcp = silent_pcp().await;
    let refusing = fake::start(Script {
        soap: Box::new(|_, _| fake::fault(718)),
        ..Script::standard()
    })
    .await;
    let lines = measure_upnp(Some(gateway(&pcp, &refusing)), INTERNAL, false, BUDGET).await;
    assert_eq!(lines, ["port-map upnp result=refused:718"]);
    let silent = fake::start(Script {
        ssdp_answers: false,
        ..Script::standard()
    })
    .await;
    let started = StdInstant::now();
    let lines = measure_upnp(
        Some(gateway(&pcp, &silent)),
        INTERNAL,
        false,
        Duration::from_millis(400),
    )
    .await;
    assert_eq!(lines, ["port-map upnp result=silent"]);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(measure_upnp(None, INTERNAL, false, BUDGET).await.is_empty());
}

/// Fails on Windows if the report of a closed SSDP port ends the search before its deadline;
/// elsewhere an unconnected socket gets no report.
#[tokio::test]
async fn a_closed_search_port_is_silent_only_at_the_deadline() {
    let closed = {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        socket.local_addr().unwrap()
    };
    // Registered as a test endpoint, so that no search leaves the loopback.
    super::note_search_endpoint(closed);
    let started = StdInstant::now();
    let deadline = tokio::time::Instant::now() + SHORT;
    let result = super::search(closed, LOCAL, deadline).await;
    super::forget_search_endpoint(closed);
    assert_eq!(result, Err(MapError::Silent));
    assert!(started.elapsed() >= SHORT, "{:?}", started.elapsed());
}

/// The keeper's pace for the stop cases: only the first request is ever made.
fn stop_timing() -> Timing {
    Timing {
        request_budget: BUDGET,
        ..DEFAULT_TIMING
    }
}

#[tokio::test]
async fn a_stop_after_the_add_and_before_its_follow_up_deletes_the_mapping() {
    for permanent in [false, true] {
        let pcp = silent_pcp().await;
        let upnp = fake::start(Script {
            held_action: Some("GetExternalIPAddress"),
            soap: Box::new(move |name, body| match name {
                "AddPortMapping" if permanent && !body.contains("<NewLeaseDuration>0<") => {
                    fake::fault(725)
                }
                _ => (Script::standard().soap)(name, body),
            }),
            ..Script::standard()
        })
        .await;
        let keeper = Keeper::start(gateway(&pcp, &upnp), INTERNAL, stop_timing());
        // The permanent lease takes a second add.
        let posts = if permanent { 3 } else { 2 };
        tokio::time::timeout(WAIT, upnp.wait_for_posts(posts))
            .await
            .expect("the follow-up query in time");
        keeper.stop().await;
        assert_eq!(
            upnp.actions().last().map(String::as_str),
            Some("DeletePortMapping"),
            "permanent={permanent}"
        );
    }
}

#[tokio::test]
async fn a_stop_before_any_grant_sends_no_deletion() {
    let pcp = silent_pcp().await;
    let upnp = fake::start(Script {
        held_action: Some("AddPortMapping"),
        ..Script::standard()
    })
    .await;
    let keeper = Keeper::start(gateway(&pcp, &upnp), INTERNAL, stop_timing());
    tokio::time::timeout(WAIT, upnp.wait_for_posts(1))
        .await
        .expect("the add in time");
    keeper.stop().await;
    assert_eq!(upnp.actions(), ["AddPortMapping"]);
}

#[tokio::test]
async fn a_stop_before_the_nat_pmp_external_address_deletes_the_grant() {
    // Grants the map request and never tells the external address.
    let router = pcp_fake(|_, request| {
        if request[0] == 2 {
            vec![vec![0, 129, 0, 1, 0, 0, 0, 0]]
        } else if request[1] == 0 {
            Vec::new()
        } else {
            let mut reply = vec![0_u8; 16];
            reply[1] = 129;
            reply[8..10].copy_from_slice(&request[4..6]);
            reply[10..12].copy_from_slice(&request[4..6]);
            reply[12..16].copy_from_slice(&3600_u32.to_be_bytes());
            vec![reply]
        }
    })
    .await;
    let gateway = Gateway {
        address: router.address,
        upnp: router.address,
        local: LOCAL,
    };
    let keeper = Keeper::start(gateway, INTERNAL, stop_timing());
    tokio::time::timeout(WAIT, async {
        while !router
            .requests()
            .iter()
            .any(|request| request[..] == [0, 0])
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the external-address query in time");
    keeper.stop().await;
    assert!(router.requests().iter().any(|request| {
        request.len() == 12 && request[..2] == [0, 1] && request[8..12] == [0; 4]
    }));
}

/// The router says that the port is somebody else's and nothing about another one: a renewal
/// that ends so is a refusal and not a lost answer, which would keep the port published.
#[tokio::test]
async fn a_conflict_stays_a_refusal_when_the_question_for_another_port_is_not_answered() {
    let pcp = silent_pcp().await;
    let adds = std::sync::atomic::AtomicUsize::new(0);
    let standard = Script::standard();
    let upnp = fake::start(Script {
        description: fake::description(&[(
            "urn:schemas-upnp-org:service:WANIPConnection:2",
            "/ctl/IP2",
        )]),
        soap: Box::new(move |action, body| {
            let again = action == "AddPortMapping"
                && adds.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0;
            if again {
                fake::fault(718)
            } else {
                (standard.soap)(action, body)
            }
        }),
        held_action: Some("AddAnyPortMapping"),
        ..Script::standard()
    })
    .await;
    let gateway = gateway(&pcp, &upnp);
    let mapping = map_any(gateway, INTERNAL, LIFETIME, SHORT).await.unwrap();
    let renewed = renew(gateway.address, LOCAL, &mapping, LIFETIME, SHORT).await;
    assert_eq!(renewed.unwrap_err(), MapError::Refused(718));
}
