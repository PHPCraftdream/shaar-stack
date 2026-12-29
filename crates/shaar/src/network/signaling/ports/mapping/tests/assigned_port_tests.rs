use super::super::upnp::fake::{self, Script};
use super::super::{Gateway, MapError, Mapping, Transport};
use super::{BUDGET, INTERNAL, LIFETIME, LOCAL, fake as udp_fake, is_pcp, pcp_answer};
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn concurrent_udp_and_tcp_mappings_keep_their_independent_pcp_answers() {
    let _flake =
        crate::startup::facade::tests::Flake959Guard::new("concurrent_udp_tcp_mapping", || {
            "loopback PCP gateway; expecting independent UDP and TCP answers".to_owned()
        });
    let gateway = udp_fake(|_, request| {
        let port = if request.get(36) == Some(&6) {
            52_002
        } else {
            51_001
        };
        vec![pcp_answer(request, 0, port)]
    })
    .await;
    let target = Gateway {
        address: gateway.address,
        upnp: std::net::SocketAddr::new(LOCAL, 9),
        local: LOCAL,
    };
    let (udp, tcp) = tokio::join!(
        super::super::map_udp(gateway.address, LOCAL, INTERNAL, INTERNAL, LIFETIME, BUDGET,),
        super::super::map_tcp(target, INTERNAL, LIFETIME, BUDGET),
    );
    let udp = udp.unwrap();
    let tcp = tcp.unwrap();
    assert_eq!(udp.transport, Transport::Udp);
    assert_eq!(tcp.transport, Transport::Tcp);
    assert_eq!((udp.external_port, tcp.external_port), (51_001, 52_002));
    let requests = gateway.requests();
    assert!(
        requests
            .iter()
            .any(|request| { is_pcp(request) && request.len() == 60 && request[36] == 17 })
    );
    assert!(requests.iter().any(|request| {
        is_pcp(request)
            && request.len() == 60
            && request[36] == 6
            && request[40..42] == INTERNAL.to_be_bytes()
    }));
}

#[tokio::test]
async fn tcp_nat_pmp_uses_the_tcp_opcode_for_mapping_and_release() {
    let _flake =
        crate::startup::facade::tests::Flake959Guard::new("tcp_natpmp_mapping_release", || {
            "loopback gateway rejects PCP and answers TCP NAT-PMP".to_owned()
        });
    let gateway = udp_fake(|_, request| {
        if is_pcp(request) {
            vec![vec![0, 129, 0, 1, 0, 0, 0, 0]]
        } else if request[1] == 0 {
            vec![super::natpmp_external_answer()]
        } else {
            let mut answer = super::natpmp_map_answer(request, 0, 50_002);
            answer[1] = 130;
            vec![answer]
        }
    })
    .await;
    let target = Gateway {
        address: gateway.address,
        upnp: std::net::SocketAddr::new(LOCAL, 9),
        local: LOCAL,
    };
    let mapping = super::super::map_tcp(target, INTERNAL, LIFETIME, BUDGET)
        .await
        .unwrap();
    assert_eq!(mapping.transport, Transport::Tcp);
    assert_eq!(mapping.protocol, super::super::Protocol::NatPmp);
    super::super::release(gateway.address, LOCAL, &mapping)
        .await
        .unwrap();
    let requests = gateway.requests();
    assert!(requests.iter().any(|request| {
        request.len() == 12
            && request[..2] == [0, 2]
            && request[4..6] == INTERNAL.to_be_bytes()
            && request[8..12] == 7200_u32.to_be_bytes()
    }));
    assert!(requests.iter().any(|request| {
        request.len() == 12
            && request[..2] == [0, 2]
            && request[4..6] == INTERNAL.to_be_bytes()
            && request[6..8] == [0, 0]
            && request[8..12] == [0, 0, 0, 0]
    }));
}

#[tokio::test]
async fn a_pcp_tcp_mapping_is_released_as_tcp() {
    let _flake = crate::startup::facade::tests::Flake959Guard::new("tcp_pcp_release", || {
        "loopback PCP gateway; expecting TCP MAP deletion".to_owned()
    });
    let gateway = udp_fake(|_, request| vec![pcp_answer(request, 0, 51_111)]).await;
    let target = Gateway {
        address: gateway.address,
        upnp: std::net::SocketAddr::new(LOCAL, 9),
        local: LOCAL,
    };
    let mapping = super::super::map_tcp(target, INTERNAL, LIFETIME, BUDGET)
        .await
        .unwrap();
    assert_eq!(mapping.transport, Transport::Tcp);
    super::super::release(gateway.address, LOCAL, &mapping)
        .await
        .unwrap();
    let requests = gateway.requests();
    assert!(requests.iter().any(|request| {
        is_pcp(request)
            && request.len() == 60
            && request[36] == 6
            && request[4..8] == [0, 0, 0, 0]
            && request[42..44] == [0, 0]
    }));
}

const IP1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const IP2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const PPP: &str = "urn:schemas-upnp-org:service:WANPPPConnection:1";
const SHIFTED: u16 = 52_345;

fn v2_script(handler: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static) -> Script {
    let mut script = Script::standard();
    script.description = fake::description(&[(IP2, "/ctl/IP2")]);
    script.soap = Box::new(handler);
    script
}

fn success(action: &str) -> (u16, String) {
    match action {
        "AddPortMapping" | "AddAnyPortMapping" | "DeletePortMapping" => {
            (200, fake::answer(action, ""))
        }
        "GetSpecificPortMappingEntry" => (
            200,
            fake::answer(
                action,
                &format!(
                    "<NewInternalClient>{LOCAL}</NewInternalClient>\
                     <NewInternalPort>{INTERNAL}</NewInternalPort>"
                ),
            ),
        ),
        "GetExternalIPAddress" => (200, fake::external_answer()),
        _ => fake::fault(401),
    }
}

async fn map(fake: &fake::Fake) -> Result<Mapping, MapError> {
    super::super::map_upnp(
        Gateway {
            address: fake.ssdp,
            upnp: fake.ssdp,
            local: LOCAL,
        },
        INTERNAL,
        LIFETIME,
        BUDGET,
    )
    .await
}

#[tokio::test]
async fn v1_ip_and_ppp_keep_the_add_request_and_do_not_probe_v2_actions() {
    for service in [IP1, PPP] {
        let script = Script {
            description: fake::description(&[(service, "/ctl/v1")]),
            ..Script::standard()
        };
        let gateway = fake::start(script).await;
        let (igd, _, _, _) = super::super::upnp::map(
            gateway.ssdp,
            LOCAL,
            LOCAL,
            (INTERNAL, INTERNAL),
            LIFETIME,
            BUDGET,
        )
        .await
        .unwrap();
        assert_eq!(igd.service, service);
        assert_eq!(
            gateway.actions(),
            ["AddPortMapping", "GetExternalIPAddress"]
        );
        let add = &gateway.posts()[0];
        assert_eq!(add.body, expected_add_body(service));
        assert!(!gateway.actions().iter().any(|name| name.contains("Any")));
    }
}

fn expected_add_body(service: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope \
         xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"\
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:AddPortMapping xmlns:u=\"{service}\"><NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>48896</NewExternalPort><NewProtocol>UDP</NewProtocol>\
         <NewInternalPort>48896</NewInternalPort><NewInternalClient>\
         127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>shaar</NewPortMappingDescription>\
         <NewLeaseDuration>7200</NewLeaseDuration></u:AddPortMapping>\
         </s:Body></s:Envelope>"
    )
}
#[tokio::test]
async fn v2_exact_port_add_and_readback_succeed() {
    let gateway = fake::start(v2_script(|action, _| success(action))).await;
    let mapping = map(&gateway).await.unwrap();
    assert_eq!(mapping.external_port, INTERNAL);
    assert_eq!(mapping.internal_port, INTERNAL);
    assert_eq!(
        gateway.actions(),
        [
            "AddPortMapping",
            "GetSpecificPortMappingEntry",
            "GetExternalIPAddress"
        ]
    );
    assert!(
        gateway.posts()[0]
            .body
            .contains("<NewExternalPort>48896</NewExternalPort>")
    );
}

#[tokio::test]
async fn exact_conflict_addany_shifted_port_is_verified_and_returned() {
    let gateway = fake::start(v2_script(|action, _| match action {
        "AddPortMapping" => fake::fault(718),
        "AddAnyPortMapping" => (
            200,
            fake::answer(
                action,
                &format!("<NewReservedPort>{SHIFTED}</NewReservedPort>"),
            ),
        ),
        "GetSpecificPortMappingEntry" => (
            200,
            fake::answer(
                action,
                &format!(
                    "<NewInternalClient>{LOCAL}</NewInternalClient>\
                     <NewInternalPort>{INTERNAL}</NewInternalPort>"
                ),
            ),
        ),
        _ => success(action),
    }))
    .await;
    let mapping = map(&gateway).await.unwrap();
    assert_eq!(mapping.external_port, SHIFTED);
    assert_eq!(
        gateway.actions(),
        [
            "AddPortMapping",
            "AddAnyPortMapping",
            "GetSpecificPortMappingEntry",
            "GetExternalIPAddress"
        ]
    );
    assert!(
        gateway.posts()[1]
            .body
            .contains("<NewExternalPort>0</NewExternalPort>")
    );
    assert!(
        gateway.posts()[2]
            .body
            .contains("<NewExternalPort>52345</NewExternalPort>")
    );
}

#[tokio::test]
async fn malformed_reserved_ports_and_unowned_or_unreadable_entries_are_rejected() {
    for response in [
        "<NewReservedPort>abc</NewReservedPort>",
        "",
        "<NewReservedPort>0</NewReservedPort>",
        "<NewReservedPort>65536</NewReservedPort>",
        "<NewReservedPort>+12</NewReservedPort>",
        "<NewReservedPort>12x</NewReservedPort>",
    ] {
        let gateway = fake::start(v2_script(move |action, _| match action {
            "AddPortMapping" => fake::fault(718),
            "AddAnyPortMapping" => (200, fake::answer(action, response)),
            _ => success(action),
        }))
        .await;
        assert_eq!(map(&gateway).await, Err(MapError::InvalidReservedPort));
        assert_eq!(gateway.actions(), ["AddPortMapping", "AddAnyPortMapping"]);
        assert!(
            gateway.posts()[1]
                .body
                .contains("<NewExternalPort>0</NewExternalPort>")
        );
    }
    for (status, reply, expected) in [
        (
            200,
            fake::answer(
                "GetSpecificPortMappingEntry",
                "<NewInternalClient>192.0.2.9</NewInternalClient>\
                 <NewInternalPort>48896</NewInternalPort>",
            ),
            MapError::ForeignMapping,
        ),
        (500, fake::fault(501).1, MapError::Refused(501)),
        (
            200,
            fake::answer(
                "GetSpecificPortMappingEntry",
                "<NewInternalClient>127.0.0.1</NewInternalClient>\
                 <NewInternalPort>x</NewInternalPort>",
            ),
            MapError::UnverifiableMapping,
        ),
        (
            200,
            fake::answer(
                "GetSpecificPortMappingEntry",
                "<NewInternalClient>127.0.0.1</NewInternalClient>",
            ),
            MapError::UnverifiableMapping,
        ),
    ] {
        let response = reply.clone();
        let gateway = fake::start(v2_script(move |action, _| match action {
            "AddPortMapping" => fake::fault(718),
            "AddAnyPortMapping" => (
                200,
                fake::answer(action, "<NewReservedPort>52345</NewReservedPort>"),
            ),
            "GetSpecificPortMappingEntry" => (status, response.clone()),
            _ => success(action),
        }))
        .await;
        assert_eq!(map(&gateway).await, Err(expected));
        let mut actions = vec![
            "AddPortMapping",
            "AddAnyPortMapping",
            "GetSpecificPortMappingEntry",
        ];
        // The granted port is deleted unless the entry reads back as another client's.
        if expected != MapError::ForeignMapping {
            actions.push("DeletePortMapping");
        }
        assert_eq!(gateway.actions(), actions);
    }
}

#[tokio::test]
async fn an_exact_port_add_that_fails_its_readback_is_deleted() {
    let gateway = fake::start(v2_script(|action, _| match action {
        "GetSpecificPortMappingEntry" => fake::fault(501),
        _ => success(action),
    }))
    .await;
    assert_eq!(map(&gateway).await, Err(MapError::Refused(501)));
    assert_eq!(
        gateway.actions(),
        [
            "AddPortMapping",
            "GetSpecificPortMappingEntry",
            "DeletePortMapping"
        ]
    );
    let port = format!("<NewExternalPort>{INTERNAL}</NewExternalPort>");
    assert!(gateway.posts()[2].body.contains(&port));
}

#[tokio::test]
async fn addany_is_bounded_to_three_and_only_718_retries() {
    let gateway = fake::start(v2_script(|action, _| match action {
        "AddPortMapping" | "AddAnyPortMapping" => fake::fault(718),
        _ => success(action),
    }))
    .await;
    assert_eq!(map(&gateway).await, Err(MapError::Refused(718)));
    assert_eq!(
        gateway.actions(),
        [
            "AddPortMapping",
            "AddAnyPortMapping",
            "AddAnyPortMapping",
            "AddAnyPortMapping"
        ]
    );
}

#[tokio::test]
async fn returned_port_is_used_for_renewal_and_verified_before_release() {
    let addany_calls = std::sync::atomic::AtomicUsize::new(0);
    let gateway = fake::start(v2_script(move |action, _| match action {
        "AddPortMapping" => fake::fault(718),
        "AddAnyPortMapping" => {
            let port = if addany_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                SHIFTED
            } else {
                SHIFTED + 1
            };
            (
                200,
                fake::answer(
                    action,
                    &format!("<NewReservedPort>{port}</NewReservedPort>"),
                ),
            )
        }
        _ => success(action),
    }))
    .await;
    let mapped = map(&gateway).await.unwrap();
    let renewed = super::super::renew(gateway.ssdp, LOCAL, &mapped, LIFETIME, BUDGET)
        .await
        .unwrap();
    assert_eq!(renewed.external_port, SHIFTED + 1);
    super::super::release(gateway.ssdp, LOCAL, &renewed)
        .await
        .unwrap();
    assert_eq!(
        gateway.actions(),
        [
            "AddPortMapping",
            "AddAnyPortMapping",
            "GetSpecificPortMappingEntry",
            "GetExternalIPAddress",
            "AddPortMapping",
            "AddAnyPortMapping",
            "GetSpecificPortMappingEntry",
            "GetExternalIPAddress",
            "GetSpecificPortMappingEntry",
            "DeletePortMapping"
        ]
    );
    let posts = gateway.posts();
    assert!(
        posts[4]
            .body
            .contains("<NewExternalPort>52345</NewExternalPort>")
    );
    assert!(
        posts[5]
            .body
            .contains("<NewExternalPort>0</NewExternalPort>")
    );
    assert!(
        posts[8]
            .body
            .contains("<NewExternalPort>52346</NewExternalPort>")
    );
    assert!(
        posts[9]
            .body
            .contains("<NewExternalPort>52346</NewExternalPort>")
    );
}

#[tokio::test]
async fn v2_finite_lease_succeeds_with_a_deadline_and_one_readback() {
    let finite = fake::start(v2_script(|action, _| success(action))).await;
    let before = tokio::time::Instant::now();
    let mapping = map(&finite).await.unwrap();
    let after = tokio::time::Instant::now();
    assert!(
        mapping.details.lease_deadline.is_some_and(|deadline| {
            deadline >= before + LIFETIME && deadline <= after + LIFETIME
        })
    );
    assert_eq!(mapping.lifetime, LIFETIME);
    assert_eq!(
        finite.actions(),
        [
            "AddPortMapping",
            "GetSpecificPortMappingEntry",
            "GetExternalIPAddress"
        ]
    );
    assert_eq!(finite.posts().len(), 3);
    assert!(
        finite.posts()[0]
            .body
            .contains("<NewLeaseDuration>7200</NewLeaseDuration>")
    );
}

#[tokio::test]
async fn permanent_fallback_and_zero_lease_refusal_are_distinct() {
    let permanent = fake::start(v2_script(|action, body| match action {
        "AddPortMapping" if body.contains("<NewLeaseDuration>7200</NewLeaseDuration>") => {
            fake::fault(725)
        }
        _ => success(action),
    }))
    .await;
    let mapped = map(&permanent).await.unwrap();
    assert_eq!(mapped.details.lease_deadline, None);
    assert_eq!(
        permanent.actions(),
        [
            "AddPortMapping",
            "AddPortMapping",
            "GetSpecificPortMappingEntry",
            "GetExternalIPAddress"
        ]
    );
    assert!(
        permanent.posts()[1]
            .body
            .contains("<NewLeaseDuration>0</NewLeaseDuration>")
    );

    let refuses_zero = fake::start(v2_script(|action, body| match action {
        "AddPortMapping" if body.contains("<NewLeaseDuration>0</NewLeaseDuration>") => {
            fake::fault(501)
        }
        "AddPortMapping" => fake::fault(725),
        _ => success(action),
    }))
    .await;
    assert_eq!(map(&refuses_zero).await, Err(MapError::Refused(501)));
    assert_eq!(refuses_zero.actions(), ["AddPortMapping", "AddPortMapping"]);
}

#[tokio::test]
async fn release_does_not_delete_an_entry_that_became_foreign() {
    let readbacks = std::sync::atomic::AtomicUsize::new(0);
    let gateway = fake::start(v2_script(move |action, _| match action {
        "AddPortMapping" => fake::fault(718),
        "AddAnyPortMapping" => (
            200,
            fake::answer(
                action,
                &format!("<NewReservedPort>{SHIFTED}</NewReservedPort>"),
            ),
        ),
        "GetSpecificPortMappingEntry" => {
            if readbacks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                success(action)
            } else {
                (
                    200,
                    fake::answer(
                        action,
                        "<NewInternalClient>192.0.2.9</NewInternalClient>\
                         <NewInternalPort>48896</NewInternalPort>",
                    ),
                )
            }
        }
        _ => success(action),
    }))
    .await;
    let mapping = map(&gateway).await.unwrap();
    assert_eq!(mapping.external_port, SHIFTED);
    assert_eq!(
        super::super::release(gateway.ssdp, LOCAL, &mapping).await,
        Err(MapError::ForeignMapping)
    );
    assert_eq!(
        gateway.actions(),
        [
            "AddPortMapping",
            "AddAnyPortMapping",
            "GetSpecificPortMappingEntry",
            "GetExternalIPAddress",
            "GetSpecificPortMappingEntry"
        ]
    );
    assert_eq!(gateway.posts().len(), 5);
    assert!(
        gateway.posts()[4]
            .body
            .contains("<NewExternalPort>52345</NewExternalPort>")
    );
    assert!(!gateway.actions().contains(&"DeletePortMapping".to_owned()));
}

#[tokio::test]
async fn release_of_missing_v2_entry_is_complete_without_delete() {
    let readbacks = AtomicUsize::new(0);
    let gateway = fake::start(v2_script(move |action, _| match action {
        "GetSpecificPortMappingEntry" => {
            if readbacks.fetch_add(1, Ordering::SeqCst) == 0 {
                (
                    200,
                    fake::answer(
                        action,
                        &format!(
                            "<NewInternalClient>{LOCAL}</NewInternalClient>\
                             <NewInternalPort>{INTERNAL}</NewInternalPort>"
                        ),
                    ),
                )
            } else {
                fake::fault(714)
            }
        }
        _ => success(action),
    }))
    .await;
    let mapping = map(&gateway).await.unwrap();
    super::super::release(gateway.ssdp, LOCAL, &mapping)
        .await
        .unwrap();
    assert_eq!(
        gateway.actions(),
        [
            "AddPortMapping",
            "GetSpecificPortMappingEntry",
            "GetExternalIPAddress",
            "GetSpecificPortMappingEntry"
        ]
    );
    assert_eq!(gateway.posts().len(), 4);
    assert!(!gateway.actions().contains(&"DeletePortMapping".to_owned()));
}
