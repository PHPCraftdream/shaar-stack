//! Tests of the UPnP client against a fake gateway on the loopback.

use super::super::{Gateway, Keeper, Protocol, State, Timing};
use super::{
    fake::{self, Fake, Script},
    *,
};
use std::time::Instant as StdInstant;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const INTERNAL: u16 = 48_896;
const LIFETIME: Duration = Duration::from_secs(7200);
const BUDGET: Duration = Duration::from_secs(2);
const IP1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const IP2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const PPP: &str = "urn:schemas-upnp-org:service:WANPPPConnection:1";

async fn map_ports(gateway: &Fake) -> Result<(Igd, Option<IpAddr>), MapError> {
    map(
        gateway.ssdp,
        LOCAL,
        LOCAL,
        (INTERNAL, INTERNAL),
        LIFETIME,
        BUDGET,
    )
    .await
    .map(|(igd, _, external, _)| (igd, external))
}

fn with_description(services: &[(&str, &str)]) -> Script {
    Script {
        description: fake::description(services),
        ..Script::standard()
    }
}

/// The standard gateway with another answer to one action.
fn answering(action: &'static str, reply: fn() -> (u16, String)) -> Script {
    let standard = Script::standard();
    Script {
        soap: Box::new(move |name, body| {
            if name == action {
                reply()
            } else {
                (Script::standard().soap)(name, body)
            }
        }),
        ..standard
    }
}

#[tokio::test]
async fn a_gateway_is_found_described_and_asked_for_the_mapping() {
    let gateway = fake::start(Script::standard()).await;
    let ports = (INTERNAL, 51_000);
    let before = Instant::now();
    let (igd, _, external, lease_deadline) =
        map(gateway.ssdp, LOCAL, LOCAL, ports, LIFETIME, BUDGET)
            .await
            .unwrap();
    let after = Instant::now();
    gateway.wait_for_searches(2).await;
    assert!(
        lease_deadline.is_some_and(|deadline| {
            deadline >= before + LIFETIME && deadline <= after + LIFETIME
        })
    );
    assert_eq!((igd.path.as_str(), igd.service), ("/ctl/IPConn", IP1));
    assert_eq!(external, Some(IpAddr::V4(fake::EXTERNAL)));
    assert_eq!(gateway.searches(), 2);
    assert_eq!(gateway.searches_to(gateway.ssdp), 1);
    assert_eq!(gateway.searches_to(gateway.multicast), 1);
    assert_eq!(gateway.gets(), ["/rootDesc.xml"]);
    assert_eq!(
        gateway.actions(),
        ["AddPortMapping", "GetExternalIPAddress"]
    );
    let posts = gateway.posts();
    assert!(posts.iter().all(|post| post.path == "/ctl/IPConn"));
    assert_eq!(posts[0].action, format!("{IP1}#AddPortMapping"));
    for part in [
        "<NewExternalPort>51000</NewExternalPort>",
        "<NewProtocol>UDP</NewProtocol>",
        "<NewInternalPort>48896</NewInternalPort>",
        "<NewInternalClient>127.0.0.1</NewInternalClient>",
        "<NewEnabled>1</NewEnabled>",
        "<NewLeaseDuration>7200</NewLeaseDuration>",
    ] {
        assert!(posts[0].body.contains(part), "{part} in {}", posts[0].body);
    }
}

#[tokio::test]
async fn the_ip_service_is_preferred_to_the_ppp_service_and_version_two_to_one() {
    let all = with_description(&[(PPP, "/ctl/PPP"), (IP1, "/ctl/IP1"), (IP2, "/ctl/IP2")]);
    let gateway = fake::start(all).await;
    let (igd, _) = map_ports(&gateway).await.unwrap();
    assert_eq!((igd.path.as_str(), igd.service), ("/ctl/IP2", IP2));
    let ppp_only = fake::start(with_description(&[(PPP, "/ctl/PPP")])).await;
    let (igd, _) = map_ports(&ppp_only).await.unwrap();
    assert_eq!((igd.path.as_str(), igd.service), ("/ctl/PPP", PPP));
    assert_eq!(ppp_only.posts()[0].action, format!("{PPP}#AddPortMapping"));
}

#[tokio::test]
async fn connected_lower_ranked_service_is_preferred_when_several_are_advertised() {
    let standard = Script::standard();
    let script = Script {
        description: fake::description(&[(IP2, "/ctl/IP2"), (IP1, "/ctl/IP1")]),
        soap: Box::new(|name, body| match name {
            "GetStatusInfo" if body.contains("WANIPConnection:1") => (
                200,
                fake::answer(name, "<NewConnectionStatus>Connected</NewConnectionStatus>"),
            ),
            "GetStatusInfo" => (
                200,
                fake::answer(
                    name,
                    "<NewConnectionStatus>Disconnected</NewConnectionStatus>",
                ),
            ),
            _ => (Script::standard().soap)(name, body),
        }),
        ..standard
    };
    let gateway = fake::start(script).await;
    let (igd, _) = map_ports(&gateway).await.unwrap();
    assert_eq!((igd.path.as_str(), igd.service), ("/ctl/IP1", IP1));
    assert_eq!(
        gateway.actions(),
        [
            "GetStatusInfo",
            "GetStatusInfo",
            "AddPortMapping",
            "GetExternalIPAddress"
        ]
    );
    gateway.wait_for_searches(2).await;
    assert_eq!(gateway.searches(), 2);
    assert_eq!(gateway.searches_to(gateway.ssdp), 1);
    assert_eq!(gateway.searches_to(gateway.multicast), 1);
    assert_eq!(
        gateway
            .posts()
            .iter()
            .map(|post| post.path.as_str())
            .collect::<Vec<_>>(),
        ["/ctl/IP2", "/ctl/IP1", "/ctl/IP1", "/ctl/IP1"]
    );
}

#[tokio::test]
async fn a_relative_control_url_is_resolved_against_the_description() {
    let script = Script {
        path: "/upnp/rootDesc.xml".to_owned(),
        ..with_description(&[(IP1, "ctl/IPConn")])
    };
    let gateway = fake::start(script).await;
    let (igd, _) = map_ports(&gateway).await.unwrap();
    assert_eq!(igd.path, "/upnp/ctl/IPConn");
    assert_eq!(gateway.gets(), ["/upnp/rootDesc.xml"]);
}

#[tokio::test]
async fn an_absolute_control_url_on_the_gateway_may_name_another_port() {
    let gateway = fake::start(with_description(&[(IP1, "http://127.0.0.1:9/ctl")])).await;
    let discovered = discover(gateway.ssdp, LOCAL, Instant::now() + BUDGET)
        .await
        .unwrap();
    assert_eq!(discovered.control, "127.0.0.1:9".parse().unwrap());
    assert_eq!(discovered.path, "/ctl");
}

#[tokio::test]
async fn a_control_url_that_names_another_host_is_refused_and_never_contacted() {
    for control in [
        "http://192.0.2.99:5000/ctl",
        "https://127.0.0.1/ctl",
        "ftp://127.0.0.1/ctl",
        "/ctl with space",
    ] {
        let gateway = fake::start(with_description(&[(IP1, control)])).await;
        assert_eq!(
            map_ports(&gateway).await,
            Err(MapError::Unsupported),
            "{control}"
        );
        gateway.wait_for_searches(2).await;
        assert_eq!(
            gateway.searches(),
            2,
            "one successful matching SSDP answer: {control}"
        );
        assert_eq!(gateway.searches_to(gateway.ssdp), 1);
        assert_eq!(gateway.searches_to(gateway.multicast), 1);
        assert_eq!(
            gateway.gets(),
            ["/rootDesc.xml"],
            "the only HTTP request is the on-gateway description: {control}"
        );
        assert!(gateway.posts().is_empty(), "{control}");
    }
}

#[tokio::test]
async fn a_location_on_another_host_is_refused_and_not_fetched() {
    let script = Script {
        location_host: Some("192.0.2.99".to_owned()),
        ..Script::standard()
    };
    let gateway = fake::start(script).await;
    assert_eq!(map_ports(&gateway).await, Err(MapError::Unsupported));
    gateway.wait_for_searches(2).await;
    assert_eq!(gateway.searches(), 2);
    assert_eq!(gateway.searches_to(gateway.ssdp), 1);
    assert_eq!(gateway.searches_to(gateway.multicast), 1);
    assert!(gateway.gets().is_empty());
    assert!(gateway.posts().is_empty());
}

#[tokio::test]
async fn a_description_without_a_mapping_service_is_unsupported() {
    let other = "urn:schemas-upnp-org:service:Layer3Forwarding:1";
    let gateway = fake::start(with_description(&[(other, "/ctl/L3F")])).await;
    assert_eq!(map_ports(&gateway).await, Err(MapError::Unsupported));
    gateway.wait_for_searches(2).await;
    assert_eq!(gateway.searches(), 2);
    assert_eq!(gateway.searches_to(gateway.ssdp), 1);
    assert_eq!(gateway.searches_to(gateway.multicast), 1);
    assert_eq!(gateway.gets(), ["/rootDesc.xml"]);
    assert!(gateway.posts().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_delayed_grant_is_deadlined_from_the_request_not_the_answer() {
    let script = Script {
        soap_delay: Duration::from_millis(500),
        ..Script::standard()
    };
    let gateway = fake::start(script).await;
    let ssdp = gateway.ssdp;
    let mapped = tokio::spawn(map(
        ssdp,
        LOCAL,
        LOCAL,
        (INTERNAL, INTERNAL),
        LIFETIME,
        Duration::from_secs(10),
    ));
    tokio::time::advance(Duration::from_millis(200)).await;
    let post = gateway.wait_for_post().await;
    assert_eq!(
        gateway.posts().len(),
        1,
        "the request was posted before its delayed answer"
    );
    tokio::time::advance(Duration::from_millis(500)).await;
    let (_, _, _, lease_deadline) = mapped.await.unwrap().unwrap();
    assert_eq!(post.action, format!("{IP1}#AddPortMapping"));
    // Paused time drifts a little over real sockets, so the check is a tolerance far below the
    // 500 ms answer delay: a deadline counted from the answer would miss it.
    assert_near(lease_deadline.unwrap(), post.sent + LIFETIME);
}

fn assert_near(actual: tokio::time::Instant, expected: tokio::time::Instant) {
    let skew = if actual > expected {
        actual - expected
    } else {
        expected - actual
    };
    assert!(
        skew < Duration::from_millis(100),
        "the deadline starts at the Add request, not the answer: off by {skew:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_kept_delayed_upnp_mapping_goes_pending_at_the_request_based_deadline() {
    let script = Script {
        soap_delay: Duration::from_millis(500),
        ..Script::standard()
    };
    let gateway = fake::start(script).await;
    let lifetime = Duration::from_secs(1);
    let keeper = Keeper::start(
        Gateway {
            address: gateway.ssdp,
            upnp: gateway.ssdp,
            local: LOCAL,
        },
        INTERNAL,
        Timing {
            lifetime,
            // Small and deterministic: `map_any` burns this budget on the PCP and the NAT-PMP
            // stages before falling back to UPnP, so a large budget would push the whole
            // mapping past any reasonable outer wait. It still admits the 500 ms Add delay.
            request_budget: Duration::from_millis(700),
            min_renew: Duration::from_millis(100),
            retry: Duration::from_millis(100),
            silent_retry: Duration::from_millis(100),
            recheck: Duration::from_secs(60),
        },
    );
    let mut state = keeper.watch();
    let mapped_wait = tokio::spawn({
        let mut state = state.clone();
        async move {
            let mapped = tokio::time::timeout(
                Duration::from_secs(30),
                state.wait_for(|now| {
                    matches!(now, State::Mapped(mapping) if mapping.protocol == Protocol::Upnp)
                }),
            )
            .await
            .expect("mapped in time")
            .expect("keeper alive");
            (*mapped).clone()
        }
    });
    // Paused time only moves when we advance it: step it until the delayed Add request has
    // arrived, then keep stepping until the keeper reports the UPnP mapping as `Mapped`.
    tokio::time::advance(Duration::from_millis(200)).await;
    let add = gateway
        .wait_for_posts(1)
        .await
        .into_iter()
        .find(|post| post.action.ends_with("#AddPortMapping"))
        .expect("the Add request was posted before the answer");
    let mapped = mapped_wait.await.unwrap();
    let sent = add.sent;
    let State::Mapped(mapping) = &mapped else {
        panic!("{mapped:?}")
    };
    assert_near(mapping.details.lease_deadline.unwrap(), sent + lifetime);
    // The keeper's own deadline, not the stamp of the fake, ends the lease below.
    let deadline = mapping.details.lease_deadline.unwrap();
    // Nothing but `advance` moves paused time: stay strictly `Mapped` until right before the
    // request-based deadline.
    while tokio::time::Instant::now() + Duration::from_millis(50) < deadline {
        tokio::time::advance(Duration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert!(matches!(&*state.borrow(), State::Mapped(_)), "still mapped");
    }
    let step = deadline - tokio::time::Instant::now();
    tokio::time::advance(step).await;
    // The lease ends one second after the request, half a second after the answer; the state
    // turns `Pending` at that absolute deadline, not a whole delay later. The tolerance is far
    // below the 500 ms answer delay, so expiry-at-the-answer-time would still fail here.
    tokio::time::timeout(
        Duration::from_millis(1),
        state.wait_for(|now| matches!(now, State::Pending)),
    )
    .await
    .expect("pending at the request-based deadline")
    .expect("keeper alive");
    let adds = gateway
        .wait_for_posts(3)
        .await
        .iter()
        .filter(|post| post.action.ends_with("#AddPortMapping"))
        .count();
    assert!(adds >= 2, "the keeper asks again after the expiry: {adds}");
    keeper.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_gateway_that_grants_only_permanent_leases_stays_mapped_past_the_requested_lifetime() {
    let standard = Script::standard();
    let script = Script {
        soap: Box::new(|name, body| match name {
            "AddPortMapping" if !body.contains("<NewLeaseDuration>0<") => fake::fault(725),
            _ => (Script::standard().soap)(name, body),
        }),
        ..standard
    };
    let gateway = fake::start(script).await;
    map_ports(&gateway).await.unwrap();
    assert_eq!(
        gateway.actions(),
        ["AddPortMapping", "AddPortMapping", "GetExternalIPAddress"]
    );
    let posts = gateway.posts();
    assert!(posts[0].body.contains("<NewLeaseDuration>7200<"));
    assert!(
        posts[1]
            .body
            .contains("<NewLeaseDuration>0</NewLeaseDuration>")
    );

    let keeper = Keeper::start(
        Gateway {
            address: gateway.ssdp,
            upnp: gateway.ssdp,
            local: LOCAL,
        },
        INTERNAL,
        Timing {
            lifetime: Duration::from_secs(1),
            request_budget: Duration::from_millis(500),
            min_renew: Duration::from_secs(3),
            retry: Duration::from_millis(100),
            silent_retry: Duration::from_millis(100),
            recheck: Duration::from_secs(60),
        },
    );
    let mut state = keeper.watch();
    tokio::time::timeout(
        Duration::from_secs(5),
        state.wait_for(
            |now| matches!(now, State::Mapped(mapping) if mapping.protocol == Protocol::Upnp),
        ),
    )
    .await
    .expect("permanent mapping granted in time")
    .expect("keeper alive");
    assert!(matches!(
        keeper.state(),
        State::Mapped(mapping) if mapping.details.lease_deadline.is_none()
    ));
    tokio::time::advance(Duration::from_millis(1200)).await;
    assert!(matches!(
        keeper.state(),
        State::Mapped(mapping) if mapping.protocol == Protocol::Upnp
    ));
    let posts = gateway.posts();
    assert!(
        posts[3]
            .body
            .contains("<NewLeaseDuration>1</NewLeaseDuration>")
    );
    assert!(
        posts[4]
            .body
            .contains("<NewLeaseDuration>0</NewLeaseDuration>")
    );
    keeper.stop().await;
}

#[tokio::test]
async fn a_refusal_carries_the_error_code_of_the_gateway_or_the_http_status() {
    for (reply, code) in [
        (fake::fault as fn(u16) -> (u16, String), 718),
        (fake::fault, 501),
    ] {
        let script = Script {
            soap: Box::new(move |_, _| reply(code)),
            ..Script::standard()
        };
        let gateway = fake::start(script).await;
        assert_eq!(map_ports(&gateway).await, Err(MapError::Refused(code)));
    }
    let plain = Script {
        soap: Box::new(|_, _| (404, "<html>nothing</html>".to_owned())),
        ..Script::standard()
    };
    let gateway = fake::start(plain).await;
    assert_eq!(map_ports(&gateway).await, Err(MapError::Refused(404)));
}

#[tokio::test]
async fn an_unreported_external_address_does_not_fail_the_mapping() {
    for reply in ["", "<NewExternalIPAddress>0.0.0.0</NewExternalIPAddress>"] {
        let standard = Script::standard();
        let script = Script {
            soap: Box::new(move |name, body| {
                if name == "GetExternalIPAddress" {
                    (200, fake::answer(name, reply))
                } else {
                    (Script::standard().soap)(name, body)
                }
            }),
            ..standard
        };
        let gateway = fake::start(script).await;
        let (_, external) = map_ports(&gateway).await.unwrap();
        assert_eq!(external, None, "{reply:?}");
    }
    let failing = answering("GetExternalIPAddress", || fake::fault(501));
    let gateway = fake::start(failing).await;
    assert_eq!(map_ports(&gateway).await.unwrap().1, None);
}

#[tokio::test]
async fn a_silent_gateway_ends_within_the_budget_after_resending_the_search() {
    let script = Script {
        ssdp_answers: false,
        ..Script::standard()
    };
    let gateway = fake::start(script).await;
    let started = StdInstant::now();
    let result = map(
        gateway.ssdp,
        LOCAL,
        LOCAL,
        (INTERNAL, INTERNAL),
        LIFETIME,
        Duration::from_millis(600),
    )
    .await;
    assert_eq!(result, Err(MapError::Silent));
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(500) && elapsed < Duration::from_millis(4000),
        "{elapsed:?}"
    );
    gateway.wait_for_searches(4).await;
    assert_eq!(gateway.searches(), 4);
    assert_eq!(gateway.searches_to(gateway.ssdp), 2);
    assert_eq!(gateway.searches_to(gateway.multicast), 2);
    assert!(gateway.gets().is_empty());
    assert!(gateway.posts().is_empty());
}

#[tokio::test]
async fn a_gateway_that_never_answers_http_ends_within_the_budget() {
    let script = Script {
        http_answers: false,
        ..Script::standard()
    };
    let gateway = fake::start(script).await;
    let started = StdInstant::now();
    let result = map(
        gateway.ssdp,
        LOCAL,
        LOCAL,
        (INTERNAL, INTERNAL),
        LIFETIME,
        Duration::from_millis(600),
    )
    .await;
    assert_eq!(result, Err(MapError::Silent));
    assert!(started.elapsed() < Duration::from_millis(1500));
    gateway.wait_for_searches(2).await;
    assert_eq!(gateway.searches(), 2);
    assert_eq!(gateway.searches_to(gateway.ssdp), 1);
    assert_eq!(gateway.searches_to(gateway.multicast), 1);
    assert_eq!(gateway.gets(), ["/rootDesc.xml"]);
    assert!(gateway.posts().is_empty());
}

#[tokio::test]
async fn a_chunked_description_is_read() {
    let script = Script {
        chunked: true,
        ..Script::standard()
    };
    let gateway = fake::start(script).await;
    let (igd, _) = map_ports(&gateway).await.unwrap();
    assert_eq!(igd.path, "/ctl/IPConn");
}

#[tokio::test]
async fn a_description_above_the_size_cap_is_refused() {
    let script = Script {
        description: "a".repeat(http::MAX_RESPONSE + 1000),
        ..Script::standard()
    };
    let gateway = fake::start(script).await;
    assert_eq!(map_ports(&gateway).await, Err(MapError::Unsupported));
}

#[tokio::test]
async fn a_renewal_asks_again_at_the_same_endpoint_without_a_new_search() {
    let gateway = fake::start(Script::standard()).await;
    let (igd, _) = map_ports(&gateway).await.unwrap();
    let initial_gets = gateway.gets();
    assert!(!initial_gets.is_empty(), "description fetched");
    let initial_searches = super::search_invocations(gateway.ssdp);
    assert!(initial_searches >= 1, "{initial_searches}");
    let ports = (INTERNAL, INTERNAL);
    renew(
        &igd,
        LOCAL,
        ports,
        Transport::Udp,
        LIFETIME,
        BUDGET,
        &mut None,
    )
    .await
    .unwrap();
    assert_eq!(
        gateway.actions(),
        [
            "AddPortMapping",
            "GetExternalIPAddress",
            "AddPortMapping",
            "GetExternalIPAddress"
        ]
    );
    let posts = gateway.posts();
    let add_paths: Vec<&str> = posts
        .iter()
        .filter(|post| post.action.ends_with("#AddPortMapping"))
        .map(|post| post.path.as_str())
        .collect();
    assert_eq!(
        add_paths,
        [igd.path.as_str(), igd.path.as_str()],
        "the initial map and the renewal POST to the discovered control path"
    );
    assert_eq!(
        gateway.gets(),
        initial_gets,
        "the renewal does not rediscover"
    );
    assert_eq!(
        super::search_invocations(gateway.ssdp),
        initial_searches,
        "the renewal starts no fresh SSDP search, retries included"
    );
}

#[tokio::test]
async fn a_deletion_names_the_external_port_and_a_missing_entry_counts_as_deleted() {
    let gateway = fake::start(Script::standard()).await;
    let (igd, _) = map_ports(&gateway).await.unwrap();
    delete(&igd, LOCAL, INTERNAL, 51_000, BUDGET).await.unwrap();
    let last = gateway.posts().pop().unwrap();
    assert_eq!(last.action, format!("{IP1}#DeletePortMapping"));
    assert!(
        last.body
            .contains("<NewExternalPort>51000</NewExternalPort><NewProtocol>UDP</NewProtocol>")
    );
    let gone = fake::start(answering("DeletePortMapping", || fake::fault(714))).await;
    let (igd, _) = map_ports(&gone).await.unwrap();
    assert_eq!(delete(&igd, LOCAL, INTERNAL, 51_000, BUDGET).await, Ok(()));
    let refusing = fake::start(answering("DeletePortMapping", || fake::fault(501))).await;
    let (igd, _) = map_ports(&refusing).await.unwrap();
    assert_eq!(
        delete(&igd, LOCAL, INTERNAL, 51_000, BUDGET).await,
        Err(MapError::Refused(501))
    );
}

#[test]
fn an_ssdp_answer_gives_its_location_only_when_it_is_a_200_answer() {
    let answer = |status: &str, headers: &str| format!("{status}\r\n{headers}\r\n\r\n");
    let located = answer(
        "HTTP/1.1 200 OK",
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
LoCaTiOn:  http://192.0.2.1:80/d.xml ",
    );
    assert_eq!(
        location(located.as_bytes()).as_deref(),
        Some("http://192.0.2.1:80/d.xml")
    );
    // Each control carries a valid ST and LOCATION, so only the status (or the search target)
    // can be what refuses it.
    let valid = format!("ST: {SEARCH_TARGET}\r\nLocation: http://192.0.2.1/d.xml");
    for text in [
        answer("HTTP/1.1 404 Not Found", &valid),
        answer("NOTIFY * HTTP/1.1", &valid),
        answer(
            "HTTP/1.1 200 OK",
            "ST: x\\r\\nLocation: http://192.0.2.1/d.xml",
        ),
        answer("HTTP/1.1 200 OK", "Location: http://192.0.2.1/d.xml"),
    ] {
        assert_eq!(location(text.as_bytes()), None, "{text:?}");
    }
    // The valid value comes LAST in the second and third cases, so a last-value-wins parser
    // would accept them.
    for headers in [
        format!("ST: {SEARCH_TARGET}\r\nst: {SEARCH_TARGET}\r\nLocation: http://192.0.2.1/x"),
        format!("ST: other\r\nST: {SEARCH_TARGET}\r\nLocation: http://192.0.2.1/x"),
        format!(
            "ST: {SEARCH_TARGET}\r\nLocation: http://192.0.2.1/a\r\n\
             location: http://192.0.2.1/b"
        ),
    ] {
        let text = answer("HTTP/1.1 200 OK", &headers);
        assert_eq!(location(text.as_bytes()), None, "{text:?}");
    }
    assert_eq!(location(&[0xff, 0xfe]), None);
}

#[test]
fn a_url_is_an_http_address_with_an_ip_host_and_a_plain_path() {
    let (address, path) = parse_url("http://192.0.2.1:5000/ctl/a?b=c").unwrap();
    assert_eq!(
        (address, path),
        ("192.0.2.1:5000".parse().unwrap(), "/ctl/a?b=c")
    );
    assert_eq!(parse_url("http://192.0.2.1").unwrap().1, "/");
    assert_eq!(parse_url("http://192.0.2.1").unwrap().0.port(), 80);
    assert_eq!(parse_url("http://[2001:db8::1]:80/x").unwrap().0.port(), 80);
    for url in [
        "https://192.0.2.1/x",
        "http://router.local/x",
        "http://192.0.2.1/a b",
        "http://192.0.2.1/a\r\nHost: x",
        "192.0.2.1/x",
        "",
    ] {
        assert_eq!(parse_url(url), None, "{url:?}");
    }
}
