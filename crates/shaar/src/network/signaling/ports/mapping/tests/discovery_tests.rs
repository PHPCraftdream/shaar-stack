use super::super::{Gateway, MapError, Protocol, map_upnp, upnp};
use super::super::upnp::fake;
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const PORT: u16 = 48_896;
const BUDGET: Duration = Duration::from_secs(2);

#[tokio::test]
async fn map_upnp_uses_discovered_service_and_counts_each_request() {
    let server = fake::start(fake::Script {
        answer_destination: Some("239.255.255.250:1900".parse().unwrap()),
        ..fake::Script::standard()
    })
    .await;
    let mapping = map_upnp(
        Gateway {
            address: server.ssdp,
            upnp: server.ssdp,
            local: LOCAL,
        },
        PORT,
        Duration::from_secs(7200),
        BUDGET,
    )
    .await
    .unwrap();
    assert_eq!(mapping.protocol, Protocol::Upnp);
    server.wait_for_searches(2).await;
    assert_eq!(server.searches(), 2);
    assert_eq!(server.searches_to(server.ssdp), 1);
    assert_eq!(server.searches_to(server.multicast), 1);
    assert_eq!(server.gets(), ["/rootDesc.xml"]);
    assert_eq!(
        server.actions(),
        ["AddPortMapping", "GetExternalIPAddress"]
    );
}

#[tokio::test]
async fn map_upnp_accepts_a_unicast_only_ssdp_response() {
    let server = fake::start(fake::Script {
        answer_unicast_only: true,
        ..fake::Script::standard()
    })
    .await;
    let mapping = map_upnp(
        Gateway {
            address: server.ssdp,
            upnp: server.ssdp,
            local: LOCAL,
        },
        PORT,
        Duration::from_secs(7200),
        BUDGET,
    )
    .await
    .unwrap();
    assert_eq!(mapping.protocol, Protocol::Upnp);
    server.wait_for_searches(2).await;
    assert_eq!(server.searches(), 2);
    assert_eq!(server.searches_to(server.ssdp), 1);
    assert_eq!(server.searches_to(server.multicast), 1);
    assert_eq!(server.gets(), ["/rootDesc.xml"]);
    assert_eq!(
        server.actions(),
        ["AddPortMapping", "GetExternalIPAddress"]
    );
}

#[tokio::test]
async fn wrong_ssdp_target_and_off_host_location_do_not_fetch() {
    let wrong = fake::Script {
        st: "urn:schemas-upnp-org:device:Basic:1".to_owned(),
        ..fake::Script::standard()
    };
    let server = fake::start(wrong).await;
    let result = map_upnp(
        Gateway {
            address: server.ssdp,
            upnp: server.ssdp,
            local: LOCAL,
        },
        PORT,
        Duration::from_secs(7200),
        Duration::from_millis(600),
    )
    .await;
    assert_eq!(result, Err(MapError::Silent));
    server.wait_for_searches(4).await;
    assert_eq!(server.searches(), 4);
    assert_eq!(server.searches_to(server.ssdp), 2);
    assert_eq!(server.searches_to(server.multicast), 2);
    assert!(server.gets().is_empty());
    assert!(server.posts().is_empty());
    drop(server);

    let off_host = fake::Script {
        location_host: Some("192.0.2.99".to_owned()),
        ..fake::Script::standard()
    };
    let server = fake::start(off_host).await;
    let result = map_upnp(
        Gateway {
            address: server.ssdp,
            upnp: server.ssdp,
            local: LOCAL,
        },
        PORT,
        Duration::from_secs(7200),
        BUDGET,
    )
    .await;
    assert_eq!(result, Err(MapError::Unsupported));
    server.wait_for_searches(2).await;
    assert_eq!(server.searches(), 2);
    assert_eq!(server.searches_to(server.ssdp), 1);
    assert_eq!(server.searches_to(server.multicast), 1);
    assert!(server.gets().is_empty());
    assert!(server.posts().is_empty());
    drop(server);

    let wrong_source = fake::Script {
        response_source: Some(Ipv4Addr::new(192, 0, 2, 99)),
        ..fake::Script::standard()
    };
    let server = fake::start(wrong_source).await;
    let result = map_upnp(
        Gateway {
            address: server.ssdp,
            upnp: server.ssdp,
            local: LOCAL,
        },
        PORT,
        Duration::from_secs(7200),
        Duration::from_millis(600),
    )
    .await;
    assert_eq!(result, Err(MapError::Silent));
    server.wait_for_searches(4).await;
    assert_eq!(server.searches(), 4);
    assert_eq!(server.searches_to(server.ssdp), 2);
    assert_eq!(server.searches_to(server.multicast), 2);
    assert!(server.gets().is_empty());
    assert!(server.posts().is_empty());
}

#[tokio::test]
async fn one_valid_service_maps_without_status_probe() {
    let standard = Script::standard();
    let script = Script {
        soap: Box::new(|name, body| {
            if name == "GetStatusInfo" {
                (401, String::new())
            } else {
                (Script::standard().soap)(name, body)
            }
        }),
        ..standard
    };
    let server = fake::start(script).await;
    let result = map_upnp(
        Gateway {
            address: server.ssdp,
            upnp: server.ssdp,
            local: LOCAL,
        },
        PORT,
        Duration::from_secs(7200),
        BUDGET,
    )
    .await
    .unwrap();
    assert_eq!(result.protocol, Protocol::Upnp);
    server.wait_for_searches(2).await;
    assert_eq!(server.searches(), 2);
    assert_eq!(server.searches_to(server.ssdp), 1);
    assert_eq!(server.searches_to(server.multicast), 1);
    assert_eq!(server.gets(), ["/rootDesc.xml"]);
    assert_eq!(
        server.actions(),
        ["AddPortMapping", "GetExternalIPAddress"]
    );
}

#[test]
fn production_ipv4_search_destination_is_ssdp_multicast() {
    assert_eq!(
        upnp::ssdp_destination("192.0.2.1:1900".parse().unwrap()),
        "239.255.255.250:1900".parse().unwrap()
    );
}
