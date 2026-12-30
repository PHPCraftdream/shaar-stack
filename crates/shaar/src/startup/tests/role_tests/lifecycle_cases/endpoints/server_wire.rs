//! Server-level router mapping wire observations for the composed facade.

use super::*;
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch};

fn builder(tag: u8, bootstrap: SocketAddr, transit: u16, listeners: Vec<String>) -> ServerBuilder {
    Server::builder(Identity::from_seed(sdk_seed(tag)))
        .handler(|_peer, _stream: ServiceStream| async {})
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit}")],
            ygg_listen: Some(listeners),
            ygg_listen_keys: Some(vec![pub_key_hex(&identity(tag.wrapping_add(0x10)))]),
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
            relay: None,
        }))
        .fallback(Fallback::Standby)
        .publish_address(PublishAddress::Off)
        .router_mapping()
}

fn transport(request: &[u8]) -> Option<u8> {
    if is_pcp(request) && request.len() == 60 && request[1] == 1 {
        Some(request[36])
    } else {
        None
    }
}

fn has_map(gateway: &Fake, protocol: u8, port: u16) -> bool {
    gateway.requests().iter().any(|request| {
        transport(request) == Some(protocol) && request[40..42] == port.to_be_bytes()
    })
}

async fn wait_tcp_requests(gateway: &Fake, port: u16, count: usize) -> Vec<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let requests: Vec<_> = gateway
                .requests()
                .into_iter()
                .filter(|request| {
                    transport(request) == Some(6)
                        && request[4..8] != [0; 4]
                        && request[40..42] == port.to_be_bytes()
                })
                .collect();
            if requests.len() >= count {
                return requests;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("gateway received TCP MAP requests")
}

fn observe_lines() -> (watch::Receiver<Vec<String>>, impl Fn(&str) + Clone) {
    let (sender, receiver) = watch::channel(Vec::new());
    let sink = move |line: &str| sender.send_modify(|lines| lines.push(line.to_owned()));
    (receiver, sink)
}

async fn wait_line(receiver: &mut watch::Receiver<Vec<String>>, prefix: &'static str) -> String {
    tokio::time::timeout(Duration::from_secs(10), async {
        let lines = receiver
            .wait_for(|lines| lines.iter().any(|line| line.starts_with(prefix)))
            .await
            .expect("Server log sink remains connected");
        lines
            .iter()
            .find(|line| line.starts_with(prefix))
            .expect("matching line remains available")
            .clone()
    })
    .await
    .expect("router outcome reached Server log sink")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_maps_live_tcp_listener_and_keeps_udp_mapping_independent() {
    let (mut lines, sink) = observe_lines();
    let flake_lines = lines.clone();
    let _flake =
        crate::startup::facade::tests::Flake959Guard::new("server_tcp_mapping", move || {
            format!("wire_and_log_observations={:?}", *flake_lines.borrow())
        });
    tokio::time::timeout(Duration::from_secs(90), async {
        let gateway = fake(|_, request| match transport(request) {
            Some(17) => vec![pcp_answer(request, 0, 51_701)],
            Some(6) => vec![pcp_answer(request, 2, 0)],
            _ => Vec::new(),
        })
        .await;
        let bootstrap = silent_udp();
        let (transit, transit_port) = local_transit_listener_seed(sdk_seed(0xD2)).await;
        let reserve = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let listener = reserve.local_addr().unwrap();
        drop(reserve);
        let server = builder(
            0xD1,
            bootstrap.address,
            transit_port,
            vec![format!("tcp://{listener}")],
        )
        .router_mapping_through(through(&gateway, PACE))
        .log_sink(sink)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
        let native = server.local_addr().expect("native UDP endpoint is live");
        assert!(
            tokio::net::UdpSocket::bind(native).await.is_err(),
            "native UDP endpoint is bound"
        );
        let accepted = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, listener.port()))
            .await
            .expect("real Ygg TCP listener accepts a connection");
        drop(accepted);
        let tcp_requests = wait_tcp_requests(&gateway, listener.port(), 3).await;
        assert!(tcp_requests.len() >= 3);
        let tcp_line = wait_line(&mut lines, "shaar: router TCP mapping outcome=unavailable").await;
        assert_eq!(
            tcp_line,
            "shaar: router TCP mapping outcome=unavailable reason=refused:2"
        );
        let tcp_lines: Vec<_> = lines
            .borrow()
            .iter()
            .filter(|line| line.starts_with("shaar: router TCP mapping outcome="))
            .cloned()
            .collect();
        assert_eq!(tcp_lines.len(), 1);
        assert_eq!(
            tcp_lines[0],
            "shaar: router TCP mapping outcome=unavailable reason=refused:2"
        );
        let udp_line = wait_line(
            &mut lines,
            "shaar: router mapping outcome=granted protocol=pcp",
        )
        .await;
        assert_eq!(udp_line, GRANTED);
        assert!(
            has_map(&gateway, 6, listener.port()),
            "TCP request targets Ygg listener"
        );
        assert!(
            has_map(&gateway, 17, native.port()),
            "UDP request targets native endpoint"
        );
        assert!(
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, listener.port()))
                .await
                .is_ok(),
            "TCP service stays live after mapping refusal"
        );
        server.shutdown().await.unwrap();
        assert!(
            !gateway
                .requests()
                .iter()
                .any(|request| transport(request) == Some(6)
                    && request[4..8] == [0; 4]
                    && request[40..42] == listener.port().to_be_bytes()),
            "a refused TCP mapping was never granted and must not be deleted"
        );
        transit.close().await.unwrap();
    })
    .await
    .expect("mapping scenario completes within bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_omits_tcp_mapping_for_absent_loopback_off_and_failed_listeners() {
    let (lines, _) = observe_lines();
    let _flake =
        crate::startup::facade::tests::Flake959Guard::new("tcp_mapping_gates", move || {
            format!("wire_and_log_observations={:?}", *lines.borrow())
        });
    tokio::time::timeout(Duration::from_secs(120), async {
        let loop_reserve = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let loop_addr = loop_reserve.local_addr().unwrap();
        drop(loop_reserve);
        let off_reserve = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let off_addr = off_reserve.local_addr().unwrap();
        drop(off_reserve);
        for (index, listeners) in [(0_u8, Vec::new()), (1, vec![format!("tcp://{loop_addr}")])] {
            let (mut lines, case_sink) = observe_lines();
            let gateway = fake(|_, request| match transport(request) {
                Some(17) => vec![pcp_answer(request, 0, 53_117)],
                _ => Vec::new(),
            })
            .await;
            let bootstrap = silent_udp();
            let (transit, transit_port) = local_transit_listener_seed(sdk_seed(0xE0 + index)).await;
            let server = builder(0xE8 + index, bootstrap.address, transit_port, listeners)
                .router_mapping_through(through(&gateway, PACE))
                .log_sink(case_sink)
                .build()
                .unwrap()
                .start()
                .await
                .unwrap();
            let native = server
                .local_addr()
                .expect("native UDP service remains live");
            assert!(tokio::net::UdpSocket::bind(native).await.is_err());
            let udp_line = wait_line(
                &mut lines,
                "shaar: router mapping outcome=granted protocol=pcp",
            )
            .await;
            assert_eq!(udp_line, GRANTED);
            assert!(
                !gateway
                    .requests()
                    .iter()
                    .any(|request| transport(request) == Some(6))
            );
            assert!(
                !lines
                    .borrow()
                    .iter()
                    .any(|line| line.starts_with("shaar: router TCP mapping outcome="))
            );
            server.shutdown().await.unwrap();
            transit.close().await.unwrap();
        }

        let (off_lines, off_sink) = observe_lines();
        let bootstrap = silent_udp();
        let (transit, transit_port) = local_transit_listener_seed(sdk_seed(0xE4)).await;
        let off_server = builder(
            0xEC,
            bootstrap.address,
            transit_port,
            vec![format!("tcp://{off_addr}")],
        )
        .router_mapping_through(RouterMapping::Off)
        .log_sink(off_sink)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
        let native = off_server
            .local_addr()
            .expect("native UDP service remains live");
        assert!(tokio::net::UdpSocket::bind(native).await.is_err());
        let off_listener =
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, off_addr.port())).await;
        assert!(
            off_listener.is_ok(),
            "Off does not prevent the configured listener from serving"
        );
        assert!(
            off_lines.borrow().iter().all(|line| {
                !line.starts_with("shaar: router mapping ")
                    && !line.starts_with("shaar: router TCP mapping ")
            }),
            "Off emits no router mapping outcomes"
        );
        off_server.shutdown().await.unwrap();
        transit.close().await.unwrap();

        let (mut failed_lines, failed_sink) = observe_lines();
        let gateway = fake(|_, request| match transport(request) {
            Some(17) => vec![pcp_answer(request, 0, 53_118)],
            _ => Vec::new(),
        })
        .await;
        let bootstrap = silent_udp();
        let (transit, transit_port) = local_transit_listener_seed(sdk_seed(0xE5)).await;
        let failed_reserve = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let failed_addr = failed_reserve.local_addr().unwrap();
        let server = builder(
            0xEC,
            bootstrap.address,
            transit_port,
            vec![format!("tcp://{failed_addr}")],
        )
        .router_mapping_through(through(&gateway, PACE))
        .log_sink(failed_sink)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
        let native = server
            .local_addr()
            .expect("native UDP service remains live");
        assert!(tokio::net::UdpSocket::bind(native).await.is_err());
        let udp_line = wait_line(
            &mut failed_lines,
            "shaar: router mapping outcome=granted protocol=pcp",
        )
        .await;
        assert_eq!(udp_line, GRANTED);
        assert!(
            !gateway
                .requests()
                .iter()
                .any(|request| transport(request) == Some(6))
        );
        assert!(
            !failed_lines
                .borrow()
                .iter()
                .any(|line| line.starts_with("shaar: router TCP mapping outcome="))
        );
        server.shutdown().await.unwrap();
        drop(failed_reserve);
        transit.close().await.unwrap();
    })
    .await
    .expect("ineligible listener cases complete within bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_maps_first_successful_nonloopback_listener_in_configuration_order() {
    let (mut lines, sink) = observe_lines();
    let flake_lines = lines.clone();
    let _flake =
        crate::startup::facade::tests::Flake959Guard::new("tcp_listener_order", move || {
            format!("wire_and_log_observations={:?}", *flake_lines.borrow())
        });
    tokio::time::timeout(Duration::from_secs(90), async {
        let gateway = fake(|_, request| match transport(request) {
            Some(6) => {
                let mut answer = pcp_answer(request, 0, 52_702);
                answer[4..8].copy_from_slice(&2_u32.to_be_bytes());
                vec![answer]
            }
            _ => Vec::new(),
        })
        .await;
        let bootstrap = silent_udp();
        let (transit, transit_port) = local_transit_listener_seed(sdk_seed(0xF2)).await;
        let failed_reserve = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let failed_addr = failed_reserve.local_addr().unwrap();
        let loopback = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let loopback_addr = loopback.local_addr().unwrap();
        drop(loopback);
        let first = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let first_addr = first.local_addr().unwrap();
        drop(first);
        let later = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let later_addr = later.local_addr().unwrap();
        drop(later);
        let listeners = vec![
            format!("tcp://{failed_addr}"),
            format!("tcp://{loopback_addr}"),
            format!("tcp://{first_addr}"),
            format!("tcp://{later_addr}"),
        ];
        let server = builder(0xF1, bootstrap.address, transit_port, listeners)
            .router_mapping_through(through(&gateway, PACE))
            .log_sink(sink)
            .build()
            .unwrap()
            .start()
            .await
            .unwrap();
        let tcp_requests = wait_tcp_requests(&gateway, first_addr.port(), 3).await;
        assert!(tcp_requests.len() >= 3);
        assert!(
            tcp_requests
                .iter()
                .all(|request| transport(request) == Some(6))
        );
        assert!(
            tcp_requests
                .iter()
                .skip(1)
                .all(|request| { request[42..44] == 52_702_u16.to_be_bytes() })
        );
        let grant = wait_line(
            &mut lines,
            "shaar: router TCP mapping outcome=granted protocol=pcp",
        )
        .await;
        let tcp_lines: Vec<_> = lines
            .borrow()
            .iter()
            .filter(|line| line.starts_with("shaar: router TCP mapping outcome="))
            .cloned()
            .collect();
        assert_eq!(tcp_lines, [grant]);
        assert!(
            has_map(&gateway, 6, first_addr.port()),
            "first successful listener is mapped"
        );
        assert!(
            !has_map(&gateway, 6, later_addr.port()),
            "later listener is not mapped"
        );
        assert!(
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, first_addr.port()))
                .await
                .is_ok(),
            "selected TCP listener remains live"
        );
        server.shutdown().await.unwrap();
        assert!(
            gateway
                .requests()
                .iter()
                .any(|request| transport(request) == Some(6)
                    && request[4..8] == [0; 4]
                    && request[40..42] == first_addr.port().to_be_bytes()
                    && request[42..44] == [0, 0]),
            "shutdown releases selected mapping on gateway wire"
        );
        drop(failed_reserve);
        transit.close().await.unwrap();
    })
    .await
    .expect("listener order case completes within bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eligible_listener_continues_serving_when_gateway_is_silent() {
    let (mut lines, sink) = observe_lines();
    let flake_lines = lines.clone();
    let _flake =
        crate::startup::facade::tests::Flake959Guard::new("silent_tcp_mapping", move || {
            format!("wire_and_log_observations={:?}", *flake_lines.borrow())
        });
    tokio::time::timeout(Duration::from_secs(90), async {
        let gateway = fake(|_, _| Vec::new()).await;
        let bootstrap = silent_udp();
        let (transit, transit_port) = local_transit_listener_seed(sdk_seed(0xF4)).await;
        let reserve = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let address = reserve.local_addr().unwrap();
        drop(reserve);
        let server = builder(
            0xF3,
            bootstrap.address,
            transit_port,
            vec![format!("tcp://{address}")],
        )
        .router_mapping_through(through(&gateway, PACE))
        .log_sink(sink)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
        let requests = wait_tcp_requests(&gateway, address.port(), 1).await;
        assert_eq!(
            transport(&requests[0]),
            Some(6),
            "gateway received eligible TCP MAP request"
        );
        let first = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, address.port()))
            .await
            .expect("real listener accepts TCP while gateway is silent");
        drop(first);
        let unavailable =
            wait_line(&mut lines, "shaar: router TCP mapping outcome=unavailable").await;
        assert!(unavailable.contains("reason="));
        assert!(
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, address.port()))
                .await
                .is_ok(),
            "TCP service continues during router silence"
        );
        server.shutdown().await.unwrap();
        transit.close().await.unwrap();
    })
    .await
    .expect("silent gateway case completes within bound");
}
