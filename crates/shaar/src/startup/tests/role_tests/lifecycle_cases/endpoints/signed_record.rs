//! Live signed-record tests for configured listener publication.

#![forbid(unsafe_code)]

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use crate::{
    config::{Fallback, PublishAddress},
    identity::{AddressKey, Identity},
    native_discovery::runtime::owner::LoopbackPeer,
    network::{
        ServiceStream,
        ports::mapping::{
            Gateway, RouterMapping, Timing,
            tests::{Fake, fake, pcp_answer},
        },
    },
    startup::facade::{AllowList, Network, NetworkSpec, Server},
};
use tokio::{
    net::TcpListener,
    sync::{Notify, watch},
};

const BOUND: Duration = Duration::from_secs(120);
const SETTLE: Duration = Duration::from_millis(700);
const PUBLIC_IP: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

fn grant(request: &[u8], code: u8, port: u16) -> Vec<u8> {
    grant_at(request, code, PUBLIC_IP, port)
}

fn grant_at(request: &[u8], code: u8, address: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut answer = pcp_answer(request, code, port);
    answer[4..8].copy_from_slice(&2_u32.to_be_bytes());
    answer[44..60].copy_from_slice(&address.to_ipv6_mapped().octets());
    answer
}

fn identity(tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"sTCP");
    Identity::from_seed(seed)
}

fn setting(gateway: &Fake) -> RouterMapping {
    RouterMapping::Gateway(
        Gateway {
            address: gateway.address,
            upnp: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
            local: IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
        Timing {
            lifetime: Duration::from_secs(2),
            request_budget: Duration::from_millis(300),
            min_renew: Duration::from_millis(50),
            retry: Duration::from_millis(100),
            silent_retry: Duration::from_millis(100),
            recheck: Duration::from_secs(60),
        },
    )
}

fn endpoint_id(identity: &Identity) -> iroh_base::EndpointId {
    iroh_base::EndpointId::from_bytes(&identity.public_key_bytes()).expect("identity endpoint id")
}

async fn signed(
    peer: &mut LoopbackPeer,
    after: Option<u64>,
) -> (iroh_dns::pkarr::SignedPacket, u64) {
    let (source, transaction, packet, _) = match after {
        Some(sequence) => peer.capture_put_record_after(sequence).await,
        None => peer.capture_put_record().await,
    };
    peer.acknowledge(source, &transaction).await;
    let sequence = packet.timestamp().as_micros();
    (packet, sequence)
}

fn decoded_peers(
    packet: &iroh_dns::pkarr::SignedPacket,
    identity: &Identity,
    key: Option<&AddressKey>,
) -> Vec<String> {
    crate::native_discovery::ygg_peers_from_signed_record(
        packet.as_bytes(),
        endpoint_id(identity),
        key,
    )
    .expect("signed record and Ygg listener entries decode")
}

async fn no_record(peer: &mut LoopbackPeer, after: u64) {
    assert!(
        tokio::time::timeout(SETTLE, peer.capture_put_record_after(after))
            .await
            .is_err(),
        "no duplicate signed PUT for an unchanged listener composition"
    );
}

async fn server(
    peer: &LoopbackPeer,
    server_identity: &Identity,
    listen: String,
    advertise: &[String],
    gateway: &Fake,
    mode: PublishAddress,
    key: Option<AddressKey>,
) -> crate::startup::facade::RunningServer {
    let mut builder = Server::builder(server_identity.clone())
        .allow(AllowList::new([crate::identity::PeerKey::of(&identity(0xA9))]).unwrap())
        .handler(|_peer, _stream: ServiceStream| async {})
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![peer.address.to_string()],
            ygg_listen: Some(vec![listen]),
            ygg_advertise: Some(advertise.to_vec()),
            bootstrap_dns: None,
            pkarr_relays: None,
            ..NetworkSpec::default()
        }))
        .fallback(Fallback::Standby)
        .publish_address(mode)
        .router_mapping()
        .router_mapping_through(setting(gateway));
    if let Some(key) = key {
        builder = builder.address_key(key);
    }
    builder
        .build()
        .expect("Server builder validates")
        .start()
        .await
        .expect("live Server starts")
}

async fn listener() -> (TcpListener, SocketAddr) {
    let socket = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .expect("TCP listener binds");
    let address = socket.local_addr().expect("listener address");
    (socket, address)
}

fn tcp(address: SocketAddr) -> String {
    format!("tcp://{address}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_plain_record_tracks_mapping_stages() {
    let stage = Arc::new(AtomicUsize::new(0));
    let failure_stage = Arc::clone(&stage);
    let mut guard =
        crate::startup::facade::tests::Flake959Guard::new("listener_setup", move || {
            format!(
                "scripted mapping stage={}",
                failure_stage.load(Ordering::Relaxed)
            )
        });
    tokio::time::timeout(BOUND, async {
        let mut peer = LoopbackPeer::bind().await;
        let (listener_socket, listen) = listener().await;
        let configured = format!("tcp://{PUBLIC_IP}:52340");
        let server_id = identity(0xA1);
        let gateway_stage = Arc::clone(&stage);
        let (response, mut response_rx) = watch::channel(0_usize);
        let gateway_response = response.clone();
        let gateway = fake(move |_, request| {
            if request.get(36) != Some(&6) || request.get(1) != Some(&1) || request[4..8] == [0; 4]
            {
                return Vec::new();
            }
            let current = gateway_stage.load(Ordering::SeqCst);
            let answer = match current {
                0 | 5 => grant(request, 2, 0),
                1 => grant_at(request, 0, Ipv4Addr::new(192, 168, 1, 20), 52_340),
                2 => grant(request, 0, 52_340),
                3 => grant(request, 0, 52_341),
                4 => grant(request, 0, 52_342),
                _ => return Vec::new(),
            };
            gateway_response.send_replace(current);
            vec![answer]
        })
        .await;
        drop(listener_socket);
        let server = server(
            &peer,
            &server_id,
            format!("tcp://{listen}"),
            std::slice::from_ref(&configured),
            &gateway,
            PublishAddress::Plain,
            None,
        )
        .await;
        let (initial, mut sequence) = signed(&mut peer, None).await;
        assert_eq!(
            decoded_peers(&initial, &server_id, None),
            vec![configured.clone()]
        );

        for (next_stage, expected) in [
            (1, vec![configured.clone()]),
            (2, vec![configured.clone()]),
            (
                3,
                vec![configured.clone(), format!("tcp://{PUBLIC_IP}:52341")],
            ),
            (
                4,
                vec![configured.clone(), format!("tcp://{PUBLIC_IP}:52342")],
            ),
            (5, vec![configured.clone()]),
        ] {
            stage.store(next_stage, Ordering::SeqCst);
            response_rx
                .wait_for(|seen| *seen == next_stage)
                .await
                .unwrap();
            if next_stage == 1 || next_stage == 2 {
                no_record(&mut peer, sequence).await;
                continue;
            }
            let (packet, next_sequence) = signed(&mut peer, Some(sequence)).await;
            assert_eq!(decoded_peers(&packet, &server_id, None), expected);
            sequence = next_sequence;
        }
        guard.mark("server_shutdown");
        server.shutdown().await.unwrap();
    })
    .await
    .expect("plain live record updates complete within bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_plain_record_keeps_exactly_two_configured_advertisements() {
    let mut guard = crate::startup::facade::tests::Flake959Guard::new("listener_setup", || {
        "full configured advertisement list".to_owned()
    });
    tokio::time::timeout(BOUND, async {
        let mut peer = LoopbackPeer::bind().await;
        let (listener_socket, listen) = listener().await;
        let one_socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let two_socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let configured = vec![
            tcp(one_socket.local_addr().unwrap()),
            tcp(two_socket.local_addr().unwrap()),
        ];
        let server_id = identity(0xA2);
        let grant_enabled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gateway_enabled = Arc::clone(&grant_enabled);
        let response = Arc::new(Notify::new());
        let gateway_response = Arc::clone(&response);
        let gateway = fake(move |_, request| {
            if request.get(36) == Some(&6)
                && request.get(1) == Some(&1)
                && request[4..8] != [0; 4]
                && gateway_enabled.load(Ordering::SeqCst)
            {
                gateway_response.notify_one();
                vec![grant(request, 0, 52_345)]
            } else {
                Vec::new()
            }
        })
        .await;
        drop(listener_socket);
        let server = server(
            &peer,
            &server_id,
            format!("tcp://{listen}"),
            &configured,
            &gateway,
            PublishAddress::Plain,
            None,
        )
        .await;
        drop((one_socket, two_socket));
        guard.mark("initial_signed_record");
        let (initial, sequence) = signed(&mut peer, None).await;
        assert_eq!(decoded_peers(&initial, &server_id, None), configured);
        grant_enabled.store(true, Ordering::SeqCst);
        response.notified().await;
        guard.mark("grant_response");
        no_record(&mut peer, sequence).await;
        assert!(
            gateway
                .requests()
                .iter()
                .any(|request| { request.get(36) == Some(&6) && request.get(1) == Some(&1) })
        );
        guard.mark("server_shutdown");
        server.shutdown().await.unwrap();
    })
    .await
    .expect("full-list live record completes within bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_sealed_record_opens_configured_listener_and_mapping() {
    let mut guard = crate::startup::facade::tests::Flake959Guard::new("listener_setup", || {
        "sealed listener record".to_owned()
    });
    tokio::time::timeout(BOUND, async {
        let mut peer = LoopbackPeer::bind().await;
        let (listener_socket, listen) = listener().await;
        let configured_socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let configured = format!("tls://{}", configured_socket.local_addr().unwrap());
        let server_id = identity(0xA3);
        let key = AddressKey::generate();
        let grant_enabled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gateway_enabled = Arc::clone(&grant_enabled);
        let response = Arc::new(Notify::new());
        let gateway_response = Arc::clone(&response);
        let gateway = fake(move |_, request| {
            if request.get(36) == Some(&6)
                && request.get(1) == Some(&1)
                && request[4..8] != [0; 4]
                && gateway_enabled.load(Ordering::SeqCst)
            {
                gateway_response.notify_one();
                vec![grant(request, 0, 52_343)]
            } else {
                Vec::new()
            }
        })
        .await;
        drop(listener_socket);
        let server = server(
            &peer,
            &server_id,
            format!("tls://{listen}"),
            std::slice::from_ref(&configured),
            &gateway,
            PublishAddress::Encrypted,
            Some(key.duplicate()),
        )
        .await;
        drop(configured_socket);
        guard.mark("sealed_initial_record");
        let (initial, sequence) = signed(&mut peer, None).await;
        assert_eq!(
            decoded_peers(&initial, &server_id, Some(&key)),
            vec![configured.clone()]
        );
        grant_enabled.store(true, Ordering::SeqCst);
        response.notified().await;
        guard.mark("sealed_grant_response");
        let (granted, granted_sequence) = signed(&mut peer, Some(sequence)).await;
        assert_eq!(
            decoded_peers(&granted, &server_id, Some(&key)),
            vec![configured, format!("tls://{PUBLIC_IP}:52343")]
        );
        no_record(&mut peer, granted_sequence).await;
        guard.mark("server_shutdown");
        server.shutdown().await.unwrap();
    })
    .await
    .expect("sealed live record completes within bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_publish_off_has_no_ygg_listener_entries() {
    let mut guard = crate::startup::facade::tests::Flake959Guard::new("listener_setup", || {
        "publish off record".to_owned()
    });
    tokio::time::timeout(BOUND, async {
        let mut peer = LoopbackPeer::bind().await;
        let (listener_socket, listen) = listener().await;
        let configured_socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let configured = tcp(configured_socket.local_addr().unwrap());
        let server_id = identity(0xA5);
        let response = Arc::new(Notify::new());
        let gateway_response = Arc::clone(&response);
        let gateway = fake(move |_, request| {
            if request.get(36) == Some(&6) && request.get(1) == Some(&1) && request[4..8] != [0; 4]
            {
                gateway_response.notify_one();
                vec![grant(request, 0, 52_344)]
            } else {
                Vec::new()
            }
        })
        .await;
        drop(listener_socket);
        let server = server(
            &peer,
            &server_id,
            format!("tcp://{listen}"),
            &[configured],
            &gateway,
            PublishAddress::Off,
            None,
        )
        .await;
        drop(configured_socket);
        guard.mark("off_initial_record");
        let (packet, sequence) = signed(&mut peer, None).await;
        assert!(decoded_peers(&packet, &server_id, None).is_empty());
        response.notified().await;
        guard.mark("off_grant_response");
        assert!(
            gateway
                .requests()
                .iter()
                .any(|request| { request.get(36) == Some(&6) && request.get(1) == Some(&1) })
        );
        no_record(&mut peer, sequence).await;
        guard.mark("server_shutdown");
        server.shutdown().await.unwrap();
    })
    .await
    .expect("publish off live record completes within bound");
}
