//! The router mapping of a started role (leaf PORT-1, step 3c): the role asks its gateway to
//! forward the port its endpoint is bound to, and its joined close deletes the mapping.

#![forbid(unsafe_code)]

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use shaar_ygg::YggTransport;
use tokio::sync::oneshot;

use crate::{
    config::{Fallback, PublishAddress},
    identity::Identity,
    native_discovery::runtime::owner::LoopbackPeer,
    network::{
        Allowlist, Limits, RelayFixture, ServiceStream,
        ports::mapping::{
            DEFAULT_TIMING, Gateway, RouterMapping, State, Timing,
            tests::{Fake, fake, is_pcp, pcp_answer},
        },
    },
    startup::{
        ClientRole, RoleOptions, ServerRole,
        facade::{
            Network, NetworkSpec, RunningServer, SdkError, Server, ServerBuilder,
            tests::composed::local_transit_listener_seed,
        },
    },
};

use super::{
    super::fixtures::{
        SilentUdp, bootstrap_v4, client_role_config, echo_target, identity, pub_key_hex,
        server_role_config, silent_udp, start_listener, start_unpublished, tuned_policy,
    },
    helpers::assert_key_released_once,
};

#[path = "server_wire.rs"]
mod server_wire;
const CLIENT: u8 = 0xc2;
const CLIENT_TRANSIT: u8 = 0xc3;
const SERVER: u8 = 0xc4;
const SERVER_TRANSIT: u8 = 0xc5;
// The unmapped server runs in parallel with the mapped one, so it has seeds of its own.
const PLAIN_SERVER: u8 = 0xc6;
const PLAIN_SERVER_TRANSIT: u8 = 0xc7;

/// Short pace: the lifetime is two seconds on the wire, a renewal comes after one.
const PACE: Timing = Timing {
    lifetime: Duration::from_secs(2),
    request_budget: Duration::from_millis(300),
    min_renew: Duration::from_millis(50),
    retry: Duration::from_millis(100),
    silent_retry: Duration::from_millis(100),
    recheck: Duration::from_secs(60),
};

/// The external port the fake gateway grants for an initial map request: the request suggests
/// the internal port, and the gateway answers with [`FIRST`]. Distinct from [`SECOND`] and,
/// through [`first_for`], from the internal port the role is bound to.
const FIRST: u16 = 51_234;

/// The external port the fake gateway grants for a renewal, whose request suggests [`FIRST`].
/// A keeper that holds a mapping at [`SECOND`] has consumed both the initial grant and a
/// renewal response.
const SECOND: u16 = 51_235;

/// The external port granted for an initial request about `internal`, bumped when the
/// ephemeral bound port happens to equal [`FIRST`], so no initial grant collides with it.
fn first_for(internal: u16) -> u16 {
    if internal == FIRST { FIRST + 2 } else { FIRST }
}

/// The external port granted for a renewal about `internal`, bumped when the ephemeral bound
/// port happens to equal [`SECOND`], so no granted port collides with the bound one.
fn second_for(internal: u16) -> u16 {
    if internal == SECOND {
        SECOND + 2
    } else {
        SECOND
    }
}

/// A PCP gateway on the loopback that grants the initial map request the first external port
/// with the two-second lifetime [`PACE`] renews after, and a renewal of that grant the second
/// one with the original long lease. A deletion (a zero lifetime) is answered with a zero
/// lifetime and no port.
async fn granting_gateway() -> Fake {
    fake(|_, request| {
        let internal = u16::from_be_bytes([request[40], request[41]]);
        let suggested = u16::from_be_bytes([request[42], request[43]]);
        let granted = if suggested == internal {
            first_for(internal)
        } else {
            second_for(internal)
        };
        let mut answer = pcp_answer(request, 0, granted);
        if request[4..8] == [0; 4] {
            answer[4..8].copy_from_slice(&[0; 4]);
            answer[42..44].copy_from_slice(&[0; 2]);
        } else if suggested == internal {
            // The initial grant only: the renewal keeps the 7200 s lifetime `pcp_answer` puts
            // on the wire, so only the initial grant can expire and force a renewal.
            answer[4..8].copy_from_slice(&2_u32.to_be_bytes());
        }
        vec![answer]
    })
    .await
}

/// The mapping setting that asks the fake `gateway` at this pace.
fn through(gateway: &Fake, timing: Timing) -> RouterMapping {
    let gateway = Gateway {
        address: gateway.address,
        upnp: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
        local: IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    RouterMapping::Gateway(gateway, timing)
}

fn options_for(gateway: &Fake) -> RoleOptions {
    RoleOptions {
        router_mapping: through(gateway, PACE),
        ..tuned_policy()
    }
}

/// Waits under the existing five-second bound for a live `State::Mapped` with the internal
/// port `internal` and the renewal's external port, which only a keeper that consumed the
/// initial grant and then its renewal response can publish. Also checks the request log:
/// the initial request suggested the bound port, the renewal suggested [`first_for`] with
/// the initial grant's nonce, and the renewal holds the original long lease. Returns the
/// renewal's nonce, so the joined close can be matched against it.
async fn await_accepted_renewal(
    gateway: &Fake,
    watch: &mut tokio::sync::watch::Receiver<State>,
    internal: u16,
) -> Vec<u8> {
    let first = first_for(internal);
    let second = second_for(internal);
    assert_ne!(
        first, internal,
        "the granted port differs from the bound one"
    );
    assert_ne!(
        second, internal,
        "the renewed port differs from the bound one"
    );
    assert_ne!(first, second, "the two granted ports differ");
    let state = tokio::time::timeout(
        Duration::from_secs(5),
        watch.wait_for(|state| {
            matches!(
                state,
                State::Mapped(m) if m.internal_port == internal && m.external_port == second
            )
        }),
    )
    .await
    .expect("the accepted renewed mapping arrived in time")
    .expect("the keeper is alive");
    let State::Mapped(mapping) = &*state else {
        panic!("expected a mapped state: {state:?}")
    };
    assert_eq!(mapping.internal_port, internal, "the bound port is mapped");
    assert_eq!(mapping.external_port, second, "the renewal was granted");
    assert_eq!(
        mapping.lifetime,
        Duration::from_secs(7200),
        "the renewal holds the original long lease"
    );
    let requests = gateway.requests();
    let is_map = |request: &[u8]| is_pcp(request) && request.len() == 60 && request[4..8] != [0; 4];
    let initial = requests
        .iter()
        .find(|request| {
            is_map(request)
                && request[40..42] == internal.to_be_bytes()
                && request[42..44] == internal.to_be_bytes()
        })
        .expect("the initial map arrived before its renewal");
    assert_eq!(
        u16::from_be_bytes([initial[40], initial[41]]),
        internal,
        "the role asked for its bound port"
    );
    assert_eq!(
        u16::from_be_bytes([initial[42], initial[43]]),
        internal,
        "the initial request suggested the internal port"
    );
    let renewal = requests
        .iter()
        .find(|request| {
            is_map(request)
                && request[40..42] == internal.to_be_bytes()
                && request[42..44] == first.to_be_bytes()
        })
        .expect("the renewal asked for the first granted port");
    assert_eq!(
        &renewal[24..36],
        &initial[24..36],
        "the renewal renews the initial grant"
    );
    renewal[24..36].to_vec()
}

/// Whether the gateway saw the deletion of the mapping of `port` with `nonce`: a PCP MAP
/// request (version 2, opcode 1, UDP) with a zero lifetime, the same nonce and internal port,
/// and no suggested external port. Any position in the log, not only the last datagram.
fn deletes_mapping_of(gateway: &Fake, port: u16, nonce: &[u8]) -> bool {
    gateway.requests().iter().any(|request| {
        is_pcp(request)
            && request.len() == 60
            && request[1] == 1
            && request[36] == 17
            && request[4..8] == [0; 4]
            && &request[24..36] == nonce
            && request[40..42] == port.to_be_bytes()
            && request[42..44] == [0; 2]
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_started_server_maps_its_bound_port_and_its_close_deletes_the_mapping() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let mut server_peer = LoopbackPeer::bind().await;
        let relay = RelayFixture::start().await;
        let relay_id = relay.address.peer_id().to_string();
        let relay_address = relay.address.socket_addr();
        let (server_transit, server_transit_port) = start_listener(SERVER_TRANSIT).await;
        let (echo, target) = echo_target().await;
        let gateway = granting_gateway().await;
        let mut server = ServerRole::new(
            server_role_config(
                target,
                bootstrap_v4(&server_peer),
                &relay_id,
                relay_address,
                &format!("tcp://127.0.0.1:{server_transit_port}"),
                "signal",
            ),
            &identity(SERVER),
            Allowlist::default(),
            Limits::new(2).unwrap(),
            options_for(&gateway),
        )
        .unwrap();
        let (source, transaction) = {
            let mut start = std::pin::pin!(server.start());
            let mut capture = std::pin::pin!(server_peer.capture_put_record());
            let mut started = false;
            let mut captured = None;
            while !started || captured.is_none() {
                tokio::select! {
                    result = &mut start, if !started => {
                        result.expect("server starts");
                        started = true;
                    }
                    record = &mut capture, if captured.is_none() => {
                        captured = Some(record);
                    }
                }
            }
            let (source, transaction, _, _) = captured.unwrap();
            (source, transaction)
        };
        server_peer.acknowledge(source, &transaction).await;
        let (native, mut watch) = server
            .native_mapping_for_tests()
            .expect("native endpoint and mapping keeper after start");
        let bound = native.port();
        let renewal_nonce = tokio::time::timeout(
            Duration::from_secs(5),
            await_accepted_renewal(&gateway, &mut watch, bound),
        )
        .await
        .expect("the keeper accepted the renewed mapping before the shutdown");
        server.shutdown().await.expect("server joined close");
        assert!(
            deletes_mapping_of(&gateway, bound, &renewal_nonce),
            "the joined close deletes the mapping: {:?}",
            gateway.requests().last()
        );

        server_transit.close().await.unwrap();
        echo.close().await;
        relay.close().await;
        assert_key_released_once(SERVER, "mapping server").await;
    })
    .await
    .expect("the server mapping case completes within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_with_the_default_options_asks_no_gateway_for_anything() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let mut server_peer = LoopbackPeer::bind().await;
        let relay = RelayFixture::start().await;
        let relay_id = relay.address.peer_id().to_string();
        let relay_address = relay.address.socket_addr();
        let (server_transit, server_transit_port) = start_listener(PLAIN_SERVER_TRANSIT).await;
        let (echo, target) = echo_target().await;
        let gateway = granting_gateway().await;
        let mut server = ServerRole::new(
            server_role_config(
                target,
                bootstrap_v4(&server_peer),
                &relay_id,
                relay_address,
                &format!("tcp://127.0.0.1:{server_transit_port}"),
                "signal",
            ),
            &identity(PLAIN_SERVER),
            Allowlist::default(),
            Limits::new(2).unwrap(),
            tuned_policy(),
        )
        .unwrap();
        let (source, transaction) = {
            let mut start = std::pin::pin!(server.start());
            let mut capture = std::pin::pin!(server_peer.capture_put_record());
            let mut started = false;
            let mut captured = None;
            while !started || captured.is_none() {
                tokio::select! {
                    result = &mut start, if !started => {
                        result.expect("server starts");
                        started = true;
                    }
                    record = &mut capture, if captured.is_none() => {
                        captured = Some(record);
                    }
                }
            }
            let (source, transaction, _, _) = captured.unwrap();
            (source, transaction)
        };
        server_peer.acknowledge(source, &transaction).await;
        server.shutdown().await.expect("server joined close");
        assert!(
            gateway.requests().is_empty(),
            "no mapping without the option"
        );

        server_transit.close().await.unwrap();
        echo.close().await;
        relay.close().await;
        assert_key_released_once(PLAIN_SERVER, "unmapped server").await;
    })
    .await
    .expect("the unmapped server case completes within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_started_client_maps_its_bound_port_and_its_close_deletes_the_mapping() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let mut client_peer = LoopbackPeer::bind().await;
        let relay = RelayFixture::start().await;
        let relay_id = relay.address.peer_id().to_string();
        let relay_address = relay.address.socket_addr();
        let (client_transit, client_transit_port) = start_listener(CLIENT_TRANSIT).await;
        let gateway = granting_gateway().await;
        let mut client = ClientRole::new(
            client_role_config(
                &pub_key_hex(&identity(SERVER)),
                bootstrap_v4(&client_peer),
                &relay_id,
                relay_address,
                &format!("tcp://127.0.0.1:{client_transit_port}"),
                "signal",
                None,
            ),
            &identity(CLIENT),
            Limits::new(1).unwrap(),
            options_for(&gateway),
        )
        .unwrap();
        let listening = client.listening();
        start_unpublished(&mut client_peer, client.start())
            .await
            .expect("client starts");
        let (native, mut watch) = client
            .native_mapping_for_tests()
            .expect("native endpoint and mapping keeper after start");
        let bound = native.port();
        let (stop, stopped) = oneshot::channel::<()>();
        let mut shutdown = std::pin::pin!(async {
            let _ = stopped.await;
        });
        // Declared out here so the joined close can be matched against it below.
        let renewal_nonce;
        {
            let mut run = std::pin::pin!(client.run(&mut shutdown));
            tokio::select! {
                address = listening => {
                    let _port = address.expect("listener address published").port();
                }
                result = &mut run => panic!("client role ended before binding: {result:?}"),
            }
            renewal_nonce = tokio::time::timeout(
                Duration::from_secs(5),
                await_accepted_renewal(&gateway, &mut watch, bound),
            )
            .await
            .expect("the keeper accepted the renewed mapping before the shutdown");
            stop.send(()).unwrap();
            run.as_mut().await.expect("client run ends on shutdown");
        }
        client.shutdown().await.expect("client joined close");
        assert!(
            deletes_mapping_of(&gateway, bound, &renewal_nonce),
            "the joined close deletes the mapping: {:?}",
            gateway.requests().last()
        );

        client_transit.close().await.unwrap();
        relay.close().await;
        assert_key_released_once(CLIENT, "mapping client").await;
    })
    .await
    .expect("the client mapping case completes within the bound");
}

/// Seeds of the SDK facade cases: the marker keeps them apart from every one-byte seed.
fn sdk_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"mpSk");
    seed
}

/// The line of one grant, as the keeper words it.
const GRANTED: &str = "shaar: router mapping outcome=granted protocol=pcp lifetime_s=7200";

/// A composed SDK Server builder over loopback fixtures only.
fn sdk_builder(tag: u8, bootstrap: SocketAddr, transit_port: u16) -> ServerBuilder {
    Server::builder(Identity::from_seed(sdk_seed(tag)))
        .handler(|_peer, _stream: ServiceStream| async {})
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
            ygg_listen: None,
            ygg_listen_keys: None,
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
            relay: None,
        }))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
}

/// A started SDK Server that opted in, with a gateway that grants [`FIRST`] for two hours,
/// so no renewal falls due.
struct Mapped {
    gateway: Fake,
    server: RunningServer,
    lines: Arc<Mutex<Vec<String>>>,
    transit: YggTransport,
    _bootstrap: SilentUdp,
}

impl Mapped {
    /// Starts the Server and waits until its `LogSink` has the grant.
    async fn start(server_tag: u8, transit_tag: u8) -> Self {
        let gateway = fake(|_, request| vec![pcp_answer(request, 0, FIRST)]).await;
        let bootstrap = silent_udp();
        let (transit, transit_port) = local_transit_listener_seed(sdk_seed(transit_tag)).await;
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let server = sdk_builder(server_tag, bootstrap.address, transit_port)
            .router_mapping()
            .router_mapping_through(through(&gateway, DEFAULT_TIMING))
            .log_sink(move |line: &str| sink.lock().unwrap().push(line.to_owned()))
            .build()
            .expect("the SDK Server builds")
            .start()
            .await
            .expect("the SDK Server starts");
        while !lines.lock().unwrap().iter().any(|line| line == GRANTED) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Self {
            gateway,
            server,
            lines,
            transit,
            _bootstrap: bootstrap,
        }
    }

    fn bound_port(&self) -> u16 {
        let address = self.server.local_addr();
        address.expect("a started Server has an address").port()
    }
}

/// Asserts that the gateway saw only PCP MAP requests of one mapping of `port` (a resend is the
/// same request), and returns whether one of them deletes it.
fn deleted_the_only_mapping(gateway: &Fake, port: u16) -> bool {
    let requests = gateway.requests();
    for request in &requests {
        assert!(
            is_pcp(request) && request.len() == 60 && request[1] == 1,
            "only PCP MAP requests"
        );
        assert_eq!(&request[24..36], &requests[0][24..36], "one mapping");
        assert_eq!(request[40..42], port.to_be_bytes(), "of the bound port");
    }
    requests.iter().any(|request| request[4..8] == [0; 4])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sdk_server_with_router_mapping_reports_it_and_its_shutdown_releases_it() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mapped = Mapped::start(0x01, 0x02).await;
        let port = mapped.bound_port();
        assert!(
            !deleted_the_only_mapping(&mapped.gateway, port),
            "the mapping is held while the Server serves"
        );
        mapped.server.shutdown().await.expect("server joined close");
        assert!(
            deleted_the_only_mapping(&mapped.gateway, port),
            "the shutdown deletes the mapping"
        );
        let lines = mapped.lines.lock().unwrap().clone();
        let reports = lines
            .iter()
            .filter(|line| line.starts_with("shaar: router mapping"));
        assert_eq!(reports.collect::<Vec<_>>(), [GRANTED]);
        mapped.transit.close().await.unwrap();
    })
    .await
    .expect("the SDK mapping case completes within the bound");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_sdk_server_handle_still_releases_its_mapping() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mapped = Mapped::start(0x03, 0x04).await;
        let port = mapped.bound_port();
        drop(mapped.server);
        while !deleted_the_only_mapping(&mapped.gateway, port) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        mapped.transit.close().await.unwrap();
    })
    .await
    .expect("the dropped SDK mapping case completes within the bound");
}

#[test]
fn the_sdk_mapping_is_off_by_default_and_needs_a_network() {
    // Nothing is started, so no router is asked, the real one included.
    let bootstrap = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
    let plain = sdk_builder(0x05, bootstrap, 9).build().unwrap();
    assert_eq!(plain.router_mapping_setting(), RouterMapping::Off);
    let opted = sdk_builder(0x06, bootstrap, 9).router_mapping();
    assert_eq!(
        opted.build().unwrap().router_mapping_setting(),
        RouterMapping::HomeRouter
    );
    let direct = sdk_builder(0x07, bootstrap, 9)
        .network(Network::Direct)
        .router_mapping()
        .build();
    assert!(matches!(direct, Err(SdkError::Setup(_))), "{direct:?}");
}
