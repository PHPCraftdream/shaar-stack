//! The optional relay of a Server: what the builder refuses and how it starts on loopback.

use std::net::{Ipv4Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

use crate::Identity;
use crate::config::{ConfigError, Fallback, PublishAddress, ValidationKind};
use crate::network::ServiceStream;
use crate::startup::StartupError;
use crate::startup::facade::tests::composed::local_transit_listener_seed;
use crate::startup::facade::tests::direct::{WAIT, exchange};
use crate::startup::facade::tests::{Flake959Guard, sink};
use crate::startup::facade::{
    AllowList, Client, ListenerState, Network, NetworkSpec, PeerKey, RelayLimits, RelayService,
    SdkError, Server, ServerBuilder,
};

const LISTENING_FAILED: &str = "shaar-server: relay listener outcome=bind-failed";

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn builder(owner: Identity, allowed: PeerKey) -> ServerBuilder {
    Server::builder(owner)
        .allow(AllowList::new([allowed]).unwrap())
        .handler(|_peer, mut stream: ServiceStream| async move {
            let mut request = Vec::new();
            if stream.read_to_end(&mut request).await.is_ok() {
                let _ = stream.write_all(&request).await;
                let _ = stream.shutdown().await;
            }
        })
}

fn refused(builder: ServerBuilder, expected: &str) {
    match builder.build() {
        Err(SdkError::Setup(reason)) => assert_eq!(reason, expected),
        Err(error) => panic!("unexpected builder error: {error}"),
        Ok(_) => panic!("builder accepted invalid relay: {expected}"),
    }
}

#[test]
fn relay_requires_composed_network_and_nonempty_explicit_keys() {
    let allowed = PeerKey::of(&Identity::generate());
    let service = || RelayService::new(Identity::generate(), loopback());
    refused(
        builder(Identity::generate(), allowed).relay(service()),
        "relay needs a network",
    );
    refused(
        builder(Identity::generate(), allowed)
            .network(Network::Public)
            .relay(service().keys([])),
        "relay keys must not be empty",
    );
}

#[test]
fn relay_requires_concrete_unicast_bind() {
    let multicast = (u8::MIN..=u8::MAX)
        .map(|byte| Ipv4Addr::from([byte; 4]))
        .find(Ipv4Addr::is_multicast)
        .unwrap();
    for (ip, reason) in [
        (
            Ipv4Addr::UNSPECIFIED,
            "relay bind address must not be unspecified",
        ),
        (multicast, "relay bind address must not be multicast"),
    ] {
        let address = SocketAddr::new(ip.into(), loopback().port());
        refused(
            builder(Identity::generate(), PeerKey::of(&Identity::generate()))
                .network(Network::Public)
                .relay(RelayService::new(Identity::generate(), address)),
            reason,
        );
    }
}

#[test]
fn relay_rejects_owner_and_selected_key_conflicts() {
    let reason = "relay identity conflicts with Server or selected key";
    let allowed = PeerKey::of(&Identity::generate());
    let seed = Identity::generate().public_key_bytes();
    refused(
        builder(Identity::from_seed(seed), allowed)
            .network(Network::Public)
            .relay(RelayService::new(Identity::from_seed(seed), loopback())),
        reason,
    );
    let listed = Identity::generate();
    refused(
        builder(Identity::generate(), PeerKey::of(&listed))
            .network(Network::Public)
            .relay(RelayService::new(listed, loopback())),
        reason,
    );
    let relay = Identity::generate();
    let relay_key = PeerKey::of(&relay);
    refused(
        builder(Identity::generate(), allowed)
            .network(Network::Public)
            .relay(RelayService::new(relay, loopback()).keys([relay_key])),
        reason,
    );
}

/// The composed loopback network of one case.
struct Net {
    bootstrap: UdpSocket,
    transit: shaar_ygg::YggTransport,
    port: u16,
}

impl Net {
    async fn new() -> Self {
        let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
        let (transit, port) =
            local_transit_listener_seed(Identity::generate().public_key_bytes()).await;
        Self {
            bootstrap,
            transit,
            port,
        }
    }

    fn compose(&self, server: ServerBuilder, logs: &sink::Lines) -> ServerBuilder {
        server
            .network(Network::Custom(NetworkSpec {
                bootstrap: vec![self.bootstrap.local_addr().unwrap().to_string()],
                ygg_peers: vec![format!("tcp://{}:{}", Ipv4Addr::LOCALHOST, self.port)],
                ..NetworkSpec::default()
            }))
            .fallback(Fallback::Signal)
            .publish_address(PublishAddress::Off)
            .log_sink(sink::capture(logs))
    }
}

fn relay_lines(logs: &sink::Lines) -> Vec<String> {
    let lines = logs.lock().unwrap();
    let relay = lines.iter().filter(|line| line.contains("relay listener"));
    relay.cloned().collect()
}

#[tokio::test]
async fn a_server_with_a_busy_relay_port_logs_once_and_serves_its_clients() {
    let mut guard = Flake959Guard::new("loopback_setup", || "relay port busy".to_owned());
    timeout(WAIT * 3, async {
        let net = Net::new().await;
        let logs = sink::Lines::default();
        let caller = Identity::generate();
        let busy = TcpListener::bind(loopback()).await.unwrap();
        let relay = RelayService::new(Identity::generate(), busy.local_addr().unwrap());
        let server = builder(Identity::generate(), PeerKey::of(&caller)).relay(relay);
        guard.mark("server_start");
        let server = net.compose(server, &logs).build().unwrap();
        let server = server.start().await.unwrap();
        assert!(server.relay().is_none());
        assert_eq!(
            server.control().node().borrow().relay,
            ListenerState::BindFailed
        );
        assert_eq!(relay_lines(&logs), [LISTENING_FAILED]);
        guard.mark("client_exchange");
        let port = server.local_addr().unwrap().port();
        let client = Client::builder(caller, server.key())
            .server_address(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .build()
            .unwrap()
            .start()
            .await
            .unwrap();
        assert_eq!(exchange(&client, b"relay busy").await, b"relay busy");
        guard.mark("shutdown");
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        assert_eq!(relay_lines(&logs), [LISTENING_FAILED]);
        drop(busy);
        net.transit.close().await.unwrap();
    })
    .await
    .expect("the Server with a busy relay port finishes");
}

#[tokio::test]
async fn a_relay_without_a_list_of_its_own_takes_the_allowlist_of_the_server() {
    let mut guard = Flake959Guard::new("loopback_setup", || "relay default list".to_owned());
    timeout(WAIT * 3, async {
        let net = Net::new().await;
        let logs = sink::Lines::default();
        let allowed = PeerKey::of(&Identity::generate());
        let identity = Identity::generate();
        let id = PeerKey::of(&identity).peer_id();
        let server =
            builder(Identity::generate(), allowed).relay(RelayService::new(identity, loopback()));
        guard.mark("server_start");
        let server = net.compose(server, &logs).build().unwrap();
        let server = server.start().await.unwrap();
        let relay = server.relay().expect("the relay listens").clone();
        assert_eq!(relay.id, id);
        let node = server.control().node();
        assert_eq!(node.borrow().relay, ListenerState::Listening);
        assert_eq!(node.borrow().yggdrasil, ListenerState::Off);
        assert!(relay.serves(allowed) && !relay.serves(PeerKey::of(&Identity::generate())));
        guard.mark("shutdown");
        server.shutdown().await.unwrap();
        assert!(!relay.running());
        assert_eq!(node.borrow().relay, ListenerState::Ended);
        assert!(relay_lines(&logs).is_empty());
        net.transit.close().await.unwrap();
    })
    .await
    .expect("the Server with a default relay list finishes");
}

/// A busy relay port would leave its log line if the relay were tried before the role started.
#[tokio::test]
async fn a_failed_start_of_the_server_never_tries_its_relay() {
    let logs = sink::Lines::default();
    let bootstrap = UdpSocket::bind(loopback()).await.unwrap();
    let free = TcpListener::bind(loopback()).await.unwrap();
    let listener = format!("tcp://{}", free.local_addr().unwrap());
    drop(free);
    let busy = TcpListener::bind(loopback()).await.unwrap();
    let relay = RelayService::new(Identity::generate(), busy.local_addr().unwrap())
        .keys([PeerKey::of(&Identity::generate())]);
    // An empty allowlist cannot authorize the Yggdrasil listener: the role refuses to start.
    let server = Server::builder(Identity::generate())
        .allow(AllowList::empty())
        .handler(|_peer, _stream| async {})
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.local_addr().unwrap().to_string()],
            ygg_listen: Some(vec![listener]),
            ..NetworkSpec::default()
        }))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
        .log_sink(sink::capture(&logs))
        .relay(relay)
        .build()
        .unwrap();
    let error = timeout(WAIT, server.start())
        .await
        .expect("the start resolves")
        .expect_err("the role refuses to start");
    assert!(
        matches!(error, SdkError::Startup(StartupError::Ygg(_))),
        "{error:?}"
    );
    assert!(relay_lines(&logs).is_empty());
}

#[tokio::test]
async fn configured_own_relay_runs_with_its_named_keys() {
    use super::super::FixtureDir;

    let mut guard = Flake959Guard::new("config_load", || "configured relay startup".to_owned());
    timeout(WAIT * 3, Box::pin(async {
        let net = Net::new().await;
        let dir = FixtureDir::new();
        let server_identity = Identity::generate();
        let relay_identity = Identity::generate();
        let listed = Identity::generate();
        let target_listener = TcpListener::bind(loopback()).await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let free = TcpListener::bind(loopback()).await.unwrap();
        let relay_listen = free.local_addr().unwrap();
        drop(free);
        let server_key = dir.0.join("server.key");
        let relay_key = dir.0.join("relay.key");
        let allowlist = dir.0.join("allowed.txt");
        let config = dir.0.join("server.ktav");
        Identity::import_text(&server_key, &server_identity.export_text().unwrap())
            .await
            .unwrap();
        Identity::import_text(&relay_key, &relay_identity.export_text().unwrap())
            .await
            .unwrap();
        let allowed_key = PeerKey::of(&listed);
        let named = PeerKey::of(&Identity::generate());
        assert_ne!(named, allowed_key);
        std::fs::write(&allowlist, format!("{allowed_key}\n")).unwrap();
        std::fs::write(
            &config,
            format!(
                "target: {target_addr}\nkey_file:: {}\nallowlist_path:: {}\nnetwork: {{\n    mainline: {{\n        bootstrap: [\n            {}\n        ]\n    }}\n    signaling: {{\n        bind: 0.0.0.0:0\n    }}\n    ygg: {{\n        peers: [\n            tcp://{}:{}\n        ]\n    }}\n    own_relay: {{\n        key_file:: {}\n        listen: {relay_listen}\n        max_reservations: 7\n        keys: [\n            {}\n        ]\n    }}\n}}\n",
                server_key.display(),
                allowlist.display(),
                net.bootstrap.local_addr().unwrap(),
                Ipv4Addr::LOCALHOST,
                net.port,
                relay_key.display(),
                named,
            ),
        )
        .unwrap();

        guard.mark("config_load");
        let loaded = crate::config::load_server(
            &config,
            &crate::config::ServerOverrides::default(),
        )
        .await
        .unwrap();
        let allow = AllowList::new([allowed_key]).unwrap();
        let refused = Server::from_config(loaded.clone(), server_identity.clone(), allow.clone())
            .expect_err("typed config requires an explicit relay service");
        assert!(matches!(
            refused,
            SdkError::Config(ConfigError::Validation {
                field: "network.own_relay",
                kind: ValidationKind::NotApplicable,
            })
        ));

        let own = RelayService::new(server_identity.clone(), relay_listen).keys([allowed_key]);
        let conflict = Server::from_config_with_relay(
            loaded.clone(),
            server_identity.clone(),
            allow.clone(),
            own,
        );
        assert!(matches!(
            conflict,
            Err(SdkError::Setup("relay identity conflicts with Server or selected key"))
        ));

        guard.mark("custom_config_start");
        let custom = RelayService::new(relay_identity.clone(), relay_listen).keys([allowed_key]);
        let server = Server::from_config_with_relay(
            loaded,
            server_identity.clone(),
            allow,
            custom,
        )
        .unwrap();
        assert_eq!(server.key(), PeerKey::of(&server_identity));
        let running = server.start().await.unwrap();
        let relay = running.relay().expect("custom relay runs").clone();
        assert!(relay.running());
        assert_eq!(relay.id, PeerKey::of(&relay_identity).peer_id());
        assert!(relay.serves(allowed_key) && !relay.serves(named));
        guard.mark("custom_config_shutdown");
        running.shutdown().await.unwrap();
        assert!(!relay.running());

        guard.mark("file_config_start");
        let server = Server::from_config_file(&config).await.unwrap();
        assert_eq!(server.key(), PeerKey::of(&server_identity));
        let running = server.start().await.unwrap();
        let relay = running.relay().expect("configured own relay runs").clone();
        assert!(relay.running());
        assert_eq!(relay.id, PeerKey::of(&relay_identity).peer_id());
        assert!(relay.serves(named) && !relay.serves(allowed_key));
        assert_eq!(relay.max_reservations(), Some(7));
        guard.mark("file_config_shutdown");
        running.shutdown().await.unwrap();
        assert!(!relay.running());

        let cost = crate::identity::KeyCost {
            memory_kib: 19456,
            passes: 2,
            lanes: 1,
        };
        crate::identity::encrypt_key(&server_key, "pw", cost)
            .await
            .unwrap();
        guard.mark("password_config_start");
        let server = Server::from_config_file_with_password(&config, "pw")
            .await
            .unwrap();
        assert_eq!(server.key(), PeerKey::of(&server_identity));
        let running = server.start().await.unwrap();
        let relay = running.relay().expect("password-loaded relay runs").clone();
        assert!(relay.running());
        assert_eq!(relay.id, PeerKey::of(&relay_identity).peer_id());
        assert!(relay.serves(named) && !relay.serves(allowed_key));
        assert_eq!(relay.max_reservations(), Some(7));
        guard.mark("password_config_shutdown");
        running.shutdown().await.unwrap();
        assert!(!relay.running());
        drop(target_listener);
        net.transit.close().await.unwrap();
    }))
    .await
    .expect("typed, custom, file, and password relay paths finish");
}

#[tokio::test]
async fn missing_configured_relay_key_fails_before_server_binds() {
    use super::super::FixtureDir;

    let mut guard = Flake959Guard::new("config_load", || "missing configured relay key".to_owned());
    let net = Net::new().await;
    let dir = FixtureDir::new();
    let server_key = dir.0.join("server.key");
    Identity::create_new(&server_key).await.unwrap();
    let allowed = PeerKey::of(&Identity::generate());
    let named = PeerKey::of(&Identity::generate());
    assert_ne!(named, allowed);
    let relay_probe = TcpListener::bind(loopback()).await.unwrap();
    let relay_listen = relay_probe.local_addr().unwrap();
    drop(relay_probe);
    let allowlist = dir.0.join("allowed.txt");
    std::fs::write(&allowlist, format!("{allowed}\n")).unwrap();
    let config = dir.0.join("server.ktav");
    std::fs::write(
        &config,
        format!(
            "target: 127.0.0.1:9000\nkey_file:: {}\nallowlist_path:: {}\nnetwork: {{\n    mainline: {{\n        bootstrap: [\n            {}\n        ]\n    }}\n    signaling: {{\n        bind: 0.0.0.0:0\n    }}\n    ygg: {{\n        peers: [\n            tcp://{}:{}\n        ]\n    }}\n    own_relay: {{\n        key_file:: {}\n        listen: {relay_listen}\n        keys: [\n            {}\n        ]\n    }}\n}}\n",
            server_key.display(),
            allowlist.display(),
            net.bootstrap.local_addr().unwrap(),
            Ipv4Addr::LOCALHOST,
            net.port,
            dir.0.join("absent-relay.key").display(),
            named,
        ),
    )
    .unwrap();

    guard.mark("config_load");
    let error = timeout(WAIT, Box::pin(Server::from_config_file(&config)))
        .await
        .expect("config loading resolves")
        .expect_err("config loading fails");
    assert!(matches!(
        error,
        SdkError::Config(ConfigError::Validation {
            field: "network.own_relay.key_file",
            kind: ValidationKind::RawRelayKeyRequired,
        })
    ));
    let probe = TcpListener::bind(relay_listen).await.unwrap();
    assert_eq!(probe.local_addr().unwrap(), relay_listen);
    net.transit.close().await.unwrap();
}

#[tokio::test]
async fn invalid_relay_limits_end_the_start_of_the_server() {
    let mut guard = Flake959Guard::new("loopback_setup", || "relay limits".to_owned());
    timeout(WAIT * 3, async {
        let net = Net::new().await;
        let logs = sink::Lines::default();
        let limits = RelayLimits {
            max_reservations: 0,
            ..RelayLimits::default()
        };
        let relay = RelayService::new(Identity::generate(), loopback()).limits(limits);
        let server = builder(Identity::generate(), PeerKey::of(&Identity::generate())).relay(relay);
        guard.mark("server_start");
        let server = net.compose(server, &logs).build().unwrap();
        let error = server.start().await.expect_err("the limits are refused");
        assert!(
            matches!(error, SdkError::Setup("invalid relay limits")),
            "{error:?}"
        );
        net.transit.close().await.unwrap();
    })
    .await
    .expect("the refused start finishes");
}
