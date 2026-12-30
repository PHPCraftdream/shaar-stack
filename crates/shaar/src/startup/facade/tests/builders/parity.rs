//! A built value and a loaded file share one set of rules, and `config()` of a
//! built Server or Client reports what was actually set.

use std::path::{Path, PathBuf};

use super::{FixtureDir, identity, key, target};
use crate::config::{
    BootstrapDns, ClientOverrides, ConfigError, PublishAddress, ServerOverrides, load_client,
    load_server,
};
use crate::network::ServiceStream;
use crate::startup::facade::{
    Client, ClientBuilder, Network, NetworkSpec, PeerKey, ProgramBudget, SdkError, Server,
    ServerBuilder, Service,
};

const BOOT: &str = "192.0.2.10:6881";
const PEER: &str = "tcp://192.0.2.30:1514";
const OK: &str = "127.0.0.1:9000";
const REMOTE: &str = "198.51.100.8:49152";
const MIRROR: &str = "https://pkarr.pubky.app";

fn verdict<T>(built: Result<T, SdkError>) -> Option<String> {
    match built {
        Ok(_) => None,
        Err(SdkError::Config(error)) => Some(error.to_string()),
        Err(other) => panic!("expected a configuration verdict, got {other}"),
    }
}

fn spec(bootstrap: &[&str], peers: &[&str], relay: Option<(&str, &str)>) -> NetworkSpec {
    let owned =
        |items: &[&str]| -> Vec<String> { items.iter().map(|item| (*item).to_owned()).collect() };
    let spec = NetworkSpec::new(owned(bootstrap), owned(peers));
    match relay {
        Some((id, address)) => spec.with_relay(id, address.parse().unwrap()),
        None => spec,
    }
}

#[tokio::test]
async fn a_built_server_network_matches_loaded_file_defaults_and_validation() {
    let dir = FixtureDir::new();
    let path = dir.0.join("server.ktav");
    let mut verified = spec(&[BOOT], &[PEER], None);
    verified.bootstrap_dns = Some("verified".to_owned());
    verified.pkarr_relays = Some(vec![MIRROR.to_owned()]);

    for (network, expected_mode, expected_mirrors) in [
        (spec(&[BOOT], &[PEER], None), BootstrapDns::Auto, 0),
        (verified, BootstrapDns::Verified, 1),
    ] {
        let text = format!("target:: {OK}\n{}", network_text(&network));
        std::fs::write(&path, &text).unwrap();
        let file = load_server(&path, &ServerOverrides::default())
            .await
            .unwrap();
        let built = server(OK)
            .network(Network::Custom(network))
            .build()
            .unwrap();
        let file_network = file.network().expect("file network");
        let built_network = built.config().network().expect("built network");
        assert_eq!(file_network.bootstrap_dns(), built_network.bootstrap_dns());
        assert_eq!(
            file_network.mainline().unwrap().pkarr_relays(),
            built_network.mainline().unwrap().pkarr_relays()
        );
        assert_eq!(file_network.bootstrap_dns(), expected_mode);
        assert_eq!(
            file_network.mainline().unwrap().pkarr_relays().len(),
            expected_mirrors
        );
    }

    let mut invalid_mode = spec(&[BOOT], &[PEER], None);
    invalid_mode.bootstrap_dns = Some("unsupported-mode".to_owned());
    let mut invalid_relay = spec(&[BOOT], &[PEER], None);
    invalid_relay.pkarr_relays = Some(vec!["not a relay".to_owned()]);
    for (invalid, field) in [
        (invalid_mode, "network.bootstrap_dns"),
        (invalid_relay, "network.mainline.pkarr_relays"),
    ] {
        let text = format!("target:: {OK}\n{}", network_text(&invalid));
        std::fs::write(&path, &text).unwrap();
        let file_error = load_server(&path, &ServerOverrides::default())
            .await
            .unwrap_err()
            .to_string();
        let builder_error = verdict(server(OK).network(Network::Custom(invalid)).build())
            .expect("invalid builder network");
        assert_eq!(file_error, builder_error);
        assert!(file_error.contains(field), "{file_error}");
    }
}

/// The same network as [`spec`], as a file holds it.
fn network_text(spec: &NetworkSpec) -> String {
    let list = |items: &[String]| {
        items
            .iter()
            .map(|item| format!("            :: {item}\n"))
            .collect::<String>()
    };
    let relay = spec
        .relay
        .as_ref()
        .map_or_else(String::new, |(id, address)| {
            format!("        relay:: {id}\n        relay_address:: {address}\n")
        });
    let optional = |name: &str, items: Option<&[String]>| {
        items.map_or_else(String::new, |items| {
            format!("        {name}: [\n{}        ]\n", list(items))
        })
    };
    let listen = optional("listen", spec.ygg_listen.as_deref());
    let keys = optional("listen_keys", spec.ygg_listen_keys.as_deref());
    let advertise = optional("advertise", spec.ygg_advertise.as_deref());
    let bootstrap_dns = spec
        .bootstrap_dns
        .as_ref()
        .map_or_else(String::new, |mode| format!("    bootstrap_dns:: {mode}\n"));
    let pkarr_relays = optional("pkarr_relays", spec.pkarr_relays.as_deref());
    format!(
        "network: {{\n{bootstrap_dns}    mainline: {{\n        bootstrap: [\n{}        ]\n{pkarr_relays}    }}\n    \
         signaling: {{\n        bind:: 0.0.0.0:0\n{relay}    }}\n    ygg: {{\n        \
         peers: [\n{}        ]\n{listen}{keys}{advertise}    }}\n}}\n",
        list(&spec.bootstrap),
        list(&spec.ygg_peers)
    )
}

fn server(target: &str) -> ServerBuilder {
    Server::builder(identity(1)).forward_to(target.parse().unwrap())
}

#[tokio::test]
async fn a_server_file_and_the_builder_give_the_same_verdict() {
    let relay_id = key(3).peer_id().to_string();
    let good = spec(&[BOOT], &[PEER], Some((&relay_id, "192.0.2.20:4001")));
    let mut rows: Vec<(String, ServerBuilder)> = vec![
        (format!("target:: {OK}\n"), server(OK)),
        ("target:: 192.0.2.1:80\n".to_owned(), server("192.0.2.1:80")),
        ("target:: 127.0.0.1:0\n".to_owned(), server("127.0.0.1:0")),
        (
            format!("target:: {OK}\npublish_address:: encrypted\n"),
            server(OK).publish_address(PublishAddress::Encrypted),
        ),
        (
            format!("target:: {OK}\npublish_address:: plain\naddress_key_file:: a.key\n"),
            server(OK)
                .publish_address(PublishAddress::Plain)
                .address_key_file("a.key"),
        ),
        (
            format!("target:: {OK}\naddress_key_file: \n"),
            server(OK).address_key_file(""),
        ),
        (
            format!(
                "target:: {OK}\nbind:: 127.0.0.1:7000\n{}",
                network_text(&good)
            ),
            server(OK)
                .bind("127.0.0.1:7000".parse().unwrap())
                .network(Network::Custom(good.clone())),
        ),
    ];
    let mut advertised = spec(&[BOOT], &[PEER], None);
    advertised.ygg_advertise = Some(vec!["tcp://127.0.0.1:9001".to_owned()]);
    let mut listening = advertised.clone();
    listening.ygg_listen = advertised.ygg_advertise.clone();
    let networks = [
        listening,
        advertised,
        good.clone(),
        spec(&[" 192.0.2.10:6881 "], &[PEER], None),
        spec(&[], &[PEER], None),
        spec(&[BOOT; 5], &[PEER], None),
        spec(&["nonsense"], &[PEER], None),
        spec(&["192.0.2.10:0"], &[PEER], None),
        spec(&[BOOT], &[], None),
        spec(&[BOOT], &["http://192.0.2.30:1"], None),
        spec(&[BOOT], &[PEER], Some(("not-a-peer-id", "192.0.2.20:4001"))),
        spec(&[BOOT], &[PEER], Some((&relay_id, "192.0.2.20:0"))),
    ];
    for network in networks {
        rows.push((
            format!("target:: {OK}\n{}", network_text(&network)),
            server(OK).network(Network::Custom(network)),
        ));
    }
    // Two faults: the same one is reported first.
    let empty = spec(&[], &[PEER], None);
    rows.push((
        format!("target:: 192.0.2.1:80\n{}", network_text(&empty)),
        server("192.0.2.1:80").network(Network::Custom(empty)),
    ));

    let dir = FixtureDir::new();
    let path = dir.0.join("server.ktav");
    let mut refused = 0;
    for (text, builder) in rows {
        std::fs::write(&path, &text).unwrap();
        let loaded = load_server(&path, &ServerOverrides::default()).await;
        let loaded = loaded.err().map(|error: ConfigError| error.to_string());
        refused += usize::from(loaded.is_some());
        assert_eq!(loaded, verdict(builder.build()), "{text}");
    }
    // The plain target, good network, padded entry and advertising listener pass.
    assert_eq!(refused, 16);
}

#[tokio::test]
async fn a_client_file_and_the_builder_give_the_same_verdict() {
    let server = key(1);
    let client = |address: &str| {
        Client::builder(identity(2), server).server_address(address.parse().unwrap())
    };
    let base = |address: &str| {
        format!("server:: {server}\nserver_address:: {address}\nlisten:: 127.0.0.1:0\n")
    };
    let network = spec(&[BOOT], &[PEER], None);
    let mut advertised = network.clone();
    // Even an empty advertisement list is server-only.
    advertised.ygg_advertise = Some(Vec::new());
    let rows: Vec<(String, ClientBuilder)> = vec![
        (
            format!("{}{}", base(REMOTE), network_text(&advertised)),
            client(REMOTE).network(Network::Custom(advertised)),
        ),
        (base(REMOTE), client(REMOTE)),
        (base("198.51.100.8:0"), client("198.51.100.8:0")),
        (base("224.0.0.1:5"), client("224.0.0.1:5")),
        (
            format!("server:: {server}\nserver_address:: {REMOTE}\nlisten:: 192.0.2.1:2222\n"),
            client(REMOTE).listen("192.0.2.1:2222".parse().unwrap()),
        ),
        (
            format!("{}address_key_file:: a.key\n", base(REMOTE)),
            client(REMOTE).address_key_file("a.key"),
        ),
        (
            format!(
                "{}address_key_file: \n{}",
                base(REMOTE),
                network_text(&network)
            ),
            client(REMOTE)
                .address_key_file("")
                .network(Network::Custom(network.clone())),
        ),
    ];
    let dir = FixtureDir::new();
    let path = dir.0.join("client.ktav");
    let mut refused = 0;
    for (text, builder) in rows {
        std::fs::write(&path, &text).unwrap();
        let loaded = load_client(&path, &ClientOverrides::default()).await;
        let loaded = loaded.err().map(|error| error.to_string());
        refused += usize::from(loaded.is_some());
        assert_eq!(loaded, verdict(builder.build()), "{text}");
    }
    assert_eq!(refused, 6);
}

#[test]
fn connection_settings_match_file_validation_for_both_builders() {
    use crate::ConnectionSettings;

    let settings = ConnectionSettings::default().with_check_interval_ms(1_000);
    let invalid = settings.with_check_interval_ms(5_001);
    let composed = settings.with_loss_grace_ms(2_501);
    let network = spec(&[BOOT], &[PEER], None);
    let connection_text =
        |check, more: &str| format!("connection: {{\n    check_interval_ms: {check}\n{more}}}\n");
    let grace = "    loss_grace_ms: 2501\n";
    let server_text = |extra: &str| format!("target:: {OK}\n{extra}");
    let client_text = |extra: &str| {
        format!(
            "server:: {}\nserver_address:: {REMOTE}\nlisten:: 127.0.0.1:0\n{extra}",
            key(1)
        )
    };
    let server_rows = [
        (server_text(&connection_text(1_000, "")), settings, None),
        (
            server_text(&connection_text(5_001, "")),
            invalid,
            Some("connection.check_interval_ms"),
        ),
        (
            server_text(&format!(
                "fallback:: standby\n{}{}",
                network_text(&network),
                connection_text(1_000, grace)
            )),
            composed,
            Some("connection.slow_failover"),
        ),
    ];
    for (text, value, expected_field) in server_rows {
        let file = crate::config::ServerConfig::from_text(&text, &ServerOverrides::default());
        let built = server(OK)
            .network(if value == composed {
                Network::Custom(network.clone())
            } else {
                Network::Direct
            })
            .connection(value)
            .build();
        assert_eq!(
            file.as_ref().ok().map(|config| config.connection()),
            built
                .as_ref()
                .ok()
                .map(|config| config.config().connection()),
            "{text}"
        );
        if expected_field.is_none() {
            assert_eq!(
                built.as_ref().unwrap().config().connection(),
                settings,
                "{text}"
            );
        }
        let file_error = file.as_ref().err().map(|error| error.to_string());
        assert_eq!(file_error, verdict(built), "{text}");
        if let Some(field) = expected_field {
            assert!(file_error.as_ref().unwrap().contains(field), "{text}");
        }
    }

    let client_rows = [
        (client_text(&connection_text(1_000, "")), settings, None),
        (
            client_text(&connection_text(5_001, "")),
            invalid,
            Some("connection.check_interval_ms"),
        ),
        (
            client_text(&format!(
                "fallback:: standby\n{}{}",
                network_text(&network),
                connection_text(1_000, grace)
            )),
            composed,
            Some("connection.slow_failover"),
        ),
    ];
    for (text, value, expected_field) in client_rows {
        let file = crate::config::ClientConfig::from_text(&text, &ClientOverrides::default());
        let built = Client::builder(identity(2), key(1))
            .server_address(REMOTE.parse().unwrap())
            .network(if value == composed {
                Network::Custom(network.clone())
            } else {
                Network::Direct
            })
            .connection(value)
            .build();
        assert_eq!(
            file.as_ref().ok().map(|config| config.connection()),
            built
                .as_ref()
                .ok()
                .map(|config| config.config().connection()),
            "{text}"
        );
        if expected_field.is_none() {
            assert_eq!(
                built.as_ref().unwrap().config().connection(),
                settings,
                "{text}"
            );
        }
        let file_error = file.as_ref().err().map(|error| error.to_string());
        assert_eq!(file_error, verdict(built), "{text}");
        if let Some(field) = expected_field {
            assert!(file_error.as_ref().unwrap().contains(field), "{text}");
        }
    }

    let base = ConnectionSettings::default();
    for (line, value, refused) in [
        ("loss_grace_ms: 2000", base.with_loss_grace_ms(2_000), true),
        (
            "maintenance_cap_ms: 60000",
            base.with_maintenance_cap_ms(60_000),
            true,
        ),
        ("max_attempts: 6", base.with_max_attempts(6), false),
        ("retry_cap_ms: 300", base.with_retry_cap_ms(300), false),
    ] {
        let text = client_text(&format!("connection: {{\n    {line}\n}}\n"));
        let file = crate::config::ClientConfig::from_text(&text, &ClientOverrides::default());
        let built = Client::builder(identity(2), key(1))
            .server_address(REMOTE.parse().unwrap())
            .connection(value)
            .build();
        assert_eq!(file.is_err(), refused, "{line}");
        if let (Ok(file), Ok(built)) = (&file, &built) {
            assert_eq!(file.connection(), value, "{line}");
            assert_eq!(built.config().connection(), value, "{line}");
        }
        assert_eq!(file.err().map(|error| error.to_string()), verdict(built));
    }
}

#[test]
fn a_built_server_reports_no_target_and_no_files_it_never_used() {
    let handled = Server::builder(identity(1))
        .handler(|_peer: PeerKey, _stream: ServiceStream| async {})
        .build()
        .unwrap();
    let config = handled.config();
    assert_eq!(config.forward_target(), None);
    assert_eq!(config.identity_key_file(), None);
    assert_eq!(config.allowlist_file(), None);
    assert!(!config.weight_named());

    let replaced = handled.with_service(Service::Target(target()));
    assert_eq!(replaced.config().forward_target(), Some(target()));

    let client = Client::builder(identity(2), key(1))
        .server_address("198.51.100.8:49152".parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(client.config().identity_key_file(), None);
    assert_eq!(client.config().key_file(), Path::new(""));
}

#[test]
fn a_built_server_reports_its_budget_weight_and_slowdown() {
    let eight = std::num::NonZeroU32::new(8);
    let budget = ProgramBudget::isolated(eight).expect("isolated budget");
    let soft = std::num::NonZeroU32::new(2).unwrap();
    let rate = std::num::NonZeroU64::new(1000).unwrap();
    let server = server("127.0.0.1:9000")
        .budget(budget, 3)
        .slow(soft, rate)
        .build()
        .unwrap();
    assert!(server.config().weight_named());
    assert_eq!(server.config().weight().get(), 3);
    assert_eq!(server.config().soft_streams(), Some(soft));
    assert_eq!(server.config().slow_bytes_per_second(), Some(rate));
}

/// A file name that is not UTF-8 on the platform of the test.
#[cfg(any(unix, windows))]
fn odd_path() -> PathBuf {
    #[cfg(unix)]
    let name = {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![b'k', 0xFF])
    };
    #[cfg(windows)]
    let name = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&[u16::from(b'k'), 0xD800])
    };
    PathBuf::from(name)
}

#[cfg(any(unix, windows))]
#[test]
fn a_path_that_is_not_utf8_passes_through_the_builders() {
    let path = odd_path();
    assert!(path.to_str().is_none());
    let built = server("127.0.0.1:9000")
        .publish_address(PublishAddress::Encrypted)
        .address_key_file(path.clone())
        .build()
        .unwrap();
    assert_eq!(built.config().address_key_file(), Some(path.as_path()));
    let client = Client::builder(identity(2), key(1))
        .network(Network::Public)
        .address_key_file(path.clone())
        .build()
        .unwrap();
    assert_eq!(client.config().address_key_file(), Some(path.as_path()));
}
