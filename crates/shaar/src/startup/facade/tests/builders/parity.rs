//! A built value and a loaded file share one set of rules, and `config()` of a
//! built Server or Client reports what was actually set.

use std::path::{Path, PathBuf};

use super::{FixtureDir, identity, key, target};
use crate::config::{
    ClientOverrides, ConfigError, PublishAddress, ServerOverrides, load_client, load_server,
};
use crate::network::ServiceStream;
use crate::startup::facade::{
    Client, ClientBuilder, Network, NetworkSpec, PeerKey, ProgramBudget, SdkError, Server,
    ServerBuilder, Service,
};

const BOOT: &str = "192.0.2.10:6881";
const PEER: &str = "tcp://192.0.2.30:1514";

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
    format!(
        "network: {{\n    mainline: {{\n        bootstrap: [\n{}        ]\n    }}\n    \
         signaling: {{\n        bind:: 0.0.0.0:0\n{relay}    }}\n    ygg: {{\n        \
         peers: [\n{}        ]\n    }}\n}}\n",
        list(&spec.bootstrap),
        list(&spec.ygg_peers)
    )
}

fn server(target: &str) -> ServerBuilder {
    Server::builder(identity(1)).forward_to(target.parse().unwrap())
}

#[tokio::test]
async fn a_server_file_and_the_builder_give_the_same_verdict() {
    const OK: &str = "127.0.0.1:9000";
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
    let networks = [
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
    // All but the plain target, the good network and the padded entry.
    assert_eq!(refused, 15);
}

#[tokio::test]
async fn a_client_file_and_the_builder_give_the_same_verdict() {
    const REMOTE: &str = "198.51.100.8:49152";
    let server = key(1);
    let client = |address: &str| {
        Client::builder(identity(2), server).server_address(address.parse().unwrap())
    };
    let base = |address: &str| {
        format!("server:: {server}\nserver_address:: {address}\nlisten:: 127.0.0.1:0\n")
    };
    let network = spec(&[BOOT], &[PEER], None);
    let rows: Vec<(String, ClientBuilder)> = vec![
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
    assert_eq!(refused, 5);
}

#[test]
fn a_built_server_reports_no_target_and_no_files_it_never_used() {
    let handled = Server::builder(identity(1))
        .handler(|_peer: PeerKey, _stream: ServiceStream| async {})
        .build()
        .unwrap();
    let config = handled.config();
    assert_eq!(config.forward_target(), None);
    assert_eq!(config.target().to_string(), "0.0.0.0:0");
    assert_eq!(config.identity_key_file(), None);
    assert_eq!(config.allowlist_file(), None);
    assert_eq!(config.key_file(), Path::new(""));
    assert_eq!(config.allowlist_path(), Path::new(""));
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
