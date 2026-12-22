//! Builders validate with the rules of a configuration file; `from_config_file`
//! loads identity, allowlist and target from disk.

use std::net::SocketAddr;
use std::path::Path;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::direct::WAIT;
use super::{FixtureDir, identity};
use crate::config::{ConfigError, Fallback, PublishAddress, ValidationKind};
use crate::identity::{AddressKey, Identity};
use crate::network::ServiceStream;
use crate::path::PathKind;
use crate::startup::facade::{
    AllowList, Client, Network, NetworkSpec, PeerKey, SdkError, Server, Service, StreamPath,
    tracked_open,
};
use crate::startup::{OpenReply, StartupError};

fn key(seed: u8) -> PeerKey {
    PeerKey::of(&identity(seed))
}

fn target() -> SocketAddr {
    "127.0.0.1:9000".parse().unwrap()
}

fn spec() -> NetworkSpec {
    NetworkSpec {
        bootstrap: vec![
            "192.0.2.10:6881".to_owned(),
            "dht.example.org:6881".to_owned(),
        ],
        ygg_peers: vec!["tcp://192.0.2.30:1514".to_owned()],
        relay: None,
    }
}

fn config_error(result: Result<impl std::fmt::Debug, SdkError>) -> (&'static str, ValidationKind) {
    match result {
        Err(SdkError::Config(ConfigError::Validation { field, kind })) => (field, kind),
        other => panic!("expected a validation error, got {other:?}"),
    }
}

#[test]
fn a_server_needs_a_service() {
    let error = Server::builder(identity(1)).build().unwrap_err();
    assert!(matches!(error, SdkError::Setup(_)), "{error}");
    assert_eq!(error.to_string(), "a Server needs forward_to or handler");
}

#[test]
fn a_direct_server_takes_a_target_a_bind_and_a_handler_without_a_target() {
    let server = Server::builder(identity(1))
        .forward_to(target())
        .bind("127.0.0.1:7000".parse().unwrap())
        .fallback(Fallback::Signal)
        .build()
        .unwrap();
    assert_eq!(server.address(), key(1));
    assert_eq!(server.config().target(), target());
    assert_eq!(server.config().bind().to_string(), "127.0.0.1:7000");
    assert_eq!(server.config().fallback(), Fallback::Signal);
    assert!(server.config().network().is_none());
    assert_eq!(
        format!("{:?}", Service::Target(target())),
        "Target(127.0.0.1:9000)"
    );
    // A handler needs no target; the placeholder is never dialed.
    let handled = Server::builder(identity(1))
        .handler(|_peer: PeerKey, _stream: crate::network::ServiceStream| async {})
        .build()
        .unwrap();
    assert!(handled.config().network().is_none());
}

#[test]
fn server_settings_are_refused_with_the_field_and_kind_of_a_file() {
    let refused = |builder: crate::startup::facade::ServerBuilder| builder.build();
    assert_eq!(
        config_error(refused(
            Server::builder(identity(1)).forward_to("192.0.2.1:80".parse().unwrap())
        )),
        ("target", ValidationKind::NotLoopback)
    );
    assert_eq!(
        config_error(refused(
            Server::builder(identity(1)).forward_to("127.0.0.1:0".parse().unwrap())
        )),
        ("target", ValidationKind::InvalidPort)
    );
    assert_eq!(
        config_error(refused(
            Server::builder(identity(1))
                .forward_to(target())
                .publish_address(PublishAddress::Encrypted)
        )),
        ("address_key_file", ValidationKind::MissingRequired)
    );
    assert_eq!(
        config_error(refused(
            Server::builder(identity(1))
                .forward_to(target())
                .address_key_file("address.key")
        )),
        ("address_key_file", ValidationKind::NotApplicable)
    );
    // The composed shape binds its own sockets.
    assert_eq!(
        config_error(refused(
            Server::builder(identity(1))
                .forward_to(target())
                .network(Network::Public)
                .bind("127.0.0.1:7000".parse().unwrap())
        )),
        ("bind", ValidationKind::NotApplicable)
    );
}

#[test]
fn the_composed_shapes_carry_a_network_object() {
    let public = Server::builder(identity(1))
        .forward_to(target())
        .network(Network::Public)
        .publish_address(PublishAddress::Plain)
        .build()
        .unwrap();
    let network = public.config().network().expect("public network");
    assert_eq!(network.mainline().unwrap().hosts().len(), 2);
    assert_eq!(network.ygg().unwrap().peers().len(), 2);
    assert!(network.signaling().unwrap().relay().is_none());
    assert_eq!(public.config().publish_address(), PublishAddress::Plain);

    let custom = Server::builder(identity(1))
        .forward_to(target())
        .network(Network::Custom(spec()))
        .build()
        .unwrap();
    let mainline = custom.config().network().unwrap().mainline().unwrap();
    assert_eq!(mainline.bootstrap().len(), 1);
    assert_eq!(mainline.hosts()[0].name(), "dht.example.org");
}

#[test]
fn a_custom_network_is_validated_and_a_relay_needs_a_valid_peer_id() {
    let mut empty = spec();
    empty.bootstrap.clear();
    assert_eq!(
        config_error(
            Server::builder(identity(1))
                .forward_to(target())
                .network(Network::Custom(empty))
                .build()
        ),
        ("network.mainline.bootstrap", ValidationKind::TooFew)
    );
    let mut relayed = spec();
    relayed.relay = Some((
        "not-a-peer-id".to_owned(),
        "192.0.2.20:4001".parse().unwrap(),
    ));
    assert_eq!(
        config_error(
            Server::builder(identity(1))
                .forward_to(target())
                .network(Network::Custom(relayed))
                .build()
        ),
        ("network.signaling.relay", ValidationKind::InvalidKey)
    );
    let mut multiline = spec();
    multiline.ygg_peers = vec!["tcp://192.0.2.30:1514\nfallback: x".to_owned()];
    let error = Server::builder(identity(1))
        .forward_to(target())
        .network(Network::Custom(multiline))
        .build()
        .unwrap_err();
    assert!(matches!(error, SdkError::Setup(_)), "{error}");
}

#[test]
fn a_client_builder_checks_the_shape_and_the_listen_address() {
    let server = key(1);
    let direct = Client::builder(identity(2), server).build().unwrap_err();
    assert!(matches!(direct, SdkError::Setup(_)), "{direct}");
    let client = Client::builder(identity(2), server)
        .server_address("198.51.100.8:49152".parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(client.server(), server);
    assert_eq!(client.key(), key(2));
    assert_eq!(client.config().listen().to_string(), "127.0.0.1:0");
    assert_eq!(
        config_error(
            Client::builder(identity(2), server)
                .server_address("198.51.100.8:49152".parse().unwrap())
                .listen("192.0.2.1:2222".parse().unwrap())
                .build()
        ),
        ("listen", ValidationKind::NotLoopback)
    );
    // The composed shape needs no address.
    let composed = Client::builder(identity(2), server)
        .network(Network::Public)
        .fallback(Fallback::Signal)
        .build()
        .unwrap();
    assert!(composed.config().server_address().is_none());
    assert_eq!(composed.config().fallback(), Fallback::Signal);
    assert!(composed.config().network().is_some());
}

async fn write_server_files(dir: &Path, target: SocketAddr, allowed: PeerKey) -> Identity {
    let identity = Identity::create_new(dir.join("server.key")).await.unwrap();
    std::fs::write(dir.join("allowed.txt"), format!("# clients\n{allowed}\n")).unwrap();
    let text = format!(
        "target:: {target}\nbind:: 127.0.0.1:0\nkey_file:: {}\nallowlist_path:: {}\n",
        dir.join("server.key").display(),
        dir.join("allowed.txt").display()
    );
    std::fs::write(dir.join("server.ktav"), text).unwrap();
    identity
}

#[tokio::test]
async fn a_server_and_a_client_load_from_configuration_files_and_exchange_bytes() {
    let dir = FixtureDir::new();
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = echo.accept().await {
            let (mut read, mut write) = stream.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    let client_identity = Identity::create_new(dir.0.join("client.key"))
        .await
        .unwrap();
    let server_identity =
        write_server_files(&dir.0, echo_addr, PeerKey::of(&client_identity)).await;

    let server = Server::from_config_file(dir.0.join("server.ktav"))
        .await
        .unwrap();
    assert_eq!(server.address(), PeerKey::of(&server_identity));
    let running = server.start().await.unwrap();

    let text = format!(
        "server:: {}\nserver_address:: {}\nlisten:: 127.0.0.1:0\nkey_file:: {}\n",
        running.address(),
        running.local_addr().unwrap(),
        dir.0.join("client.key").display()
    );
    std::fs::write(dir.0.join("client.ktav"), text).unwrap();
    let client = Client::from_config_file(dir.0.join("client.ktav"))
        .await
        .unwrap();
    assert_eq!(client.key(), PeerKey::of(&client_identity));
    let client = client.start().await.unwrap();

    let mut stream = client.connect().await.unwrap();
    stream.write_all(b"from files").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"from files");
    client.shutdown().await.unwrap();
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn loading_reports_the_failing_part_without_secrets() {
    let dir = FixtureDir::new();
    let missing = Server::from_config_file(dir.0.join("none.ktav"))
        .await
        .unwrap_err();
    assert!(matches!(missing, SdkError::Config(_)), "{missing}");
    // A readable config whose allowlist file is absent names the allowlist.
    let identity = Identity::create_new(dir.0.join("server.key"))
        .await
        .unwrap();
    let text = format!(
        "target:: 127.0.0.1:9000\nkey_file:: {}\nallowlist_path:: {}\n",
        dir.0.join("server.key").display(),
        dir.0.join("absent.txt").display()
    );
    std::fs::write(dir.0.join("server.ktav"), text).unwrap();
    let error = Server::from_config_file(dir.0.join("server.ktav"))
        .await
        .unwrap_err();
    assert!(matches!(error, SdkError::AllowList(_)), "{error}");
    assert_eq!(error.to_string(), "could not read allowlist");
    let shown = format!("{error:?} {error}");
    assert!(!shown.contains(&PeerKey::of(&identity).to_string()));
    // An allowlist of the empty list is valid and admits nobody.
    assert!(AllowList::empty().is_empty());
}

#[tokio::test]
async fn an_encrypted_key_opens_through_the_password_variant_of_from_config_file() {
    let dir = FixtureDir::new();
    let client_identity = Identity::create_new(dir.0.join("client.key"))
        .await
        .unwrap();
    let server_identity = write_server_files(
        &dir.0,
        "127.0.0.1:9".parse().unwrap(),
        PeerKey::of(&client_identity),
    )
    .await;
    let cost = crate::identity::KeyCost {
        memory_kib: 8,
        passes: 1,
        lanes: 1,
    };
    crate::identity::encrypt_key(&dir.0.join("server.key"), "pw", cost)
        .await
        .unwrap();
    let path = dir.0.join("server.ktav");
    let plain = Server::from_config_file(&path).await.unwrap_err();
    assert!(
        matches!(
            plain,
            SdkError::Identity(crate::identity::IdentityError::PasswordRequired)
        ),
        "{plain}"
    );
    let wrong = Server::from_config_file_with_password(&path, "nope")
        .await
        .unwrap_err();
    assert!(
        matches!(
            wrong,
            SdkError::Identity(crate::identity::IdentityError::WrongPassword)
        ),
        "{wrong}"
    );
    let server = Server::from_config_file_with_password(&path, "pw")
        .await
        .unwrap();
    assert_eq!(server.address(), PeerKey::of(&server_identity));
}

#[test]
fn an_address_key_and_a_key_file_cannot_both_be_set() {
    let secret = AddressKey::from_bytes([0x41; 32]);
    let server = Server::builder(identity(1))
        .forward_to(target())
        .publish_address(PublishAddress::Encrypted)
        .address_key(secret.duplicate())
        .address_key_file("address.key")
        .build()
        .unwrap_err();
    assert!(matches!(server, SdkError::Setup(_)), "{server}");
    assert_eq!(
        server.to_string(),
        "address_key and address_key_file cannot both be set"
    );
    let client = Client::builder(identity(2), key(1))
        .server_address("198.51.100.8:49152".parse().unwrap())
        .address_key(secret.duplicate())
        .address_key_file("address.key")
        .build()
        .unwrap_err();
    assert!(matches!(client, SdkError::Setup(_)), "{client}");
    assert_eq!(
        client.to_string(),
        "address_key and address_key_file cannot both be set"
    );
}

#[test]
fn encrypted_publication_accepts_an_in_memory_key_without_a_file() {
    let server = Server::builder(identity(1))
        .forward_to(target())
        .publish_address(PublishAddress::Encrypted)
        .address_key(AddressKey::from_bytes([0x41; 32]))
        .build()
        .unwrap();
    assert_eq!(server.config().publish_address(), PublishAddress::Encrypted);
    assert!(server.config().address_key_file().is_none());
    assert!(server.address_key().is_some());
}

#[tokio::test]
async fn a_server_rebuilt_from_a_cloned_encrypted_config_fails_closed_before_it_binds() {
    let server_identity = super::direct::fresh_identity();
    let built = Server::builder(server_identity.clone())
        .forward_to(target())
        .publish_address(PublishAddress::Encrypted)
        .address_key(AddressKey::from_bytes([0x41; 32]))
        .build()
        .unwrap();
    let rebuilt = Server::from_config(
        built.config().clone(),
        server_identity,
        AllowList::default(),
    )
    .unwrap();
    let error = rebuilt.run(std::future::ready(())).await.unwrap_err();
    assert!(
        matches!(&error, SdkError::Startup(StartupError::AddressKey)),
        "{error}"
    );
}

#[test]
fn encrypted_publication_without_any_key_stays_the_existing_error() {
    assert_eq!(
        config_error(
            Server::builder(identity(1))
                .forward_to(target())
                .publish_address(PublishAddress::Encrypted)
                .build()
        ),
        ("address_key_file", ValidationKind::MissingRequired)
    );
}

#[test]
fn builder_debug_output_leaks_no_key_material() {
    let bytes = [0xA1; 32];
    let secret = AddressKey::from_bytes(bytes);
    let text = secret.export_text().unwrap();
    let hex = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let server = format!(
        "{:?}",
        Server::builder(identity(1)).address_key(secret.duplicate())
    );
    assert!(!server.contains(&hex), "server debug holds the raw bytes");
    assert!(
        !server.contains(text.as_str()),
        "server debug holds the text"
    );
    let client = format!(
        "{:?}",
        Client::builder(identity(2), key(1)).address_key(secret.duplicate())
    );
    assert!(!client.contains(&hex), "client debug holds the raw bytes");
    assert!(
        !client.contains(text.as_str()),
        "client debug holds the text"
    );
    let built_server = Server::builder(identity(1))
        .forward_to(target())
        .address_key(secret.duplicate())
        .build()
        .unwrap();
    let rendered = format!("{built_server:?}");
    assert!(
        !rendered.contains(&hex),
        "built server debug holds the bytes"
    );
    assert!(
        !rendered.contains(text.as_str()),
        "built server debug holds the text"
    );
    let built_client = Client::builder(identity(2), key(1))
        .server_address("198.51.100.8:49152".parse().unwrap())
        .address_key(secret.duplicate())
        .build()
        .unwrap();
    let rendered = format!("{built_client:?}");
    assert!(
        !rendered.contains(&hex),
        "built client debug holds the bytes"
    );
    assert!(
        !rendered.contains(text.as_str()),
        "built client debug holds the text"
    );
}

#[test]
fn network_spec_debug_redacts_peer_credentials_but_keeps_counts() {
    let secret_spec = NetworkSpec {
        bootstrap: vec!["192.0.2.10:6881".to_owned()],
        ygg_peers: vec!["tcp://192.0.2.30:1514?password=sentinel-password".to_owned()],
        relay: Some((
            "12D3KooWExamplePeerId".to_owned(),
            "192.0.2.20:4001".parse().unwrap(),
        )),
    };
    let client_builder =
        Client::builder(identity(2), key(1)).network(Network::Custom(secret_spec.clone()));
    let server_builder = Server::builder(identity(1))
        .forward_to(target())
        .network(Network::Custom(secret_spec.clone()));
    let cases: [(&str, String); 8] = [
        ("NetworkSpec {:?}", format!("{:?}", secret_spec.clone())),
        ("NetworkSpec {:#?}", format!("{:#?}", secret_spec.clone())),
        (
            "Network::Custom {:?}",
            format!("{:?}", Network::Custom(secret_spec.clone())),
        ),
        (
            "Network::Custom {:#?}",
            format!("{:#?}", Network::Custom(secret_spec.clone())),
        ),
        ("ClientBuilder {:?}", format!("{client_builder:?}")),
        ("ClientBuilder {:#?}", format!("{client_builder:#?}")),
        ("ServerBuilder {:?}", format!("{server_builder:?}")),
        ("ServerBuilder {:#?}", format!("{server_builder:#?}")),
    ];
    for (label, output) in &cases {
        assert!(
            !output.contains("sentinel-password"),
            "{label} reveals the sentinel password: {output}"
        );
        assert!(
            !output.contains("tcp://192.0.2.30:1514?password=sentinel-password"),
            "{label} reveals the full peer URI: {output}"
        );
        assert!(
            !output.contains("192.0.2.20:4001"),
            "{label} reveals the relay address: {output}"
        );
        // Useful nonsecret data is still exposed.
        assert!(
            output.contains("NetworkSpec"),
            "{label} lacks the name: {output}"
        );
        assert!(output.contains("bootstrap_count"), "{label}: {output}");
        assert!(output.contains("ygg_peer_count"), "{label}: {output}");
        assert!(output.contains("relay_present"), "{label}: {output}");
    }
    // A spec without a relay still reports its absence, not a placeholder leak.
    let plain = spec();
    let output = format!("{plain:?}");
    assert!(output.contains("ygg_peer_count: 1"), "{output}");
    assert!(output.contains("relay_present: false"), "{output}");
}

/// A fake tracked-open stream whose peer greets with `greeting` and closes;
/// distinct greetings make a swapped stream visible.
async fn greeting_stream(greeting: &'static [u8]) -> ServiceStream {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("loopback listener binds");
    let address = listener.local_addr().expect("listener address");
    let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let (mut peer, _) = accepted.expect("greeting peer accepts");
    tokio::spawn(async move {
        let _ = peer.write_all(greeting).await;
        let _ = peer.shutdown().await;
    });
    ServiceStream::from_tcp(client.expect("greeting stream connects"))
}

/// One tracked caller: opens through `open_tx`, reads its stream to the end and
/// returns the reported path with the greeting it received.
fn spawn_tracked_caller(
    open_tx: &mpsc::Sender<OpenReply>,
) -> tokio::task::JoinHandle<Result<(StreamPath, Vec<u8>), String>> {
    let open_tx = open_tx.clone();
    tokio::spawn(async move {
        let (mut stream, path) = tracked_open(&open_tx)
            .await
            .map_err(|error| format!("{error:?}"))?;
        let mut greeting = Vec::new();
        stream
            .read_to_end(&mut greeting)
            .await
            .map_err(|error| error.to_string())?;
        Ok((path, greeting))
    })
}

/// One tracked caller that only reports how its open ended.
fn spawn_tracked_waiter(open_tx: &mpsc::Sender<OpenReply>) -> tokio::task::JoinHandle<String> {
    let open_tx = open_tx.clone();
    tokio::spawn(async move {
        match tracked_open(&open_tx).await {
            Ok(_) => "opened".to_owned(),
            Err(error) => format!("{error:?}"),
        }
    })
}

#[tokio::test]
async fn tracked_open_replies_stay_with_their_callers() {
    timeout(WAIT, async {
        let (open_tx, mut open_rx) = mpsc::channel::<OpenReply>(8);
        // Enqueue barriers: each request is taken from the channel before the
        // next caller starts, so the request order is A then B.
        let caller_a = spawn_tracked_caller(&open_tx);
        let request_a = open_rx.recv().await.expect("request A is queued");
        let caller_b = spawn_tracked_caller(&open_tx);
        let request_b = open_rx.recv().await.expect("request B is queued");
        // Complete B before A, with distinguishable paths and byte streams.
        let reply_b = Ok((
            greeting_stream(b"greeting for B").await,
            PathKind::Yggdrasil,
        ));
        assert!(request_b.send(reply_b).is_ok(), "reply B is delivered");
        let (path_b, greeting_b) = caller_b
            .await
            .expect("caller B joins")
            .expect("caller B opens");
        assert_eq!(path_b, StreamPath::YggdrasilStandby);
        assert_eq!(greeting_b, b"greeting for B");
        assert!(!caller_a.is_finished(), "A still waits for its own reply");
        let reply_a = Ok((greeting_stream(b"greeting for A").await, PathKind::Native));
        assert!(request_a.send(reply_a).is_ok(), "reply A is delivered");
        let (path_a, greeting_a) = caller_a
            .await
            .expect("caller A joins")
            .expect("caller A opens");
        assert_eq!(path_a, StreamPath::Native);
        assert_eq!(greeting_a, b"greeting for A");

        // A caller cancelled before its reply: joining the aborted task proves
        // its future is gone, so its sender sees the vanished receiver.
        let cancelled = spawn_tracked_caller(&open_tx);
        let cancelled_request = open_rx
            .recv()
            .await
            .expect("the cancelled request is queued");
        cancelled.abort();
        let joined = cancelled.await.expect_err("the aborted caller ends");
        assert!(joined.is_cancelled(), "{joined:?}");
        assert!(
            cancelled_request.is_closed(),
            "a cancelled caller must not keep a live reply channel"
        );
        // A later caller still gets exactly its own answer.
        let survivor = spawn_tracked_caller(&open_tx);
        let survivor_request = open_rx
            .recv()
            .await
            .expect("the survivor's request is queued");
        let reply = Ok((
            greeting_stream(b"greeting for the survivor").await,
            PathKind::Native,
        ));
        assert!(survivor_request.send(reply).is_ok(), "survivor is answered");
        let (path, greeting) = survivor
            .await
            .expect("the survivor joins")
            .expect("the survivor opens");
        assert_eq!(path, StreamPath::Native);
        assert_eq!(greeting, b"greeting for the survivor");
    })
    .await
    .expect("no reply stealing and no hang");
}

#[tokio::test]
async fn tracked_open_ends_when_the_role_drops_pending_replies() {
    timeout(WAIT, async {
        let (open_tx, mut open_rx) = mpsc::channel::<OpenReply>(8);
        let idle_capacity = open_tx.capacity();
        // Waiter A: its request is taken by the role and never answered.
        let waiter_a = spawn_tracked_waiter(&open_tx);
        let taken = open_rx.recv().await.expect("request A is queued");
        // Waiter B: its request stays queued; wait until it is in the channel.
        let waiter_b = spawn_tracked_waiter(&open_tx);
        while open_tx.capacity() == idle_capacity {
            tokio::task::yield_now().await;
        }
        // Dropping the receiver drops the queued request: B ends, A still waits.
        drop(open_rx);
        assert_eq!(waiter_b.await.expect("waiter B joins"), "Closed");
        assert!(!waiter_a.is_finished(), "A waits for the taken request");
        // Dropping the taken, unanswered request ends A.
        drop(taken);
        assert_eq!(waiter_a.await.expect("waiter A joins"), "Closed");
        // With the receiver gone a new caller cannot enqueue at all.
        assert_eq!(
            spawn_tracked_waiter(&open_tx)
                .await
                .expect("waiter C joins"),
            "Closed"
        );
    })
    .await
    .expect("every waiter ends in time");
}
