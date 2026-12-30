//! The example of the SDK guide and the `contacts` example are compiled into the crate and
//! run verbatim.

use std::cell::Cell;

use super::FixtureDir;
use crate::startup::facade::runtime::{BEGUN_SHUTDOWNS, JOINED_SHUTDOWNS};

#[path = "../../../../examples/contacts.rs"]
#[allow(dead_code)] // Its `main` is for `cargo run --example contacts`.
mod contacts;

#[path = "../../../../../../docs/guide/sdk-example.rs"]
mod example;

#[path = "../../../../examples/key_only_client.rs"]
#[allow(dead_code)] // The public network entry point is never run here.
mod key_only_client;

#[path = "../../../../examples/key_only_server.rs"]
#[allow(dead_code)] // The public network entry point is never run here.
mod key_only_server;

/// The Client keeps the supplied Server key without a fixed address.
#[test]
fn key_only_client_builds_without_an_address_hint() {
    let server = crate::PeerKey::of(&super::wide(55));
    let client = key_only_client::builder(super::wide(56), &server.to_string())
        .unwrap()
        .build()
        .unwrap();
    assert!(matches!(
        &client.log_sink,
        super::super::SdkLog::Explicit(_)
    ));
    assert_eq!(client.server(), server);
    assert_eq!(client.config().server_address(), None);
    assert!(client.config().network().is_some());
}

/// The public Server publishes in plain text and echoes the Client's ping.
#[tokio::test]
async fn key_only_examples_exchange_locally_without_starting_either_role() {
    let client = crate::PeerKey::of(&super::wide(57));
    let server = key_only_server::builder(super::wide(58), client)
        .unwrap()
        .build()
        .unwrap();
    assert!(matches!(
        &server.log_sink,
        super::super::SdkLog::Explicit(_)
    ));
    let config = server.config();
    assert_eq!(
        config.publish_address(),
        crate::config::PublishAddress::Plain
    );
    let network = config.network().expect("public network");
    assert_eq!(network.mainline().unwrap().hosts().len(), 2);
    assert_eq!(network.ygg().unwrap().peers().len(), 2);
    assert!(network.signaling().unwrap().relay().is_none());

    let (sender, receiver) = crate::ServiceStream::pair(4);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (reply, ()) = tokio::join!(
            key_only_client::ping(sender),
            key_only_server::echo(client, receiver)
        );
        reply.unwrap();
    })
    .await
    .expect("the local echo finishes");
}

/// Only the configured Client is admitted. The Server echoes four bytes and closes its reply.
#[tokio::test]
async fn key_only_server_checks_access_and_half_closes_the_echo() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let client = crate::PeerKey::of(&super::wide(59));
    let unrelated = crate::PeerKey::of(&super::wide(60));
    let server = key_only_server::builder(super::wide(61), client)
        .unwrap()
        .build()
        .unwrap();
    let live = server.test_live_allowlist().unwrap();
    assert!(live.contains(&client));
    assert!(!live.contains(&unrelated));

    let (mut sender, mut receiver) = crate::ServiceStream::pair(4);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        sender.write_all(b"abcd").await.unwrap();
        sender.shutdown().await.unwrap();
        key_only_server::echo(client, &mut receiver).await;
        let mut reply = [0; 4];
        sender.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"abcd");
        assert_eq!(sender.read(&mut reply).await.unwrap(), 0);
    })
    .await
    .expect("the Server finishes the reply while the stream is still alive");
    drop(receiver);
}

/// The Client half-closes before the reply and rejects a different four-byte value.
#[tokio::test]
async fn key_only_client_rejects_a_wrong_echo_after_half_close() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (sender, mut receiver) = crate::ServiceStream::pair(4);
    let wrong_echo = async {
        let mut request = [0; 4];
        receiver.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        assert_eq!(receiver.read(&mut request).await.unwrap(), 0);
        receiver.write_all(b"pong").await.unwrap();
        receiver.shutdown().await.unwrap();
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (reply, ()) = tokio::join!(key_only_client::ping(sender), wrong_echo);
        assert_eq!(reply.unwrap_err().to_string(), "the reply differs");
    })
    .await
    .expect("the Client closes its request before waiting for the reply");
}

/// The Client joins shutdown before reporting either a valid echo or a wrong reply.
#[tokio::test]
async fn key_only_client_joins_after_each_exchange() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (client_tag, server_tag, wrong) in [(62, 63, false), (64, 65, true)] {
        tokio::time::timeout(super::direct::WAIT, async {
            let identity = super::wide(client_tag);
            let client_key = crate::PeerKey::of(&identity);
            let server = key_only_server::builder(super::wide(server_tag), client_key)
                .unwrap()
                .network(crate::Network::Direct)
                .publish_address(crate::config::PublishAddress::Off)
                .bind("127.0.0.1:0".parse().unwrap());
            let server = if wrong {
                server.handler(|_, mut stream: crate::ServiceStream| async move {
                    let mut request = Vec::new();
                    stream.read_to_end(&mut request).await.unwrap();
                    assert_eq!(request, b"ping");
                    stream.write_all(b"pong").await.unwrap();
                    stream.shutdown().await.unwrap();
                })
            } else {
                server
            };
            let server = server.build().unwrap().start().await.unwrap();
            let client = key_only_client::builder(identity, &server.key().to_string())
                .unwrap()
                .network(crate::Network::Direct)
                .server_address(server.local_addr().unwrap())
                .build()
                .unwrap()
                .start()
                .await
                .unwrap();
            JOINED_SHUTDOWNS
                .scope(Cell::new(0), async {
                    let reply = key_only_client::exchange(client).await;
                    assert_eq!(JOINED_SHUTDOWNS.with(Cell::get), 1);
                    if wrong {
                        assert_eq!(reply.unwrap_err().to_string(), "the reply differs");
                    } else {
                        reply.unwrap();
                    }
                })
                .await;
            server.shutdown().await.unwrap();
        })
        .await
        .expect("the direct exchange and both shutdowns finish");
    }
}

/// The Server publishes before waiting for input and joins even when input fails.
#[tokio::test]
async fn key_only_server_joins_after_operator_stop() {
    use super::composed::local_transit_listener_seed;
    use crate::ServingState;
    use crate::native_discovery::runtime::owner::LoopbackPeer;

    for (server_tag, client_tag, transit_tag, fail) in [(66, 67, 68, false), (69, 70, 71, true)] {
        tokio::time::timeout(super::direct::WAIT, async {
            let mut bootstrap = LoopbackPeer::bind().await;
            let mut seed = [0; 32];
            seed[..2].copy_from_slice(&[0xE7, transit_tag]);
            let (transit, port) = local_transit_listener_seed(seed).await;
            let client = crate::PeerKey::of(&super::wide(client_tag));
            let server = key_only_server::builder(super::wide(server_tag), client)
                .unwrap()
                .network(crate::Network::Custom(crate::NetworkSpec {
                    bootstrap: vec![bootstrap.address.to_string()],
                    ygg_peers: vec![format!("tcp://127.0.0.1:{port}")],
                    ygg_listen: None,
                    ygg_listen_keys: None,
                    ygg_advertise: None,
                    bootstrap_dns: None,
                    pkarr_relays: None,
                    relay: None,
                }))
                .fallback(crate::config::Fallback::Signal)
                .start_paused()
                .build()
                .unwrap()
                .start()
                .await
                .unwrap();
            let control = server.control();
            assert_eq!(control.state(), ServingState::Paused);
            let (published, acknowledged) = tokio::sync::oneshot::channel();
            let publish = async {
                let (source, transaction, _, _) = bootstrap.capture_put_record().await;
                bootstrap.acknowledge(source, &transaction).await;
                published.send(()).unwrap();
            };
            let stop = async {
                assert_eq!(control.state(), ServingState::Serving);
                acknowledged.await.unwrap();
                assert_eq!(control.state(), ServingState::Serving);
                if fail {
                    return Err("operator input failed".into());
                }
                Ok(())
            };
            let serving = JOINED_SHUTDOWNS.scope(Cell::new(0), async {
                let result = key_only_server::serve(server, stop).await;
                assert_eq!(JOINED_SHUTDOWNS.with(Cell::get), 1);
                assert_eq!(control.state(), ServingState::Stopped);
                if fail {
                    assert_eq!(result.unwrap_err().to_string(), "operator input failed");
                } else {
                    result.unwrap();
                }
            });
            tokio::join!(serving, publish);
            transit.close().await.unwrap();
        })
        .await
        .expect("publication, operator stop and shutdown finish");
    }
}

/// The guide links to the public-network programs rather than copying them inline.
#[test]
fn walkthroughs_show_explicit_telemetry_and_current_stream_contracts() {
    let guide = include_str!("../../../../../../docs/guide/sdk-api.md");
    let contacts = guide
        .split_once("## A program with its own key and contacts")
        .unwrap()
        .1;
    let (contacts, rest) = contacts
        .split_once("## A Client that knows only the Server's key")
        .unwrap();
    let key_only = rest.split_once("\n## SDK shutdown").unwrap().0;
    for section in [contacts, key_only] {
        assert!(section.contains(".log_sink("));
        assert!(section.contains("Yggdrasil") && section.contains("stderr"));
    }
    let contacts_source = include_str!("../../../../examples/contacts.rs");
    assert!(contacts_source.contains("peer.shutdown().await"));
    assert!(contacts_source.contains("Framed::new(from.connect(to).await?)"));
    assert!(contacts_source.contains("code.parse()?"));

    let server = include_str!("../../../../examples/key_only_server.rs");
    let client = include_str!("../../../../examples/key_only_client.rs");
    for (name, source) in [("key_only_server", server), ("key_only_client", client)] {
        assert!(key_only.contains(&format!("(../../crates/shaar/examples/{name}.rs)")));
        assert!(source.contains(".log_sink("), "{name}");
        assert!(source.contains(".network(Network::Public)"), "{name}");
        let compact = source.split_whitespace().collect::<String>();
        let main = compact.split_once("asyncfnmain()").unwrap().1;
        let main = main.split_once("pub(crate)asyncfn").unwrap().0;
        if name == "key_only_client" {
            assert!(main.contains("exchange(client).await"));
        } else {
            assert!(main.contains("serve(server,async{"));
            assert!(main.contains("}).await"));
        }
        assert!(!compact.contains(".address("), "{name}");
        assert!(!compact.contains(".server_address("), "{name}");
        assert!(!source.contains("SocketAddr"), "{name}");
        for literal in source.split('"').skip(1).step_by(2) {
            assert!(
                literal.parse::<std::net::IpAddr>().is_err()
                    && literal.parse::<std::net::SocketAddr>().is_err(),
                "{name} hardcodes {literal}"
            );
        }
    }
    assert!(server.contains("let client: PeerKey = std::env::args()"));
    assert!(server.contains(".allow(AllowList::new([client])?)"));
    assert!(server.contains(".publish_address(PublishAddress::Plain)"));
    assert!(server.contains(".handler(echo::<ServiceStream>)"));
    assert!(server.contains("builder(identity, client)?.build()?"));
    assert!(server.contains("server.key()"));
    assert!(client.contains("PeerKey::of(&identity)"));
    assert!(client.contains("let Some(server) = std::env::args().nth(1)"));
    assert!(client.contains("Client::builder(identity, server.parse()?)"));
    assert!(client.contains("builder(identity, &server)?"));
    assert!(client.contains("client.connect_with_path().await?"));
    assert!(client.contains("ping(opened).await"));
    assert!(!key_only.contains("fn main("));
    assert!(!guide.contains(".address()"));
    assert!(!guide.contains("ordinary TCP wrapper"));
    assert!(guide.contains("ServiceStream::pair(buffer)"));
    assert!(contacts.contains("Framed::new(from.connect(to).await?)"));
    assert!(contacts.contains("peer.shutdown().await"));
    assert!(contacts.contains("AsyncRead + AsyncWrite"));
    let client = guide
        .lines()
        .find(|line| line.starts_with("| `Client::start()` / `RunningClient` |"))
        .expect("RunningClient contract");
    assert!(client.contains("`status()`"));
    assert!(client.contains("without another open"));
    assert!(client.contains("drop the guard from `borrow`, `borrow_and_update` or `wait_for`"));
    assert!(client.contains("before any `.await` or blocking work"));
    assert!(client.contains("stall other roles on the shared host"));
    assert!(guide.contains("ClientConfig::listen() -> Option<SocketAddr>"));
    assert!(guide.contains("ServerConfig::forward_target()"));
}

/// Exercise the guide's bounded local stream without starting a role.
#[tokio::test]
async fn the_guide_pair_delivers_bytes_after_half_close() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut sender, mut receiver) = crate::ServiceStream::pair(4);
    let exchange = async {
        sender.write_all(b"ping").await.unwrap();
        sender.shutdown().await.unwrap();
        let mut reply = [0; 4];
        receiver.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        assert_eq!(receiver.read(&mut reply).await.unwrap(), 0);
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), exchange)
        .await
        .expect("the local exchange finishes");
}

/// Rotation of one contact of two, a restart from the state directories, and the refusal of
/// the old key; the run bounds itself.
#[tokio::test]
async fn the_contacts_example_moves_one_contact_and_restarts() {
    let dir = FixtureDir::new();
    contacts::run(dir.0.join("state"))
        .await
        .expect("the example succeeds");
}

#[tokio::test]
async fn the_guide_example_round_trips_one_exchange() {
    let reply = tokio::time::timeout(std::time::Duration::from_secs(30), example::echo())
        .await
        .expect("the example finishes")
        .expect("the example succeeds");
    assert!(reply.starts_with("hello "), "{reply}");
    assert!(reply.ends_with(": ping"), "{reply}");
    // `hello <64 hex of the client key>: ping`
    let key = reply
        .strip_prefix("hello ")
        .and_then(|rest| rest.strip_suffix(": ping"))
        .expect("the reply has the documented shape");
    assert_eq!(key.len(), 64);
    assert!(key.parse::<crate::startup::facade::PeerKey>().is_ok());
}

/// Each guide helper selects an explicit telemetry sink and every role builds offline.
#[test]
fn the_guide_helpers_build_with_explicit_telemetry() {
    use crate::startup::facade::AllowList;

    let messenger = example::messenger_server(super::wide(76), &[])
        .unwrap()
        .build()
        .unwrap();
    assert!(matches!(
        &messenger.log_sink,
        super::super::SdkLog::Explicit(_)
    ));
    let server = example::echo_server(super::wide(74), messenger.key())
        .unwrap()
        .build()
        .unwrap();
    assert!(matches!(
        &server.log_sink,
        super::super::SdkLog::Explicit(_)
    ));
    let client = example::echo_client(
        super::wide(75),
        server.key(),
        std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
    )
    .unwrap()
    .build()
    .unwrap();
    assert!(matches!(
        &client.log_sink,
        super::super::SdkLog::Explicit(_)
    ));
    let contacts = contacts::echo(super::wide(77), AllowList::empty())
        .build()
        .unwrap();
    assert!(matches!(
        &contacts.log_sink,
        super::super::SdkLog::Explicit(_)
    ));
}

#[tokio::test]
async fn key_only_client_exchange_times_out_on_a_stalled_server() {
    use std::{sync::Arc, time::Duration};
    use tokio::{io::AsyncReadExt, sync::Notify};

    let identity = super::wide(72);
    let client_key = crate::PeerKey::of(&identity);
    let stalled = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let handler = {
        let stalled = Arc::clone(&stalled);
        let release = Arc::clone(&release);
        move |_: crate::PeerKey, mut stream: crate::ServiceStream| {
            let stalled = Arc::clone(&stalled);
            let release = Arc::clone(&release);
            async move {
                let mut request = [0; 4];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"ping");
                assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
                stalled.notify_one();
                release.notified().await;
                drop(stream);
            }
        }
    };
    let (server, client) = tokio::time::timeout(super::direct::WAIT, async {
        let server = key_only_server::builder(super::wide(73), client_key)
            .unwrap()
            .network(crate::Network::Direct)
            .publish_address(crate::config::PublishAddress::Off)
            .bind("127.0.0.1:0".parse().unwrap())
            .handler(handler)
            .build()
            .unwrap()
            .start()
            .await
            .unwrap();
        let client = key_only_client::builder(identity, &server.key().to_string())
            .unwrap()
            .network(crate::Network::Direct)
            .server_address(server.local_addr().unwrap())
            .build()
            .unwrap()
            .start()
            .await
            .unwrap();
        (server, client)
    })
    .await
    .expect("both roles start");

    // Blocking work prevents Tokio from auto-advancing while the loopback role runs.
    let (finish, wait) = std::sync::mpsc::sync_channel::<()>(1);
    let mut watchdog = tokio::task::spawn_blocking(move || wait.recv_timeout(super::direct::WAIT));
    tokio::time::pause();
    BEGUN_SHUTDOWNS
        .scope(
            Cell::new(0),
            JOINED_SHUTDOWNS.scope(Cell::new(0), async {
                let mut exchange = std::pin::pin!(key_only_client::exchange(client));
                tokio::select! {
                    _ = stalled.notified() => {},
                    _ = &mut exchange => panic!("exchange ended before the Server stalled"),
                    _ = &mut watchdog => panic!("Server did not receive the request"),
                }
                tokio::time::advance(Duration::from_secs(59)).await;
                tokio::select! {
                    biased;
                    _ = &mut exchange => panic!("exchange ended before the deadline"),
                    () = std::future::ready(()) => {},
                }
                // A shorter deadline would already have started the shutdown, joined or not.
                assert_eq!(BEGUN_SHUTDOWNS.with(Cell::get), 0);
                tokio::time::advance(Duration::from_millis(1001)).await;
                let result = tokio::select! {
                    reply = &mut exchange => reply,
                    _ = &mut watchdog => panic!("exchange did not finish at its deadline"),
                };
                assert!(result.unwrap_err().is::<tokio::time::error::Elapsed>());
                assert_eq!(JOINED_SHUTDOWNS.with(Cell::get), 1);
            }),
        )
        .await;
    tokio::time::resume();
    release.notify_one();
    finish.send(()).unwrap();
    watchdog.await.unwrap().unwrap();
    tokio::time::timeout(super::direct::WAIT, server.shutdown())
        .await
        .unwrap()
        .unwrap();
}

/// The messenger half of the guide runs too: one Peer start with an empty
/// target list, one synchronous stop request, and one joined wait.
#[tokio::test]
async fn the_guide_messenger_starts_and_joins_a_peer() {
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        example::messenger(Vec::new()),
    )
    .await
    .expect("the messenger example finishes")
    .expect("the messenger example succeeds");
}
