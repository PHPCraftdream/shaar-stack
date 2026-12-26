//! The example of the SDK guide and the `contacts` example are compiled into the crate and
//! run verbatim.

use super::FixtureDir;

#[path = "../../../../examples/contacts.rs"]
#[allow(dead_code)] // Its `main` is for `cargo run --example contacts`.
mod contacts;

#[path = "../../../../../../docs/guide/sdk-example.rs"]
mod example;

/// Keep the public-network programs as linked, compile-only sources, not inline copies.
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
    for (name, source) in [
        (
            "key_only_server",
            include_str!("../../../../examples/key_only_server.rs"),
        ),
        (
            "key_only_client",
            include_str!("../../../../examples/key_only_client.rs"),
        ),
    ] {
        assert!(key_only.contains(&format!("(../../crates/shaar/examples/{name}.rs)")));
        assert!(source.contains(".log_sink("));
    }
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
