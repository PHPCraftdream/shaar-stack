//! The example of the SDK guide and the `contacts` example are compiled into the crate and
//! run verbatim.

use super::FixtureDir;

#[path = "../../../../examples/contacts.rs"]
#[allow(dead_code)] // Its `main` is for `cargo run --example contacts`.
mod contacts;

#[path = "../../../../../../docs/guide/sdk-example.rs"]
mod example;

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
