//! The example of the SDK guide is compiled into the crate and run verbatim.

#[path = "../../../../../../docs/guide/sdk-example.rs"]
mod example;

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
