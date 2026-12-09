//! Health scenarios: backoff cooldowns, half-open probe slots, and the
//! guarantee that concurrent resolves never share one probe slot.

use super::*;

#[tokio::test]
async fn failures_cool_down_then_allow_half_open_probes() {
    let fail = || Script::Fail(WireError::Connect);
    let (selector, client, clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, fail()), (2, fail())],
    );
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(client.call_count(), 2);
    // Both endpoints are cooling down: nothing is eligible.
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::NoEligibleOperators
    );
    assert_eq!(client.call_count(), 2);
    // Past the first backoff step each endpoint allows its half-open probe.
    clock.advance(60_000);
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(client.call_count(), 4);
}

#[tokio::test]
async fn concurrent_resolves_never_share_a_half_open_probe_slot() {
    let fail = || Script::Fail(WireError::Connect);
    let (selector, client, clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2), endpoint(3, 3)],
        vec![(1, fail()), (2, fail()), (3, fail())],
    );
    assert_eq!(
        selector.resolve("warm.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(client.call_count(), 2);
    // Past the first backoff step the pair probes as two distinct slots.
    clock.advance(60_000);
    client.arm();
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("probe.test".into(), None).await }
    });
    until_calls(&client, 4).await;
    // The concurrent pair holds two distinct half-open slots.
    let providers = client.call_providers();
    assert_ne!(providers[2], providers[3]);
    settle().await;
    let other = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("other.test".into(), None).await }
    });
    settle().await;
    // Every probed endpoint is blocked and the third alone cannot pair, so
    // the other resolve invokes nothing while the slots are held.
    assert_eq!(client.call_count(), 4);
    client.release_all();
    assert_eq!(leader.await.expect("leader join"), Outcome::NoQuorum);
    assert_eq!(other.await.expect("other join"), Outcome::NoQuorum);
    assert_eq!(client.call_count(), 4);
}
