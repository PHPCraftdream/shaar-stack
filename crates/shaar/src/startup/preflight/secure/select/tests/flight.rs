//! Single-flight scenarios: waiter sharing, leader drop with the shared
//! drive future surviving for the waiters, unpolled futures, and
//! cancellation with no late results. Also covers shutdown: close before the
//! first resolve, wake of in-flight attempts and waiters, and no late
//! results after close.

use super::*;

#[tokio::test]
async fn single_flight_drop_one_waiter_preserves_work() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    client.arm();
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    until_calls(&client, 1).await;
    let waiter_a = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    let waiter_b = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    settle().await;
    waiter_a.abort();
    // Tokio abort requires awaiting the handle to observe cancellation.
    assert!(waiter_a.await.is_err());
    client.release_all();
    let leader_outcome = leader.await.expect("leader join");
    let waiter_outcome = waiter_b.await.expect("waiter join");
    assert_eq!(leader_outcome, waiter_outcome);
    assert!(matches!(leader_outcome, Outcome::Verified(_)));
    // The single flight made exactly one attempt per witness.
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn leader_drop_with_live_waiter_still_yields_one_work_result() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    client.arm();
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    until_calls(&client, 1).await;
    let waiter = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    settle().await;
    // Dropping the leader must not cancel the shared work: the surviving
    // waiter keeps polling the SAME pair (no rerun), completing with one
    // work result at the cost of exactly the original two attempts.
    leader.abort();
    assert!(leader.await.is_err());
    client.release_all();
    let outcome = waiter.await.expect("waiter join");
    assert!(matches!(outcome, Outcome::Verified(_)));
    assert_eq!(client.call_count(), 2);
}

/// The single-flight oracle: across a leader drop with a live waiter, the
/// same pair's fake clients were invoked exactly once each — one in-flight
/// resolve, one result, no rerun of any attempt.
#[tokio::test]
async fn oracle_leader_drop_invokes_each_witness_exactly_once() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    client.arm();
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    until_calls(&client, 1).await;
    let waiter = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    settle().await;
    leader.abort();
    assert!(leader.await.is_err());
    client.release_all();
    let outcome = waiter.await.expect("waiter join");
    assert_eq!(outcome, verified([5, 5, 5, 5], 60));
    // Exactly one call per witness: the pair was neither duplicated nor rerun
    // across the leader drop. The flight starts the planned pair
    // concurrently, so the two providers appear in either order — assert the
    // SET, not an order.
    let mut providers = client.call_providers();
    providers.sort_unstable();
    assert_eq!(providers, vec![1, 2]);
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn dropped_unpolled_resolve_leaves_no_stale_flight() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    // A resolve future dropped before its first poll must have registered
    // nothing; otherwise the next resolve would wait on a retired flight
    // that can never publish.
    let never_polled = selector.resolve("a.test".into(), None);
    drop(never_polled);
    let outcome = selector.resolve("a.test".into(), None).await;
    assert_eq!(outcome, verified([5, 5, 5, 5], 60));
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn dropping_every_waiter_cancels_with_no_late_result() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    client.arm();
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    until_calls(&client, 1).await;
    let waiter = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    settle().await;
    waiter.abort();
    leader.abort();
    // Join the aborted handles: cancellation is only observable after the
    // await, and no late result may arrive afterwards.
    assert!(waiter.await.is_err());
    assert!(leader.await.is_err());
    client.release_all();
    // The last caller drop cancelled the shared flight: no late result
    // arrived (nothing was spawned); a fresh resolve re-runs the pair.
    let outcome = selector.resolve("a.test".into(), None).await;
    assert!(matches!(outcome, Outcome::Verified(_)));
    // The aborted parked pair (two calls) plus the fresh pair.
    assert_eq!(client.call_count(), 4);
}

/// Close lands in the controlled window after one attempt has fully
/// completed (the fake client counted its consumed response and the drive
/// holds the witness) but while the other pair member and the hot-hedged
/// third are still parked: agreement is impossible, publication has not
/// happened, and shutdown must win with no late `Verified`.
#[tokio::test]
async fn close_landing_after_a_completed_attempt_beats_a_late_verified() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2), endpoint(3, 3)],
        vec![
            (1, answer([5, 5, 5, 5], 60)),
            (2, answer([5, 5, 5, 5], 60)),
            (3, answer([5, 5, 5, 5], 60)),
        ],
    );
    // Park all three providers: the leader sees only provider 1's answer
    // once it is released, so agreement cannot complete and the hedge starts
    // the third attempt.
    client.park_provider(1);
    client.park_provider(2);
    client.park_provider(3);
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    until_calls(&client, 2).await;
    // Deterministic barrier: release only provider 1, wait until its fake
    // response is fully consumed, and let the drive start the hedged third
    // attempt on provider 3.
    client.release_provider(1);
    until_completed(&client, 1).await;
    until_calls(&client, 3).await;
    let waiter = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    settle().await;
    // Attempts 2 and 3 are parked mid-flight and exactly one response was
    // consumed: publication has not happened.
    assert_eq!(client.completed_count(), 1);
    assert_eq!(client.call_count(), 3);
    selector.close();
    assert_eq!(leader.await.expect("leader join"), Outcome::Closed);
    assert_eq!(waiter.await.expect("waiter join"), Outcome::Closed);
    // Close beat the agreement: the consumed witness never published, and no
    // further attempt was ever invoked.
    assert_eq!(client.completed_count(), 1);
    assert_eq!(client.call_count(), 3);
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::Closed
    );
    assert_eq!(client.call_count(), 3);
}

#[tokio::test]
async fn close_with_dropped_leader_reports_closed_without_a_rerun() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    client.arm();
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    until_calls(&client, 1).await;
    let waiter = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    settle().await;
    // The dropped leader's shared future survives for the waiter. Closing
    // wakes the drive inside the still-shared flight, so the waiter reports
    // `Closed` — never a verified result — with no rerun and no further
    // attempt after the close.
    leader.abort();
    // The leader is parked, so cancellation is observable on the join.
    assert!(leader.await.is_err());
    selector.close();
    assert_eq!(waiter.await.expect("waiter join"), Outcome::Closed);
    // Only the original parked pair was ever invoked; nothing after close.
    assert_eq!(client.call_count(), 2);
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::Closed
    );
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn close_cancels_and_reports_closed() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    selector.close();
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::Closed
    );
    assert_eq!(client.call_count(), 0);
    let clone = selector.clone();
    assert_eq!(clone.resolve("b.test".into(), None).await, Outcome::Closed);
}

#[tokio::test]
async fn close_wakes_in_flight_attempts_and_waiters_without_late_results() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    client.arm();
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    until_calls(&client, 2).await;
    let waiter = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    settle().await;
    selector.close();
    // Both blocked futures wake and report Closed; the parked client is never
    // released, so no further attempt is invoked and nothing arrives late.
    assert_eq!(leader.await.expect("leader join"), Outcome::Closed);
    assert_eq!(waiter.await.expect("waiter join"), Outcome::Closed);
    assert_eq!(client.call_count(), 2);
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::Closed
    );
    assert_eq!(client.call_count(), 2);
}
