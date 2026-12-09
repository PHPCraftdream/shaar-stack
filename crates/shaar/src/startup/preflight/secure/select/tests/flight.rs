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
    client.release_all();
    let outcome = waiter.await.expect("waiter join");
    assert_eq!(outcome, verified([5, 5, 5, 5], 60));
    // Exactly one call per witness, in the planned order: the pair was
    // neither duplicated nor rerun across the leader drop.
    assert_eq!(client.call_providers(), vec![1, 2]);
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn dropped_unpolled_resolve_leaves_no_stale_flight() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    // A resolve future dropped before its first poll must have registered
    // nothing; otherwise the next resolve would wait on a dead hub forever.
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
    settle().await;
    client.release_all();
    // The last caller drop cancelled the shared flight: no late result
    // arrived (nothing was spawned); a fresh resolve re-runs the pair.
    let outcome = selector.resolve("a.test".into(), None).await;
    assert!(matches!(outcome, Outcome::Verified(_)));
    // The aborted parked pair (two calls) plus the fresh pair.
    assert_eq!(client.call_count(), 4);
}

#[tokio::test]
async fn close_landing_at_the_completion_boundary_beats_a_late_verified() {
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
    // Release the parked pair and close in the same scheduling step: both
    // attempt futures have been handed their answers, but the leader has not
    // yet observed the agreement or published it. Shutdown must win: no late
    // `Verified` is computed or broadcast to the waiter, and no further
    // attempt is ever invoked.
    client.release_all();
    selector.close();
    assert_eq!(leader.await.expect("leader join"), Outcome::Closed);
    assert_eq!(waiter.await.expect("waiter join"), Outcome::Closed);
    assert_eq!(client.call_count(), 2);
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::Closed
    );
    assert_eq!(client.call_count(), 2);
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
    settle().await;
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
