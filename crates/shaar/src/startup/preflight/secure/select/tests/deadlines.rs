//! Deadline and admission scenarios: caller-deadline clipping, injected-clock
//! timeouts, permit waits inside the attempt window, and the process cap.

use super::*;

#[tokio::test]
async fn caller_deadline_clips_batch_without_renewal() {
    let (selector, client, clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    // An already-elapsed caller deadline yields Deadline with zero attempts.
    let outcome = selector.resolve("a.test".into(), Some(0)).await;
    assert_eq!(outcome, Outcome::Deadline);
    assert_eq!(client.call_count(), 0);
    // A caller deadline inside the batch clips every attempt window to it.
    let outcome = selector.resolve("b.test".into(), Some(1_000)).await;
    assert_eq!(outcome, verified([5, 5, 5, 5], 60));
    assert_eq!(client.windows(), vec![1_000, 1_000]);
    // A deadline reached mid-batch halts both in-flight attempts through the
    // injected clock, without releasing the parked client, and the deadline
    // was fixed once, never renewed.
    client.arm();
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("c.test".into(), Some(3_500)).await }
    });
    until_calls(&client, 2).await;
    clock.advance(60_000);
    assert_eq!(leader.await.expect("leader join"), Outcome::Deadline);
    assert_eq!(client.windows(), vec![1_000, 1_000, 1_500, 1_500]);
    assert!(client.windows().iter().all(|window| *window <= 1_500));
}

#[tokio::test]
async fn parked_attempt_deadline_is_driven_by_the_injected_clock() {
    let (selector, client, clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    client.arm();
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    until_calls(&client, 2).await;
    // The fixed attempt window elapses on the injected clock alone: the
    // parked client is never released and no wall-clock sleep happens.
    clock.advance(1_500);
    assert_eq!(leader.await.expect("leader join"), Outcome::Deadline);
    assert_eq!(client.windows(), vec![1_500, 1_500]);
}

#[tokio::test]
async fn permit_waiting_is_inside_the_attempt_window() {
    let endpoints: Vec<EndpointDesc> = (1..=4u64).map(|p| endpoint(p, p)).collect();
    let scripts: Vec<(u64, Script)> = (1..=4u64).map(|p| (p, answer([5, 5, 5, 5], 60))).collect();
    let (selector, client, clock) = make_selector(endpoints, scripts);
    client.arm();
    let first = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    until_calls(&client, 2).await;
    let second = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("b.test".into(), None).await }
    });
    settle().await;
    assert_eq!(client.call_count(), 2);
    // Admission is part of the attempt window: the blocked pair times out on
    // the injected clock before any attempt is ever invoked.
    clock.advance(1_500);
    assert_eq!(second.await.expect("second join"), Outcome::Deadline);
    assert_eq!(client.call_count(), 2);
    first.abort();
}

#[tokio::test]
async fn process_attempt_cap_admits_four_concurrent_attempts() {
    let endpoints: Vec<EndpointDesc> =
        (1..=8u64).map(|p| endpoint(p, ((p - 1) % 2) + 1)).collect();
    let scripts: Vec<(u64, Script)> =
        (1..=8u64).map(|p| (p, answer([5, 5, 5, 5], 60))).collect();
    let (selector, client, _clock) = make_selector(endpoints, scripts);
    client.arm();
    let mut running = Vec::new();
    for index in 1..=4u8 {
        let selector = selector.clone();
        running.push(tokio::spawn(async move {
            selector.resolve(format!("n{index}.test"), None).await
        }));
    }
    until_calls(&client, 4).await;
    // A fifth resolve cannot obtain a process attempt permit yet.
    let fifth = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("n5.test".into(), None).await }
    });
    settle().await;
    assert_eq!(client.call_count(), 4);
    fifth.abort();
    client.release_all();
    for handle in running {
        assert!(matches!(handle.await.expect("join"), Outcome::Verified(_)));
    }
    // Each verified resolve used exactly its planned two witnesses.
    assert_eq!(client.call_count(), 8);
}
