//! Deadline and admission scenarios: caller deadlines are strictly
//! per-subscriber and never clip or renew the shared flight's fixed
//! batch/attempt windows, injected-clock timeouts classify as `Deadline`,
//! admission timeouts never charge endpoint health, and the shared process
//! attempt cap spans independent selectors.

use super::*;

#[tokio::test]
async fn caller_deadlines_never_clip_or_renew_shared_windows() {
    let (selector, client, clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    // An already-elapsed caller deadline yields Deadline with zero attempts.
    let outcome = selector.resolve("a.test".into(), Some(0)).await;
    assert_eq!(outcome, Outcome::Deadline);
    assert_eq!(client.call_count(), 0);
    // A caller deadline INSIDE the attempt window does not clip the shared
    // attempt window: the resolve still succeeds from the immediate fake
    // answers, and every attempt ran with the fixed window (1_500), never
    // clipped to the caller's 1_000.
    let outcome = selector.resolve("b.test".into(), Some(1_000)).await;
    assert_eq!(outcome, verified([5, 5, 5, 5], 60));
    assert_eq!(client.windows(), vec![1_500, 1_500]);
    // A short caller deadline reached mid-batch halts only that subscriber:
    // the shared flight is neither cancelled nor given fresh windows. The
    // call target is the CUMULATIVE baseline plus two, so prior resolves can
    // never satisfy it.
    client.arm();
    let baseline = client.call_count();
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("c.test".into(), Some(1_000)).await }
    });
    until_calls(&client, baseline + 2).await;
    // A long-deadline subscriber joins the SAME flight before the short
    // leader's deadline fires, so the shared attempt pair keeps a live
    // subscriber after the leader's deadline fires.
    let long = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("c.test".into(), Some(60_000)).await }
    });
    settle().await;
    // Advance the clock only once the long subscriber has joined the flight;
    // otherwise the short leader could resume first and drop the flight's
    // only subscriber before the long one is polled, making the claim below
    // nondeterministic.
    clock.advance(1_000);
    // The caller's own deadline fires through the injected clock without
    // releasing the parked client and without any new attempt: the windows
    // were fixed once at leader start and never clipped or renewed.
    assert_eq!(leader.await.expect("leader join"), Outcome::Deadline);
    assert_eq!(client.call_count(), baseline + 2);
    assert_eq!(client.windows()[baseline..], [1_500, 1_500]);
    // The shared pair keeps running for the remaining long subscriber alone:
    // its fixed attempt windows elapse on the injected clock and classify as
    // the drive's Deadline, still with the fixed windows and no additional
    // calls.
    clock.advance(1_500);
    assert_eq!(long.await.expect("long join"), Outcome::Deadline);
    assert_eq!(client.call_count(), baseline + 2);
    assert_eq!(client.windows()[baseline..], [1_500, 1_500]);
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
    // parked client is never released and no wall-clock sleep happens. Both
    // endpoints time out, which production classifies as Deadline.
    clock.advance(1_500);
    assert_eq!(leader.await.expect("leader join"), Outcome::Deadline);
    assert_eq!(client.windows(), vec![1_500, 1_500]);
}

#[tokio::test]
async fn permit_waiting_is_inside_attempt_window() {
    // Two INDEPENDENT selectors share one injected process budget: each
    // resolve's pair consumes two of the four process attempt permits.
    let endpoints: Vec<EndpointDesc> = (1..=4u64).map(|p| endpoint(p, p)).collect();
    let scripts: Vec<(u64, Script)> = (1..=4u64).map(|p| (p, answer([5, 5, 5, 5], 60))).collect();
    let budget = shared_process_budget();
    let (first, client, clock) =
        make_selector_with_budget(endpoints.clone(), scripts.clone(), budget.clone());
    let (second, client2, clock2) = make_selector_with_budget(endpoints, scripts, budget);
    client.arm();
    client2.arm();
    let a = tokio::spawn({
        let selector = first.clone();
        async move { selector.resolve("a.test".into(), None).await }
    });
    until_calls(&client, 2).await;
    let b = tokio::spawn({
        let selector = second.clone();
        async move { selector.resolve("b.test".into(), None).await }
    });
    until_calls(&client2, 2).await;
    // All four process permits are held by the two parked pairs. A distinct
    // name on one selector queues without any call: admission is part of the
    // attempt window, so it times out on the injected clock alone and, being
    // an admission timeout, reports Deadline with no health charge — the
    // queued resolve never reached an endpoint (call counts unchanged).
    let queued = tokio::spawn({
        let selector = first.clone();
        async move { selector.resolve("c.test".into(), None).await }
    });
    settle().await;
    assert_eq!(client.call_count(), 2);
    assert_eq!(client2.call_count(), 2);
    // BOTH injected clocks must advance: each selector carries its own
    // clock, and the parked second pair's fixed windows elapse on clock2,
    // not on clock1.
    clock.advance(1_500);
    clock2.advance(1_500);
    assert_eq!(queued.await.expect("queued join"), Outcome::Deadline);
    assert_eq!(client.call_count(), 2);
    assert_eq!(client2.call_count(), 2);
    // Release both parked pairs; their fixed windows have already elapsed on
    // the injected clock, so both classify as Deadline with no further calls.
    client.release_all();
    client2.release_all();
    // The parked pairs themselves hit their endpoint windows: joined (not
    // aborted), they classify as Deadline.
    assert_eq!(a.await.expect("a join"), Outcome::Deadline);
    assert_eq!(b.await.expect("b join"), Outcome::Deadline);
    assert_eq!(client.call_count(), 2);
    assert_eq!(client2.call_count(), 2);
}

#[tokio::test]
async fn different_deadline_subscribers_share_one_flight_long_deadline_leads() {
    let (selector, client, clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    client.arm();
    // The long-deadline subscriber is the leader; the short-deadline one
    // joins the SAME flight as a waiter.
    let long = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), Some(60_000)).await }
    });
    until_calls(&client, 2).await;
    let short = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), Some(200)).await }
    });
    settle().await;
    // One flight, one shared attempt pair: no extra attempt was started for
    // the second subscriber, and neither deadline clipped the fixed windows.
    assert_eq!(client.call_count(), 2);
    assert_eq!(client.windows(), vec![1_500, 1_500]);
    clock.advance(200);
    // The short caller deadline expires for that subscriber alone; the
    // shared flight keeps running for the remaining subscriber.
    assert_eq!(short.await.expect("short join"), Outcome::Deadline);
    assert_eq!(client.call_count(), 2);
    assert_eq!(client.windows(), vec![1_500, 1_500]);
    // Releasing the gate lets the shared pair complete: the longer
    // subscriber still receives the shared result.
    client.release_all();
    until_completed(&client, 2).await;
    assert_eq!(long.await.expect("long join"), verified([5, 5, 5, 5], 60));
    assert_eq!(client.windows(), vec![1_500, 1_500]);
}

#[tokio::test]
async fn different_deadline_subscribers_share_one_flight_short_deadline_leads() {
    let (selector, client, clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    client.arm();
    // The short-deadline subscriber is the leader; its deadline expiry must
    // not cancel the flight it started.
    let short = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), Some(200)).await }
    });
    until_calls(&client, 2).await;
    let long = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("a.test".into(), Some(60_000)).await }
    });
    settle().await;
    assert_eq!(client.call_count(), 2);
    assert_eq!(client.windows(), vec![1_500, 1_500]);
    clock.advance(200);
    assert_eq!(short.await.expect("short join"), Outcome::Deadline);
    // The flight survives the leader subscriber's own deadline and serves
    // the remaining subscriber; no attempt was restarted or re-windowed.
    assert_eq!(client.call_count(), 2);
    assert_eq!(client.windows(), vec![1_500, 1_500]);
    client.release_all();
    until_completed(&client, 2).await;
    assert_eq!(long.await.expect("long join"), verified([5, 5, 5, 5], 60));
    assert_eq!(client.windows(), vec![1_500, 1_500]);
}

#[tokio::test]
async fn process_attempt_cap_admits_four_concurrent_attempts() {
    // Two independently constructed selectors inject the SAME ProcessBudget,
    // so the four-permit attempt cap is global across them; clones of one
    // selector share its budget as before.
    let budget = shared_process_budget();
    let endpoints_a: Vec<EndpointDesc> = (1..=4u64).map(|p| endpoint(p, p)).collect();
    let scripts_a: Vec<(u64, Script)> = (1..=4u64).map(|p| (p, answer([5, 5, 5, 5], 60))).collect();
    let endpoints_b: Vec<EndpointDesc> = (5..=8u64).map(|p| endpoint(p, p)).collect();
    let scripts_b: Vec<(u64, Script)> = (5..=8u64).map(|p| (p, answer([5, 5, 5, 5], 60))).collect();
    let (selector_a, client_a, _clock_a) =
        make_selector_with_budget(endpoints_a, scripts_a, budget.clone());
    let (selector_b, client_b, _clock_b) =
        make_selector_with_budget(endpoints_b, scripts_b, budget);
    client_a.arm();
    client_b.arm();
    let first = tokio::spawn({
        let selector = selector_a.clone();
        async move { selector.resolve("n1.test".into(), None).await }
    });
    until_calls(&client_a, 2).await;
    let second = tokio::spawn({
        let selector = selector_b.clone();
        async move { selector.resolve("n2.test".into(), None).await }
    });
    until_calls(&client_b, 2).await;
    let total_calls = || client_a.call_count() + client_b.call_count();
    // The global budget is exhausted: further resolves on either selector —
    // including a clone of the first, which shares its budget — queue with no
    // new attempt.
    let third = tokio::spawn({
        let selector = selector_a.clone();
        async move { selector.resolve("n3.test".into(), None).await }
    });
    let fourth = tokio::spawn({
        let selector = selector_b.clone();
        async move { selector.resolve("n4.test".into(), None).await }
    });
    settle().await;
    assert_eq!(total_calls(), 4);
    let fifth = tokio::spawn({
        let selector = selector_a.clone();
        async move { selector.resolve("n5.test".into(), None).await }
    });
    settle().await;
    assert_eq!(total_calls(), 4);
    // Tokio abort requires awaiting the handle to observe cancellation.
    fifth.abort();
    assert!(fifth.await.is_err());
    third.abort();
    assert!(third.await.is_err());
    fourth.abort();
    assert!(fourth.await.is_err());
    client_a.release_all();
    client_b.release_all();
    assert!(matches!(
        first.await.expect("first join"),
        Outcome::Verified(_)
    ));
    assert!(matches!(
        second.await.expect("second join"),
        Outcome::Verified(_)
    ));
    // Each verified resolve used exactly its planned two witnesses; the three queued
    // resolves were aborted before they ever held an attempt slot.
    assert_eq!(total_calls(), 4);
}
