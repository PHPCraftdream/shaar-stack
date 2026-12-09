//! Health scenarios: backoff cooldowns, half-open probe slots, the
//! guarantee that concurrent resolves never share one probe slot, and the
//! process-wide sharing of operator cooldowns and permanent bans across
//! independently constructed selectors that carry the same process budget.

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
    // Exactly two endpoints: after the failing warm lookup both are cooling,
    // and there is deliberately no third endpoint to pair with.
    let (selector, client, clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, fail()), (2, fail())],
    );
    assert_eq!(
        selector.resolve("warm.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(client.call_count(), 2);
    // While cooling, nothing is eligible and nothing is attempted.
    assert_eq!(
        selector.resolve("cool.test".into(), None).await,
        Outcome::NoEligibleOperators
    );
    assert_eq!(client.call_count(), 2);
    // Past the first backoff step both endpoints are ProbeReady: the next
    // resolve parks holding BOTH half-open probe slots (the scripted client
    // never answers).
    clock.advance(60_000);
    client.arm();
    let leader = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("probe.test".into(), None).await }
    });
    until_calls(&client, 4).await;
    // Exactly one probe attempt per endpoint, observable by name and count.
    let log = client.call_log();
    assert_eq!(
        log.iter()
            .filter(|(_, _, name)| name == "probe.test")
            .count(),
        2
    );
    assert!(log.iter().all(|(_, _, name)| name != "cool.test"));
    // A distinct name on the same selector must be rejected with no extra
    // attempt: both half-open slots are held and no third endpoint exists.
    let other = tokio::spawn({
        let selector = selector.clone();
        async move { selector.resolve("other.test".into(), None).await }
    });
    settle().await;
    assert_eq!(client.call_count(), 4);
    // Releasing the parked pair fails both probes again: the leader reports
    // NoQuorum, the queued name NoEligibleOperators, and the finished
    // attempts released their slots.
    client.release_all();
    assert_eq!(leader.await.expect("leader join"), Outcome::NoQuorum);
    assert_eq!(
        other.await.expect("other join"),
        Outcome::NoEligibleOperators
    );
    assert_eq!(client.call_count(), 4);
    // Two calls per endpoint across the whole scenario: the warm pair and
    // the probe pair, never a third probe while slots were held.
    for provider in [1, 2] {
        assert_eq!(
            client
                .call_log()
                .iter()
                .filter(|(p, _, _)| *p == provider)
                .count(),
            2,
            "provider {provider} call count"
        );
    }
}

/// An operator `RateLimited` cooldown learned by one selector must cool down
/// the same operator on a SECOND, independently constructed selector that
/// carries the same process budget: the second selector must never call the
/// rate-limited endpoint. A selector with a FRESH (isolated) budget keeps its
/// own health and still calls it.
#[tokio::test]
async fn rate_limited_operator_cooldown_spans_independent_selectors() {
    let limited = || Script::Fail(WireError::RateLimited);
    let ok = || Script::Answer(vec![Ipv4Addr::new(5, 5, 5, 5)], 60);
    let endpoints: Vec<EndpointDesc> = (1..=3u64).map(|p| endpoint(p, p)).collect();
    let scripts: Vec<(u64, Script)> = vec![(1, limited()), (2, ok()), (3, ok())];
    let budget = shared_process_budget();
    let (first, client_a, _clock_a) =
        make_selector_with_budget(endpoints.clone(), scripts, budget.clone());
    // First selector: provider 1 answers 429, so operator 1 is cooled down;
    // providers 2 and 3 agree and the resolve succeeds.
    assert_eq!(
        first.resolve("a.test".into(), None).await,
        verified([5, 5, 5, 5], 60)
    );
    assert!(client_a.call_pairs().contains(&(1, 1)));
    // Second INDEPENDENT selector, same process budget: operator 1's
    // cooldown is already active process-wide, so provider 1 is never
    // attempted and the resolve still succeeds from providers 2 and 3.
    let fresh_scripts: Vec<(u64, Script)> = vec![(1, ok()), (2, ok()), (3, ok())];
    let (second, client_b, _clock_b) =
        make_selector_with_budget(endpoints.clone(), fresh_scripts, budget);
    assert_eq!(
        second.resolve("b.test".into(), None).await,
        verified([5, 5, 5, 5], 60)
    );
    assert!(client_b.call_count() > 0);
    assert!(
        !client_b.call_pairs().contains(&(1, 1)),
        "second selector must not call the rate-limited operator"
    );
    // A selector with a FRESH budget does NOT inherit the cooldown.
    let fresh_scripts: Vec<(u64, Script)> = vec![(1, ok()), (2, ok()), (3, ok())];
    let (third, client_c, _clock_c) =
        make_selector_with_budget(endpoints, fresh_scripts, shared_process_budget());
    assert_eq!(
        third.resolve("c.test".into(), None).await,
        verified([5, 5, 5, 5], 60)
    );
    assert!(
        client_c.call_pairs().contains(&(1, 1)),
        "isolated budget must keep an isolated cooldown"
    );
}

/// A permanent identity ban learned by one selector must block the same
/// endpoint on a second, independently constructed selector that carries the
/// same process budget: the second selector makes zero calls.
#[tokio::test]
async fn permanent_identity_ban_spans_independent_selectors() {
    let identity = || Script::Fail(WireError::Identity);
    let endpoints = vec![endpoint(1, 1), endpoint(2, 2)];
    let budget = shared_process_budget();
    let (first, client_a, _clock_a) = make_selector_with_budget(
        endpoints.clone(),
        vec![(1, identity()), (2, identity())],
        budget.clone(),
    );
    // First selector: both endpoints fail with Identity and are banned.
    assert_eq!(
        first.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(client_a.call_count(), 2);
    // Second INDEPENDENT selector, same process budget: both endpoints are
    // permanently banned process-wide, so nothing is eligible and no call
    // is made — not even a half-open probe.
    let (second, client_b, _clock_b) =
        make_selector_with_budget(endpoints, vec![(1, identity()), (2, identity())], budget);
    assert_eq!(
        second.resolve("b.test".into(), None).await,
        Outcome::NoEligibleOperators
    );
    assert_eq!(
        client_b.call_count(),
        0,
        "banned endpoints must not be attempted by the second selector"
    );
}

/// The network generation IS the process-wide health epoch: a reset on ONE
/// selector must invalidate the old attempts of a SECOND selector sharing
/// the budget. The scripted pair DISAGREES (provider 1 answers one address,
/// provider 2 another), so the drive starts the hot-hedged THIRD attempt on
/// provider 3, whose answer agrees with witness 2 — on an isolated budget
/// the very same scripts VERIFY, demonstrating that absent a reset the
/// third attempt demonstrably happens and publishes. Here selector A resets
/// WHILE the third attempt is parked; its stale answer must be dropped: the
/// flight publishes `Closed`, no further attempt is invoked, and process
/// health is not repopulated (the fresh resolve runs a full new flight).
#[tokio::test]
async fn reset_on_one_selector_invalidates_the_other_selectors_stale_attempts() {
    let endpoints = vec![endpoint(1, 1), endpoint(2, 2), endpoint(3, 3)];
    let scripts = vec![
        (1, Script::Answer(vec![Ipv4Addr::new(8, 8, 8, 8)], 120)),
        (2, Script::Answer(vec![Ipv4Addr::new(1, 1, 1, 1)], 120)),
        (3, Script::Answer(vec![Ipv4Addr::new(1, 1, 1, 1)], 120)),
    ];
    // Counterfactual on an isolated budget: the pair disagrees, so the
    // third witness runs and agrees with witness 2 — the fixture would
    // verify WITHOUT any reset.
    let (counterfactual, cf_client, _cf_clock) = make_selector(endpoints.clone(), scripts.clone());
    assert_eq!(
        counterfactual.resolve("c.test".into(), None).await,
        verified([1, 1, 1, 1], 120)
    );
    assert_eq!(cf_client.call_count(), 3);
    let budget = shared_process_budget();
    let (selector_a, _client_a, _clock_a) =
        make_selector_with_budget(endpoints.clone(), scripts.clone(), budget.clone());
    let (selector_b, client_b, clock_b) = make_selector_with_budget(endpoints, scripts, budget);
    // Park the hedged third attempt. With the fixed SEED the planned pair is
    // providers (3, 1) (derived in quorum.rs), which disagree; the drive then
    // hedges provider 2, whose answer agrees with witness 3.
    client_b.park_provider(2);
    let leader = tokio::spawn({
        let selector = selector_b.clone();
        async move { selector.resolve("b.test".into(), None).await }
    });
    until_calls(&client_b, 3).await;
    // Selector A resets while B's third attempt is still parked: the process
    // epoch advances, so B's pre-reset flight and ALL its attempts are stale.
    selector_a.reset_generation();
    // Release the parked third witness on ITS gate (`release_all` only opens the
    // global gate, which this attempt already passed). Its answer must be dropped:
    // no agreement, no health record, and the flight publishes `Closed`.
    client_b.release_provider(2);
    let leader = tokio::time::timeout(std::time::Duration::from_secs(30), leader)
        .await
        .expect("the stale leader settles in time");
    assert_eq!(
        leader.expect("leader join"),
        Outcome::Closed,
        "stale attempts of the non-initiating selector must publish Closed"
    );
    // The reset demonstrably stopped the work: the third answer was consumed
    // but nothing further was ever attempted (exactly three calls total).
    assert_eq!(
        client_b.call_count(),
        3,
        "no fourth attempt may follow the stale third witness"
    );
    // No stale health may have been repopulated: the fresh resolve re-runs a
    // complete new flight from scratch and verifies again, like the
    // isolated counterfactual.
    clock_b.advance(1);
    assert_eq!(
        selector_b.resolve("b.test".into(), None).await,
        verified([1, 1, 1, 1], 120)
    );
    assert_eq!(
        client_b.call_count(),
        6,
        "fresh resolve must run its own complete pair plus third witness: \
         stale attempts must not have repopulated process health"
    );
}
