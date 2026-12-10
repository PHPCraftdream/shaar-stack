//! Quorum scenarios: witness independence, agreement, third-witness gating,
//! permanent identity ineligibility, and operator-wide rate-limit cooling.

use super::*;

/// One DoH endpoint with distinct provider, operator, address, and name.
fn doh_endpoint(provider: u64, operator: u64) -> EndpointDesc {
    EndpointDesc {
        provider: ProviderId(provider),
        operator: OperatorId(operator),
        tls_name: format!("p{provider}.example.test"),
        ip: Ipv4Addr::new(10, 0, 0, provider as u8),
        port: 443,
        kind: EndpointKind::Doh {
            path: "/dns-query".into(),
        },
        region: None,
    }
}

#[tokio::test]
async fn two_agreeing_witnesses_yield_common_address_and_ttl() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![
            (
                1,
                multi_answer(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9), 120),
            ),
            (2, answer([1, 1, 1, 1], 60)),
        ],
    );
    let outcome = selector.resolve("a.test".into(), None).await;
    assert_eq!(outcome, verified([1, 1, 1, 1], 60));
    assert_eq!(client.call_count(), 2);
    let again = selector.resolve("a.test".into(), None).await;
    assert_eq!(again, outcome);
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn agreed_ttl_is_capped_at_the_five_minute_bound_in_the_verified_result() {
    // Both witnesses agree with a TTL above the cache ceiling: the returned
    // VerifiedAddress must carry the capped TTL, and the cached answer (seen
    // by the second resolve) must hold exactly the same clamped value.
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![
            (1, answer([5, 5, 5, 5], 600)),
            (2, answer([5, 5, 5, 5], 900)),
        ],
    );
    let outcome = selector.resolve("a.test".into(), None).await;
    assert_eq!(outcome, verified([5, 5, 5, 5], 300));
    assert_eq!(client.call_count(), 2);
    // The cached answer carries exactly the same clamped TTL with no new
    // attempts.
    let again = selector.resolve("a.test".into(), None).await;
    assert_eq!(again, verified([5, 5, 5, 5], 300));
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn disagreeing_pair_verifies_via_a_third_witness() {
    // Planned order, derived from the source and verified by hand: SEED
    // 0x000A_11CE_5EED, rotation 0 over the three cold endpoints. With
    // M = 6364136223846793005, SEED*M mod 2^64 = 0x57E8_358F_1E4F_42C9;
    // >> 33 gives 737,417,927, and % 3 = 2. The rotation therefore orders
    // the endpoints 3, 1, 2: the planned pair is providers 3 and 1, which
    // must DISAGREE, and the third witness is provider 2.
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2), endpoint(3, 3)],
        vec![
            (1, answer([8, 8, 8, 8], 120)),
            (2, answer([1, 1, 1, 1], 120)),
            (
                3,
                multi_answer(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9), 120),
            ),
        ],
    );
    // The planned pair (3, 1) disagrees, so the hot-hedged third slot runs;
    // the third witness is independent of both and agrees with the first on
    // exactly one address.
    let outcome = selector.resolve("a.test".into(), None).await;
    assert_eq!(outcome, verified([1, 1, 1, 1], 120));
    assert_eq!(client.call_count(), 3);
    let mut providers = client.call_providers();
    providers.sort_unstable();
    assert_eq!(providers, vec![1, 2, 3]);
}

#[tokio::test]
async fn same_provider_aliases_are_not_independent() {
    // Same provider across TRANSPORT ALIASES (one DoT, one DoH): the two
    // descriptors have distinct endpoint keys and distinct operators, yet
    // independence also requires distinct PROVIDERS, so no independent pair
    // can ever be planned — regardless of how the endpoint key collapses.
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), doh_endpoint(1, 2)],
        vec![(1, answer([5, 5, 5, 5], 60))],
    );
    let outcome = selector.resolve("a.test".into(), None).await;
    assert_eq!(outcome, Outcome::NoQuorum);
    assert_eq!(client.call_count(), 0);
}

#[tokio::test]
async fn same_operator_is_not_independent() {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 1)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    let outcome = selector.resolve("a.test".into(), None).await;
    assert_eq!(outcome, Outcome::NoQuorum);
    // A shared operator can never form the independent pair, so nothing is
    // planned and no attempt runs at all.
    assert_eq!(client.call_count(), 0);
}

#[tokio::test]
async fn all_failures_stop_at_the_bounded_attempt_count() {
    let (selector, client, clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2), endpoint(3, 3)],
        vec![
            (1, Script::Fail(WireError::Connect)),
            (2, Script::Fail(WireError::Connect)),
            (3, Script::Fail(WireError::Connect)),
        ],
    );
    let outcome = selector.resolve("a.test".into(), None).await;
    assert_eq!(outcome, Outcome::NoQuorum);
    // With no witness left, quorum is impossible and the third slot stays
    // closed: exactly the planned independent pair attempted, never more
    // than the three-attempt bound.
    assert_eq!(client.call_count(), 2);
    assert_eq!(clock.now_ms(), 0);
}

#[tokio::test]
async fn one_witness_and_no_compatible_third_yields_no_quorum_without_address() {
    // Endpoints 1 and 3 share operator 1: whichever of them succeeds is the
    // only witness, and the other same-operator endpoint can never be an
    // independent third witness, so quorum is impossible and no address is
    // ever verified — the third slot is not spent.
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2), endpoint(3, 1)],
        vec![
            (1, answer([5, 5, 5, 5], 60)),
            (2, Script::Fail(WireError::Connect)),
            (3, answer([5, 5, 5, 5], 60)),
        ],
    );
    let outcome = selector.resolve("a.test".into(), None).await;
    assert_eq!(outcome, Outcome::NoQuorum);
    assert!(!matches!(outcome, Outcome::Verified(_)));
    // Only the planned independent pair ran; no third attempt happened.
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn plan_finds_an_independent_pair_past_an_unpairable_leader() {
    // The leader (provider 1, operator 1) shares its provider with endpoint
    // B (provider 1, operator 2) and its operator with endpoint C (provider
    // 2, operator 1), so it has NO independent partner and must never be
    // attempted. The rotation is deterministic: rotation 0 over the three
    // cold endpoints yields offset 2 (SEED*M mod 2^64 = 0x57E8_358F_1E4F_42C9,
    // >> 33 = 737,417,927, % 3 = 2), so with the leader placed last in the
    // catalog the ranked order is leader, B, C. The scan must cross the
    // unpairable leader and plan the independent pair (B, C), which agrees
    // on their one common address.
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 2), endpoint(2, 1), endpoint(1, 1)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    let outcome = selector.resolve("a.test".into(), None).await;
    // Only the common address of the planned independent pair is returned.
    assert_eq!(outcome, verified([5, 5, 5, 5], 60));
    // Exactly the (B, C) pair ran, identified by provider AND operator: the
    // leader (provider 1, operator 1) was never invoked, only B
    // (provider 1, operator 2) and C (provider 2, operator 1).
    assert_eq!(client.call_count(), 2);
    let mut pairs = client.call_pairs();
    pairs.sort_unstable();
    assert_eq!(pairs, vec![(1, 2), (2, 1)]);
}

#[tokio::test]
async fn constructor_rejects_a_catalog_over_the_maximum_without_traffic() {
    // One endpoint beyond health::MAX_ENDPOINTS is fail-closed: the selector
    // is built but marked invalid and pre-closed, so a resolve reports
    // NoEligibleOperators with zero attempts.
    let count = MAX_ENDPOINTS + 1;
    let endpoints: Vec<EndpointDesc> = (1..=count as u64).map(|p| endpoint(p, p)).collect();
    let scripts: Vec<(u64, Script)> = (1..=count as u64)
        .map(|p| (p, answer([5, 5, 5, 5], 60)))
        .collect();
    let (selector, client, _clock) = make_selector(endpoints, scripts);
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::NoEligibleOperators
    );
    assert_eq!(client.call_count(), 0);
    assert_eq!(
        selector.resolve("b.test".into(), None).await,
        Outcome::NoEligibleOperators
    );
    assert_eq!(client.call_count(), 0);
}

#[tokio::test]
async fn invalid_names_are_rejected_before_any_registration() {
    // Canonical validation happens BEFORE registration, cache, health, or
    // traffic: every malformed name yields InvalidName with zero attempts,
    // and the selector still works normally afterwards.
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    for name in ["", ".", "a..b", "a.b..", "bad/name", "é.test"] {
        assert_eq!(
            selector.resolve(name.to_owned(), None).await,
            Outcome::InvalidName,
            "name {name:?} must be rejected"
        );
    }
    assert_eq!(client.call_count(), 0);
    // No health charge either: the valid resolve still plans the full pair.
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        verified([5, 5, 5, 5], 60)
    );
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn identity_failure_is_permanently_ineligible() {
    let (selector, client, clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![
            (1, Script::Fail(WireError::Identity)),
            (2, answer([5, 5, 5, 5], 60)),
        ],
    );
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(client.call_count(), 2);
    // The violating endpoint never becomes eligible again in this process:
    // even far past any backoff cooldown horizon the identity BAN (not a
    // cooldown) persists, so the retry attempts nothing and the surviving
    // endpoint still cannot pair alone. The ban-survives-clear property
    // itself is covered by the health unit tests.
    clock.advance(960_000);
    assert_eq!(
        selector.resolve("b.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(client.call_count(), 2);
}

#[tokio::test]
async fn rate_limit_cools_operator_across_roles() {
    let limit = || Script::Fail(WireError::RateLimited);
    let (selector, client, _clock) = make_selector(
        vec![
            endpoint(1, 1),
            endpoint(2, 2),
            endpoint(3, 2),
            endpoint(4, 2),
        ],
        vec![(1, limit()), (2, limit()), (3, limit()), (4, limit())],
    );
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    // Only the planned pair ran: one operator-1 endpoint, one operator-2.
    let providers = client.call_providers();
    assert_eq!(providers.len(), 2);
    assert!(providers.contains(&1));
    let mut distinct = providers.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), 2);
    // The whole operator is cooled, so the clone (another role) sees nothing.
    let clone = selector.clone();
    assert_eq!(
        clone.resolve("b.test".into(), None).await,
        Outcome::NoEligibleOperators
    );
    assert_eq!(client.call_count(), 2);
}
