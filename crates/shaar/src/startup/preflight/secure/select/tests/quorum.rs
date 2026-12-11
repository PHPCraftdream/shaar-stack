//! Quorum scenarios: witness independence, agreement, third-witness gating,
//! permanent identity ineligibility, and operator-wide rate-limit cooling.

use super::*;

/// One DoH endpoint with distinct provider, operator, address, and name.
fn doh_endpoint(provider: u64, operator: u64) -> EndpointDesc {
    EndpointDesc {
        provider: ProviderId(provider),
        operator: OperatorId(operator),
        tls_name: format!("p{provider}.test"),
        ip: Ipv4Addr::new(10, (provider >> 8) as u8, provider as u8, 0),
        port: 443,
        kind: EndpointKind::Doh {
            path: "/dns-query".into(),
        },
        region: None,
    }
}

fn named_endpoint(provider: u64, operator: u64, tls_name: &str, ip: [u8; 4]) -> EndpointDesc {
    let mut endpoint = endpoint(provider, operator);
    endpoint.tls_name = tls_name.to_owned();
    endpoint.ip = Ipv4Addr::from(ip);
    endpoint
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
async fn same_domain_and_subnet_transport_aliases_are_not_independent() {
    // Transport aliases have distinct endpoint keys, but identical DNS and
    // IPv4 network keys cannot form an independent pair.
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), doh_endpoint(1, 2)],
        vec![(1, answer([5, 5, 5, 5], 60))],
    );
    let outcome = selector.resolve("a.test".into(), None).await;
    assert_eq!(outcome, Outcome::NoQuorum);
    assert_eq!(client.call_count(), 0);
}

#[tokio::test]
async fn different_names_in_the_same_ipv4_subnet_are_not_independent() {
    let first = named_endpoint(1, 1, "one.alpha.example", [10, 2, 0, 1]);
    let second = named_endpoint(2, 2, "two.beta.example", [10, 2, 0, 254]);
    assert_ne!(
        first.independence_key().registrable_name,
        second.independence_key().registrable_name
    );
    assert_eq!(
        first.independence_key().ipv4_network,
        second.independence_key().ipv4_network
    );
    let (selector, client, _clock) = make_selector(
        vec![first, second],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(client.call_count(), 0);
}

#[tokio::test]
async fn distinct_names_and_ipv4_subnets_reach_quorum() {
    let first = named_endpoint(1, 1, "one.alpha.example", [10, 2, 0, 1]);
    let second = named_endpoint(2, 2, "two.beta.example", [10, 2, 1, 1]);
    assert_ne!(
        first.independence_key().registrable_name,
        second.independence_key().registrable_name
    );
    assert_ne!(
        first.independence_key().ipv4_network,
        second.independence_key().ipv4_network
    );
    let (selector, client, _clock) = make_selector(
        vec![first, second],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        verified([5, 5, 5, 5], 60)
    );
    assert_eq!(client.call_count(), 2);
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
async fn same_registrable_domain_different_ipv4_subnets_are_not_independent() {
    let first = named_endpoint(1, 1, "dns.example.org", [10, 3, 0, 1]);
    let second = named_endpoint(2, 2, "doh.example.org", [10, 3, 1, 1]);
    assert_eq!(
        first.independence_key().registrable_name,
        second.independence_key().registrable_name
    );
    assert_ne!(
        first.independence_key().ipv4_network,
        second.independence_key().ipv4_network
    );
    let (selector, client, _clock) = make_selector(
        vec![first, second],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(client.call_count(), 0);
}

#[tokio::test]
async fn registrable_name_heuristic_refuses_ambiguous_suffixes() {
    // One registrable domain under a two-letter country suffix: never independent.
    let (same, same_client, _clock) = make_selector(
        vec![
            named_endpoint(1, 1, "a.abc.de", [10, 0, 0, 1]),
            named_endpoint(2, 2, "b.abc.de", [10, 0, 1, 1]),
        ],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    assert_eq!(same.resolve("a.test".into(), None).await, Outcome::NoQuorum);
    assert_eq!(same_client.call_count(), 0);

    // A two-label public suffix makes unrelated names share `co.uk`: the pair is refused
    // (a conservative false negative; no suffix list is kept).
    let (ambiguous, ambiguous_client, _clock) = make_selector(
        vec![
            named_endpoint(3, 3, "a.one.co.uk", [10, 0, 2, 1]),
            named_endpoint(4, 4, "b.two.co.uk", [10, 0, 3, 1]),
        ],
        vec![(3, answer([5, 5, 5, 5], 60)), (4, answer([5, 5, 5, 5], 60))],
    );
    assert_eq!(
        ambiguous.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(ambiguous_client.call_count(), 0);

    // A digit label gets no special treatment: both names reduce to `12.uk`.
    let (digits, digits_client, _clock) = make_selector(
        vec![
            named_endpoint(5, 5, "a.one.12.uk", [10, 0, 4, 1]),
            named_endpoint(6, 6, "b.two.12.uk", [10, 0, 5, 1]),
        ],
        vec![(5, answer([5, 5, 5, 5], 60)), (6, answer([5, 5, 5, 5], 60))],
    );
    assert_eq!(
        digits.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(digits_client.call_count(), 0);
}

#[tokio::test]
async fn registrable_name_heuristic_normalizes_case_and_one_trailing_dot() {
    let first = named_endpoint(1, 1, "DNS.Example.ORG.", [10, 0, 0, 1]);
    let second = named_endpoint(2, 2, "doh.example.org", [10, 0, 1, 1]);
    assert_eq!(
        first.independence_key().registrable_name,
        second.independence_key().registrable_name
    );
    let (selector, client, _clock) = make_selector(
        vec![first, second],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(client.call_count(), 0);
}

#[tokio::test]
async fn independence_ignores_equal_and_different_ids() {
    let first = named_endpoint(7, 7, "dns.alpha.example", [198, 51, 100, 1]);
    let mut alias = doh_endpoint(7, 7);
    alias.tls_name = "doh.beta.example".into();
    alias.ip = Ipv4Addr::new(203, 0, 113, 1);
    let (selector, client, _clock) =
        make_selector(vec![first, alias], vec![(7, answer([5, 5, 5, 5], 60))]);
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        verified([5, 5, 5, 5], 60)
    );
    assert_eq!(client.call_count(), 2);

    let (selector, client, _clock) = make_selector(
        vec![
            named_endpoint(8, 8, "dns.shared.example", [192, 0, 2, 1]),
            named_endpoint(9, 9, "doh.shared.example", [198, 51, 100, 1]),
        ],
        vec![(8, answer([5, 5, 5, 5], 60)), (9, answer([5, 5, 5, 5], 60))],
    );
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    assert_eq!(client.call_count(), 0);
}

#[tokio::test]
async fn one_witness_and_no_compatible_third_yields_no_quorum_without_address() {
    // The planned pair is provider 3 then 1. Provider 3 fails while provider
    // 1 succeeds; provider 2 shares provider 1's registrable name, so it
    // cannot be a third independent witness despite different IDs.
    let mut same_domain = endpoint(2, 2);
    same_domain.tls_name = "shared.alpha.example".to_owned();
    same_domain.ip = Ipv4Addr::new(10, 0, 1, 1);
    let mut first = endpoint(1, 1);
    first.tls_name = "shared.alpha.example".to_owned();
    first.ip = Ipv4Addr::new(10, 0, 0, 1);
    let mut third = endpoint(3, 3);
    third.ip = Ipv4Addr::new(10, 0, 3, 1);
    let (selector, client, _clock) = make_selector(
        vec![first, same_domain, third],
        vec![
            (1, answer([5, 5, 5, 5], 60)),
            // Provider 2 would agree with provider 1, so a wrongly admitted third would verify.
            (2, answer([5, 5, 5, 5], 60)),
            (3, Script::Fail(WireError::Connect)),
        ],
    );
    let outcome = selector.resolve("a.test".into(), None).await;
    assert_eq!(outcome, Outcome::NoQuorum);
    assert!(!matches!(outcome, Outcome::Verified(_)));
    // Only the planned independent pair (providers 3 and 1) ran; no third attempt happened.
    let mut providers = client.call_providers();
    providers.sort_unstable();
    assert_eq!(providers, vec![1, 3]);
}

#[tokio::test]
async fn a_third_witness_cannot_verify_by_agreeing_with_a_non_independent_witness() {
    // Providers 1 and 2 are independent and disagree. Provider 3 shares provider 2's registrable
    // name, so it is eligible as a third witness through provider 1, yet it agrees only with
    // provider 2: that agreement must not make a quorum.
    let a = named_endpoint(1, 1, "a.alpha.example", [10, 0, 0, 1]);
    let b = named_endpoint(2, 2, "b.beta.example", [10, 0, 1, 1]);
    let c = named_endpoint(3, 3, "c.beta.example", [10, 0, 2, 1]);
    let (selector, client, _clock) = make_selector(
        vec![b, c, a],
        vec![
            (1, answer([1, 1, 1, 1], 60)),
            (2, answer([5, 5, 5, 5], 60)),
            (3, answer([5, 5, 5, 5], 60)),
        ],
    );
    assert_eq!(
        selector.resolve("a.test".into(), None).await,
        Outcome::NoQuorum
    );
    let mut providers = client.call_providers();
    providers.sort_unstable();
    assert_eq!(providers, vec![1, 2, 3], "the third witness was attempted");
}

#[tokio::test]
async fn plan_finds_an_independent_pair_past_an_unpairable_leader() {
    // The leader's domain matches B and its /24 matches C. B and C differ
    // in both, so the scan must skip the leader and plan the useful pair.
    let mut leader = endpoint(3, 1);
    leader.tls_name = "shared.alpha.example".to_owned();
    leader.ip = Ipv4Addr::new(10, 0, 0, 1);
    let mut b = endpoint(1, 2);
    b.tls_name = "shared.alpha.example".to_owned();
    b.ip = Ipv4Addr::new(10, 0, 1, 1);
    let mut c = endpoint(2, 1);
    c.tls_name = "independent.beta.example".to_owned();
    c.ip = Ipv4Addr::new(10, 0, 0, 2);
    let (selector, client, _clock) = make_selector(
        vec![b, c, leader],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    let outcome = selector.resolve("a.test".into(), None).await;
    // Only the common address of the planned independent pair is returned.
    assert_eq!(outcome, verified([5, 5, 5, 5], 60));
    // Exactly the (B, C) pair ran, identified by provider AND operator: the
    // unpairable leader was never invoked; B (provider 1, operator 2) and C
    // (provider 2, operator 1) were.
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
    let mut second = endpoint(2, 2);
    let mut third = endpoint(3, 2);
    let mut fourth = endpoint(4, 2);
    second.tls_name = "shared.provider.example".to_owned();
    third.tls_name = "shared.provider.example".to_owned();
    fourth.tls_name = "shared.provider.example".to_owned();
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), second, third, fourth],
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
