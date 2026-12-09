//! Quorum scenarios: witness independence, agreement, third-witness gating,
//! permanent identity ineligibility, and operator-wide rate-limit cooling.

use super::*;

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
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2), endpoint(3, 3)],
        vec![
            (
                1,
                multi_answer(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9), 120),
            ),
            (2, answer([8, 8, 8, 8], 120)),
            (3, answer([1, 1, 1, 1], 120)),
        ],
    );
    // The planned pair disagrees, so the third slot runs; the third witness
    // is independent of both and agrees with the first on one address.
    let outcome = selector.resolve("a.test".into(), None).await;
    assert_eq!(outcome, verified([1, 1, 1, 1], 120));
    assert_eq!(client.call_count(), 3);
}

#[tokio::test]
async fn same_provider_aliases_are_not_independent() {
    // Same provider, different operators: the endpoint key collides, so no
    // independent pair can even be planned.
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(1, 2)],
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
    // The health-ordered leader (provider 1, operator 1) shares its provider
    // with endpoint 2 and its operator with endpoint 3, and both identities
    // with endpoint 4 — no independent partner for it. Endpoints 2 and 3 are
    // nevertheless independent by both identities, so the plan must cross the
    // whole list, not give up after failing to pair the leader: the earliest
    // independent pair (2, 3) is attempted and must agree on their one
    // common address.
    let (selector, client, _clock) = make_selector(
        vec![
            endpoint(1, 1),
            endpoint(1, 2),
            endpoint(2, 1),
            endpoint(2, 2),
        ],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    let outcome = selector.resolve("a.test".into(), None).await;
    // Only the common address of the planned independent pair is returned.
    assert_eq!(outcome, verified([5, 5, 5, 5], 60));
    // Exactly one independent pair ran: providers 1 and 2, never more.
    assert_eq!(client.call_count(), 2);
    let mut providers = client.call_providers();
    providers.sort_unstable();
    providers.dedup();
    assert_eq!(providers, vec![1, 2]);
}

#[tokio::test]
async fn identity_failure_is_permanently_ineligible() {
    let (selector, client, _clock) = make_selector(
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
    // The violating endpoint never becomes eligible again in this process.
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
