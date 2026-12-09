//! Rotation and redaction scenarios: deterministic shortlist rotation over
//! recency ranks, and redacted outcome display.

use super::*;

#[tokio::test]
async fn rotation_is_deterministic_over_the_maximum_descriptor_set() {
    async fn run() -> Vec<Vec<u64>> {
        let endpoints: Vec<EndpointDesc> = (1..=6u64).map(|p| endpoint(p, p)).collect();
        let scripts: Vec<(u64, Script)> =
            (1..=6u64).map(|p| (p, answer([5, 5, 5, 5], 60))).collect();
        let (selector, client, _clock) = make_selector(endpoints, scripts);
        let mut sequences = Vec::new();
        for name in ["a.test", "b.test", "c.test"] {
            let outcome = selector.resolve(name.to_owned(), None).await;
            assert!(matches!(outcome, Outcome::Verified(_)));
            sequences.push(client.call_providers());
        }
        sequences
    }
    let first = run().await;
    assert_eq!(first, run().await);
    // Within each resolve the witnesses are never the same endpoint.
    let mut offset = 0;
    for sequence in &first {
        assert!(sequence[offset..].len() >= 2);
        let mut fresh = sequence[offset..].to_vec();
        fresh.sort_unstable();
        fresh.dedup();
        assert_eq!(fresh.len(), sequence[offset..].len());
        offset = sequence.len();
    }
}

#[tokio::test]
async fn recent_success_is_preferred_and_equal_rank_candidates_rotate() {
    let endpoints: Vec<EndpointDesc> = (1..=4u64).map(|p| endpoint(p, p)).collect();
    let scripts: Vec<(u64, Script)> = (1..=4u64).map(|p| (p, answer([5, 5, 5, 5], 60))).collect();
    let build = || make_selector(endpoints.clone(), scripts.clone());
    let (selector, client, clock) = build();
    // Warm exactly two endpoints through one successful resolve; both share
    // one success timestamp, so they form one equal-recency top group.
    assert!(matches!(
        selector.resolve("warm.test".into(), None).await,
        Outcome::Verified(_)
    ));
    let warm = client.call_providers();
    assert_eq!(warm.len(), 2);
    let mut sequences = Vec::new();
    let mut before = client.call_count();
    for name in ["a.test", "b.test", "c.test", "d.test"] {
        clock.advance(1_000);
        assert!(matches!(
            selector.resolve(name.into(), None).await,
            Outcome::Verified(_)
        ));
        let after = client.call_count();
        sequences.push(client.call_providers()[before..after].to_vec());
        before = after;
    }
    // Counterfactual to rotating the whole shortlist: a cold endpoint is
    // never planned ahead of a recently successful one.
    for pair in &sequences {
        assert_eq!(pair.len(), 2);
        assert!(
            pair.iter().all(|p| warm.contains(p)),
            "cold endpoint planned ahead of warm {warm:?}: {pair:?}"
        );
    }
    // Equal-rank candidates rotate deterministically: the leading warm
    // endpoint is not frozen across resolves.
    let firsts: Vec<u64> = sequences.iter().map(|p| p[0]).collect();
    let mut distinct = firsts.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert!(distinct.len() > 1, "equal-rank group never rotated: {firsts:?}");
    // The whole sequence is reproducible on a fresh identical selector.
    let (selector2, client2, clock2) = build();
    assert!(matches!(
        selector2.resolve("warm.test".into(), None).await,
        Outcome::Verified(_)
    ));
    let mut replay = Vec::new();
    let mut before = client2.call_count();
    for name in ["a.test", "b.test", "c.test", "d.test"] {
        clock2.advance(1_000);
        assert!(matches!(
            selector2.resolve(name.into(), None).await,
            Outcome::Verified(_)
        ));
        let after = client2.call_count();
        replay.push(client2.call_providers()[before..after].to_vec());
        before = after;
    }
    assert_eq!(sequences, replay);
}

#[tokio::test]
async fn cold_shortlist_without_any_success_rotates_across_resolves() {
    // No endpoint ever succeeds, so every candidate shares the cold `None`
    // rank; the leading equal-rank group must still rotate instead of always
    // planning the catalog in input order.
    async fn run() -> Vec<u64> {
        let fail = || Script::Fail(WireError::Connect);
        let endpoints: Vec<EndpointDesc> = (1..=4u64).map(|p| endpoint(p, p)).collect();
        let scripts: Vec<(u64, Script)> = (1..=4u64).map(|p| (p, fail())).collect();
        let (selector, client, clock) = make_selector(endpoints, scripts);
        let mut firsts = Vec::new();
        let mut before = 0;
        for name in ["a.test", "b.test", "c.test"] {
            // Clear the backoff cooldowns, capped at MAX_BACKOFF_MS, without
            // ever recording a success: the shortlist stays all-`None`.
            clock.advance(960_000);
            assert_eq!(
                selector.resolve(name.into(), None).await,
                Outcome::NoQuorum
            );
            let after = client.call_count();
            let called = client.call_providers()[before..after].to_vec();
            assert_eq!(called.len(), 2, "planned pair per resolve: {called:?}");
            firsts.push(called[0]);
            before = after;
        }
        firsts
    }
    let firsts = run().await;
    let mut distinct = firsts.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert!(distinct.len() > 1, "cold shortlist never rotated: {firsts:?}");
    // Fixed-seed determinism: a fresh identical selector replays the order.
    assert_eq!(firsts, run().await);
}

#[tokio::test]
async fn outcome_debug_and_display_are_redacted() {
    let (selector, _client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
    );
    let outcome = selector.resolve("peer.example.test".into(), None).await;
    let text = format!("{outcome:?} {outcome}");
    let leaked = text.contains("example.test") || text.contains("5.5.5.5") || text.contains("peer");
    assert!(!leaked);
    assert_eq!(outcome, verified([5, 5, 5, 5], 60));
}
