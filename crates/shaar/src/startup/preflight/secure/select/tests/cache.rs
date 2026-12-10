//! Cache and generation scenarios: TTL expiry, zero-TTL non-reuse, the
//! generation bump resetting cache and health, and stale-publication blocking.

use super::*;

#[tokio::test]
async fn cache_ttl_zero_is_never_reused() {
    bounded(async {
        let (selector, client, _clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer([5, 5, 5, 5], 0)), (2, answer([5, 5, 5, 5], 60))],
        );
        // Failing scenario: endpoint 1 answers with TTL 0, endpoint 2 with 60.
        // `engine/work.rs::agree` rejects any agreement with <1000ms remaining,
        // including a zero-TTL answer, so no quorum is reached and nothing is
        // cached.
        let outcome = selector.resolve("a.test".into(), None).await;
        assert!(matches!(outcome, Outcome::NoQuorum));
        assert_eq!(client.call_count(), 2);
        // Zero TTL on the agreeing pair means no reuse: the same pair fails
        // quorum again, with exactly two fresh attempts per resolve.
        let again = selector.resolve("a.test".into(), None).await;
        assert!(matches!(again, Outcome::NoQuorum));
        assert_eq!(client.call_count(), 4);
    })
    .await;
}

#[tokio::test]
async fn cache_expires_and_generation_reset_clears() {
    bounded(async {
        let (selector, client, clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
        );
        assert!(matches!(
            selector.resolve("a.test".into(), None).await,
            Outcome::Verified(_)
        ));
        assert_eq!(client.call_count(), 2);
        // Expiry: past the agreed TTL the answer is re-verified.
        clock.advance(60_000);
        assert!(matches!(
            selector.resolve("a.test".into(), None).await,
            Outcome::Verified(_)
        ));
        assert_eq!(client.call_count(), 4);
        // Generation bump: a fresh positive is dropped with the whole cache.
        assert!(matches!(
            selector.resolve("b.test".into(), None).await,
            Outcome::Verified(_)
        ));
        assert_eq!(client.call_count(), 6);
        selector.reset_generation();
        assert!(matches!(
            selector.resolve("b.test".into(), None).await,
            Outcome::Verified(_)
        ));
        assert_eq!(client.call_count(), 8);
    })
    .await;
}

#[tokio::test]
async fn generation_reset_blocks_stale_publication_and_repopulation() {
    bounded(async {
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
        // The bump lands while the prior-generation pair is still in flight.
        selector.reset_generation();
        client.release_all();
        // The stale agreement publishes nothing: the resolve reports Closed.
        assert_eq!(leader.await.expect("leader join"), Outcome::Closed);
        // Neither cache nor health was repopulated: a fresh resolve re-runs the
        // pair instead of hitting a stale cached positive.
        let outcome = selector.resolve("a.test".into(), None).await;
        assert_eq!(outcome, verified([5, 5, 5, 5], 60));
        assert_eq!(client.call_count(), 4);
    })
    .await;
}

#[tokio::test]
async fn generation_reset_keeps_per_name_cap_across_bump() {
    bounded(async {
        let (selector, client, _clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2)],
            vec![(1, answer([5, 5, 5, 5], 60)), (2, answer([5, 5, 5, 5], 60))],
        );
        client.arm();
        let old = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        until_calls(&client, 2).await;
        // The bump clears the flight map, so the next same-name resolve must not
        // coalesce onto the parked prior-generation flight as a waiter — it
        // becomes a fresh leader. Its per-name semaphore, though, survives the
        // bump: the un-cancelled old pair still holds both `MAX_NAME_ATTEMPTS`
        // slots, so the fresh pair must wait for those slots instead of running
        // a second pair for the same name concurrently.
        selector.reset_generation();
        let fresh = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        // The fresh leader reaches its permit wait: no new calls yet — releasing
        // the old pair first is required, since waiting for fresh pair calls
        // before releasing would deadlock under the correct per-name cap.
        settle().await;
        assert_eq!(client.call_count(), 2);
        client.release_all();
        // The old flight's agreement is stale-generation and publishes `Closed`;
        // only then do its slots free and the fresh pair run — two further calls.
        assert_eq!(old.await.expect("old leader join"), Outcome::Closed);
        assert_eq!(
            fresh.await.expect("fresh leader join"),
            verified([5, 5, 5, 5], 60)
        );
        // Exactly four total calls: the old-generation pair plus the fresh pair,
        // never more than two active attempts for one name at any moment.
        assert_eq!(client.call_count(), 4);
    })
    .await;
}

#[tokio::test]
async fn generation_reset_blocks_the_third_attempt_of_a_stale_resolve() {
    bounded(async {
        let (selector, client, _clock) = make_selector(
            vec![endpoint(1, 1), endpoint(2, 2), endpoint(3, 3)],
            vec![
                (
                    1,
                    multi_answer(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9), 120),
                ),
                // Source-derived deterministic ranking: with SEED
                // (0x000A_11CE_5EED), rotation 0, and an all-tied lead group of
                // three, `rotate_offset` = ((seed ^ 0) * 6364136223846793005 mod
                // 2^64) >> 33, mod 3 = 2, so the snapshot order is [3, 1, 2] and
                // `build_plan` pairs providers 3 and 1. The scripts make that
                // pair DISAGREE (3 vs the multi-answer of 1), so WITHOUT a reset
                // the hot hedge would pick provider 2 — independent of witness 1
                // and agreeing with it (1.1.1.1) — as a third call. With the
                // reset, the hedge is rejected and only two calls are made.
                (2, answer([1, 1, 1, 1], 120)),
                (3, answer([8, 8, 8, 8], 120)),
            ],
        );
        client.arm();
        let old = tokio::spawn({
            let selector = selector.clone();
            async move { selector.resolve("a.test".into(), None).await }
        });
        until_calls(&client, 2).await;
        // Pin the derived ranking: the parked pair really is providers 3 and 1,
        // the disagreeing pair, so a hedge WOULD have been required without the
        // bump.
        assert_eq!(client.call_providers(), vec![3, 1]);
        // The bump lands while the disagreeing prior-generation pair is parked:
        // when it releases, the stale resolve reaches the third slot, which must
        // reject post-bump traffic instead of issuing another attempt.
        selector.reset_generation();
        client.release_all();
        assert_eq!(old.await.expect("old leader join"), Outcome::Closed);
        assert_eq!(client.call_count(), 2);
    })
    .await;
}
