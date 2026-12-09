    use super::*;
    use super::super::descriptor::ProviderId;

    fn key(provider: u64) -> EndpointKey {
        EndpointKey {
            provider: ProviderId(provider),
            is_dot: true,
        }
    }

    #[test]
    fn identity_ban_survives_clear_and_success_cannot_heal_it() {
        let health = Health::new(7);
        let mut health = health.inner.lock().expect("health");
        health.record_failure(key(1), OperatorId(1), 10, WireError::Identity);
        health.record_failure(key(2), OperatorId(2), 10, WireError::Oversize);
        health.clear();
        health.record_success(key(1), 20);
        health.record_success(key(2), 20);
        health.record_failure(key(1), OperatorId(1), 30, WireError::RateLimited);
        health.record_failure(key(2), OperatorId(2), 30, WireError::RateLimited);
        assert_eq!(
            health.availability(key(1), OperatorId(1), 100),
            Availability::Blocked,
        );
        assert_eq!(
            health.availability(key(2), OperatorId(2), 100),
            Availability::Blocked,
        );
        assert_eq!(health.bans, vec![key(1), key(2)]);
    }

    #[test]
    fn capacity_preserves_cooldowns_and_probe_while_unknown_is_blocked() {
        let health = Health::new(7);
        let mut health = health.inner.lock().expect("health");
        for provider in 0..MAX_RECORDS as u64 {
            health.record_failure(key(provider), OperatorId(provider), 0, WireError::Protocol);
        }
        let probe_key = key(0);
        let probe_time = 100_000;
        for provider in 1..MAX_RECORDS as u64 {
            health.record_failure(
                key(provider),
                OperatorId(provider),
                probe_time,
                WireError::Protocol,
            );
        }
        assert_eq!(
            health.availability(probe_key, OperatorId(0), probe_time),
            Availability::ProbeReady,
        );
        let token = health.begin_probe(probe_key).unwrap();
        let cooldown_key = key(1);
        health.record_failure(cooldown_key, OperatorId(1), probe_time, WireError::Protocol);
        assert!(matches!(
            health.availability(cooldown_key, OperatorId(1), probe_time),
            Availability::CooldownUntil(_)
        ));
        let until = match &health.records[1].1.state {
            State::Cooldown { until_ms, .. } => *until_ms,
            State::Healthy => unreachable!(),
        };
        let probe_until = match &health.records[0].1.state {
            State::Cooldown { until_ms, .. } => *until_ms,
            State::Healthy => unreachable!(),
        };
        health.record_success(key(99), probe_time);
        assert_eq!(health.records.len(), MAX_RECORDS);
        assert!(health.records_saturated);
        assert_eq!(health.records[0].1.reservation, Some(token));
        assert_eq!(
            health.availability(probe_key, OperatorId(0), probe_time),
            Availability::Blocked,
        );
        assert!(health.records[1].1.state_matches_cooldown(until));
        assert!(health.records[0].1.state_matches_cooldown(probe_until));
        assert_eq!(
            health.availability(key(99), OperatorId(99), probe_time),
            Availability::Blocked,
        );
        health.record_failure(cooldown_key, OperatorId(1), probe_time, WireError::RateLimited);
        health.clear();
        assert!(health.records.is_empty());
        assert!(!health.records_saturated);
        assert!(health.operator_cooldown.is_empty());
        assert!(health.overflow_operator_until.is_none());
    }

    #[test]
    fn overflow_embargo_blocks_untracked_operators_but_preserves_tracked_limits() {
        let health = Health::new(7);
        let mut health = health.inner.lock().expect("health");
        for operator in 0..MAX_OPERATOR_COOLDOWNS as u64 {
            health.set_operator_cooldown(OperatorId(operator), 10_000, 0);
        }
        health.set_operator_cooldown(
            OperatorId(MAX_OPERATOR_COOLDOWNS as u64),
            20_000,
            0,
        );

        assert_eq!(health.operator_cooldown.len(), MAX_OPERATOR_COOLDOWNS);
        assert_eq!(
            health.availability(key(99), OperatorId(999), 1),
            Availability::OperatorCooldownUntil(20_000),
        );
        assert_eq!(
            health.availability(key(99), OperatorId(0), 1),
            Availability::OperatorCooldownUntil(10_000),
        );
    }

    #[test]
    fn operator_overflow_fails_closed_without_evicting_active_limits() {
        let health = Health::new(7);
        let mut health = health.inner.lock().expect("health");
        for operator in 0..MAX_OPERATOR_COOLDOWNS as u64 {
            health.record_failure(
                key(operator),
                OperatorId(operator),
                1_000,
                WireError::RateLimited,
            );
        }
        let overflow = OperatorId(MAX_OPERATOR_COOLDOWNS as u64);
        health.record_failure(key(99), overflow, 1_000, WireError::RateLimited);
        assert_eq!(health.operator_cooldown.len(), MAX_OPERATOR_COOLDOWNS);
        assert!(health.operator_cooldown.contains_key(&OperatorId(0)));
        assert!(health.overflow_operator_until.is_some());
        assert_eq!(
            health.availability(key(0), OperatorId(0), 2_000),
            Availability::OperatorCooldownUntil(61_000),
        );
        assert_eq!(
            health.availability(key(0), overflow, 2_000),
            Availability::OperatorCooldownUntil(61_000),
        );
        assert_eq!(
            health.availability(key(0), OperatorId(999), 2_000),
            Availability::OperatorCooldownUntil(61_000),
        );

        health.record_failure(key(99), overflow, 2_000, WireError::RateLimited);
        assert_eq!(
            health.availability(key(0), overflow, 61_000),
            Availability::OperatorCooldownUntil(62_000),
        );
        assert_eq!(
            health.availability(key(0), OperatorId(999), 61_000),
            Availability::OperatorCooldownUntil(62_000),
        );
        assert_eq!(
            health.availability(key(0), OperatorId(0), 61_000),
            Availability::OperatorCooldownUntil(62_000),
        );
        assert_eq!(
            health.availability(key(0), overflow, 62_000),
            Availability::Usable,
        );
        assert_eq!(
            health.availability(key(0), OperatorId(0), 62_000),
            Availability::Usable,
        );
    }

    #[test]
    fn stale_probe_token_cannot_release_a_later_generation_reservation() {
        let health = Health::new(7);
        let mut health = health.inner.lock().expect("health");
        health.record_failure(key(1), OperatorId(1), 0, WireError::Protocol);
        assert_eq!(
            health.availability(key(1), OperatorId(1), 100_000),
            Availability::ProbeReady,
        );
        let stale = health.begin_probe(key(1)).unwrap();
        health.clear();
        health.record_failure(key(1), OperatorId(1), 0, WireError::Protocol);
        assert_eq!(
            health.availability(key(1), OperatorId(1), 100_000),
            Availability::ProbeReady,
        );
        let current = health.begin_probe(key(1)).unwrap();
        assert_ne!(stale, current);
        health.end_probe(key(1), stale);
        assert_eq!(
            health.availability(key(1), OperatorId(1), 100_000),
            Availability::Blocked,
        );
        health.end_probe(key(1), current);
        assert_eq!(
            health.availability(key(1), OperatorId(1), 100_000),
            Availability::ProbeReady,
        );
    }

    #[test]
    fn ban_capacity_fails_closed_without_evicting_known_bans() {
        let health = Health::new(7);
        let mut health = health.inner.lock().expect("health");
        for provider in 0..MAX_ENDPOINTS as u64 {
            health.record_failure(
                key(provider),
                OperatorId(provider),
                0,
                WireError::Identity,
            );
        }
        assert_eq!(health.bans.len(), MAX_ENDPOINTS);
        assert!(health.bans_saturated);
        health.clear();
        assert_eq!(health.bans.len(), MAX_ENDPOINTS);
        assert!(health.bans_saturated);
        assert_eq!(
            health.availability(key(0), OperatorId(0), 0),
            Availability::Blocked,
        );
        assert_eq!(
            health.availability(key(MAX_ENDPOINTS as u64), OperatorId(999), 0),
            Availability::Blocked,
        );
    }

    #[test]
    fn cooldown_expiry_and_failure_counters_saturate() {
        let health = Health::new(7);
        let mut health = health.inner.lock().expect("health");
        health.record_failure(key(1), OperatorId(1), u64::MAX - 1, WireError::Protocol);
        assert_eq!(
            health.availability(key(1), OperatorId(1), u64::MAX - 1),
            Availability::CooldownUntil(u64::MAX),
        );
        health.records[0].1.state = State::Cooldown {
            until_ms: u64::MAX,
            failures: u32::MAX,
        };
        health.record_failure(key(1), OperatorId(1), u64::MAX, WireError::Protocol);
        assert!(matches!(
            &health.records[0].1.state,
            State::Cooldown { until_ms, failures }
                if *until_ms == u64::MAX && *failures == u32::MAX
        ));
        health.next_reservation = u64::MAX;
        health.records[0].1.state = State::Cooldown { until_ms: 0, failures: 1 };
        assert!(health.begin_probe(key(1)).is_none());
        assert!(health.records[0].1.reservation.is_none());
        health.generation = u64::MAX;
        // Process-lifetime bans survive `clear`: record one identity ban
        // before clearing so the preservation is actually asserted.
        health.record_failure(key(1), OperatorId(1), 0, WireError::Identity);
        health.clear();
        assert_eq!(health.generation, u64::MAX);
        assert!(health.records.is_empty());
        assert_eq!(health.bans, vec![key(1)], "ban must survive clear");

        let rate_limited = Health::new(7);
        let mut rate_limited = rate_limited.inner.lock().expect("health");
        rate_limited.record_failure(
            key(2),
            OperatorId(2),
            u64::MAX - 1,
            WireError::RateLimited,
        );
        assert_eq!(
            rate_limited.availability(key(2), OperatorId(2), u64::MAX - 1),
            Availability::OperatorCooldownUntil(u64::MAX),
        );
        assert_eq!(
            rate_limited.availability(key(2), OperatorId(2), u64::MAX),
            Availability::OperatorCooldownUntil(u64::MAX),
        );
        rate_limited.set_operator_cooldown(OperatorId(3), u64::MAX, u64::MAX);
        assert!(rate_limited.operator_cooldown.contains_key(&OperatorId(2)));
    }

    /// At `u64::MAX` the epoch must never wrap (or stick while re-matching):
    /// `clear` closes the epoch permanently, so a pre-reset pin can never
    /// revalidate an admission, health record, or publication.
    #[test]
    fn epoch_exhaustion_at_u64_max_never_rematches_a_pinned_generation() {
        let health = Health::new(7);
        let pinned = health.generation();
        health.inner.lock().expect("health").generation = u64::MAX;
        assert_eq!(health.generation(), u64::MAX);
        assert!(health.epoch_matches(u64::MAX));
        health.clear();
        assert_eq!(health.generation(), u64::MAX, "no wrap at saturation");
        assert!(health.generation_exhausted());
        assert!(!health.epoch_matches(pinned), "pre-reset pin is dead");
        assert!(!health.epoch_matches(u64::MAX), "MAX pin is dead too");
        health.clear();
        assert!(health.generation_exhausted());
        assert!(!health.epoch_matches(u64::MAX));
    }

    /// A stale probe token pinned to the saturated epoch can never release a
    /// later record's reservation: an exhausted epoch accepts no end_probe.
    #[test]
    fn exhausted_epoch_rejects_stale_probe_token_release() {
        let health = Health::new(7);
        {
            let mut state = health.inner.lock().expect("health");
            state.generation = u64::MAX;
        }
        health.record_failure(key(1), OperatorId(1), 0, WireError::Protocol);
        let stale = health.begin_probe(key(1)).unwrap();
        health.clear();
        assert!(health.generation_exhausted());
        health.record_failure(key(1), OperatorId(1), 0, WireError::Protocol);
        health.record_failure(key(1), OperatorId(1), 100_000, WireError::Protocol);
        health.end_probe(key(1), stale);
        assert!(
            health.records[0].1.reservation.is_none(),
            "a clear already dropped the old record; end_probe must not panic"
        );
        // Reopen the epoch (exhaustion cleared): the stale token from the
        // closed epoch still cannot release a fresh reservation.
        {
            let mut state = health.inner.lock().expect("health");
            state.generation_exhausted = false;
            state.generation = 5;
        }
        let fresh = health.begin_probe(key(1)).unwrap();
        health.end_probe(key(1), stale);
        assert_eq!(health.records[0].1.reservation, Some(fresh));
        health.end_probe(key(1), fresh);
        assert_eq!(health.records[0].1.reservation, None);
    }
}
