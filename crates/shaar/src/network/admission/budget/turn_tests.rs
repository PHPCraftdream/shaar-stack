//! Observable tests of the shared-pool stride rotation under skew, the demand horizon,
//! the pool-counter bound under deterministic pseudo-random interleaving, and the checked
//! pass-advance boundary: pool shares follow the mandated per-grant stride `(2^64)/weight`
//! (ratios 1000:1:1, 10:1:1, 2:1:1), quiet demand records stop blocking exactly at the
//! 1-second horizon (age < 1 s), the pool counter never exceeds the pool for new admissions,
//! and a pass at the very top of its range fails closed
//! instead of wrapping. Rotation loops run on explicit stable `Instant`s only.

use std::time::{Duration, Instant};

use super::{Budget, BudgetError, ChargeGuard};

fn key(seed: u8) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    bytes[0] = seed;
    bytes
}

fn capped(total: u32) -> Budget {
    Budget::new(Some(total)).expect("valid capped total")
}

fn take_all(budget: &Budget, key: [u8; 32], count: u32) -> Vec<ChargeGuard> {
    (0..count)
        .map(|_| budget.try_charge(key).expect("charge within the floor"))
        .collect()
}

/// Takes one shared pool slot for `key` at the pinned instant `now`: a free pool with no
/// fresh demanders admits the first OPEN immediately; a `LimitReached` refusal records the
/// bounded demand and the retry takes the slot; any other error fails the test.
fn take_pool(budget: &Budget, key: [u8; 32], now: Instant) -> ChargeGuard {
    match budget.try_charge_at(key, now) {
        Ok((guard, _admission)) => guard,
        Err(BudgetError::LimitReached) => {
            budget
                .try_charge_at(key, now)
                .expect("the recorded demand takes the pool slot")
                .0
        }
        Err(other) => panic!("unexpected budget error: {other:?}"),
    }
}

/// Registers and activates every key with its paired weight, keeping both handles alive.
fn join(
    budget: &Budget,
    weighted: &[([u8; 32], u32)],
) -> Vec<(super::Registration, super::Activation)> {
    weighted
        .iter()
        .map(|&(k, w)| {
            let reg = budget.register(k, w).expect("register");
            let activation = reg.activate().expect("activate");
            (reg, activation)
        })
        .collect()
}

/// Sustained-skew core shared by the three skew tests: the heavy key's floor share is
/// taken and held explicitly (weights 1000:1:1 / 10:1:1 / 2:1:1 over two give it floor 1
/// and the lights floor 0), then the heavy key takes the single pool grant above it, so
/// the program total sits full at 2 while the pool is occupied and every contender
/// refusal below is a genuine pool refusal that records bounded demand under the
/// qualified-cause rule. `rounds` releases are then served one admission each, retrying
/// every contender in ascending key order so each loser's demand record stays fresh —
/// all on the one pinned `now` — and the held floor guard is returned alongside the pool
/// guard.
fn run_skew(
    budget: &Budget,
    order: &[[u8; 32]; 3],
    heavy: [u8; 32],
    rounds: u32,
    now: Instant,
) -> ([u32; 3], ChargeGuard, ChargeGuard) {
    let (floor, _admission) = budget
        .try_charge_at(heavy, now)
        .expect("the heavy key takes its floor share");
    let mut pool = take_pool(budget, heavy, now);
    for key in order {
        assert!(matches!(
            budget.try_charge_at(*key, now),
            Err(BudgetError::LimitReached)
        ));
        assert!(
            budget.test_demand_at(*key).is_some(),
            "the pool-full refusal records demand"
        );
    }
    let mut turns = [1_u32, 0, 0];
    for _ in 0..rounds {
        drop(pool);
        let mut served = None;
        // Retry EVERY contender: exactly one slot is free, so exactly one key succeeds
        // and each loser's refusal refreshes its demand under the re-saturated pool,
        // keeping the minimum-pass front complete for the next release.
        for (index, key) in order.iter().enumerate() {
            match budget.try_charge_at(*key, now) {
                Ok((guard, _admission)) => {
                    assert!(served.is_none(), "at most one admission per release");
                    served = Some((index, guard));
                }
                Err(BudgetError::LimitReached) => {}
                Err(other) => panic!("unexpected budget error: {other:?}"),
            }
        }
        let (index, guard) = served.expect("the released slot serves a contender");
        turns[index] += 1;
        pool = guard;
        for (other, key) in order.iter().enumerate() {
            if other != index {
                assert!(
                    budget.test_demand_at(*key).is_some(),
                    "every losing contender keeps a fresh demand record across the rotation"
                );
            }
        }
        assert!(budget.test_pool().0 <= 1, "the pool counter stays bounded");
        assert_eq!(
            budget.test_pool().0,
            1,
            "the released slot refills while the floor stays held"
        );
        assert_eq!(
            budget.total_charges(),
            2,
            "the released slot refills while the floor stays held"
        );
    }
    (turns, pool, floor)
}

#[test]
fn open_paths_use_expiry_index_and_keep_front_order_refresh_and_boundary() {
    let budget = capped(4);
    let (a, b, c) = (key(201), key(202), key(203));
    let _members = join(&budget, &[(a, 1), (b, 1), (c, 1)]);
    let now = Instant::now();
    budget.set_test_now(now);
    let searches = budget.front_searches();
    let mut floors = Vec::new();
    for k in [a, b, c] {
        assert!(budget.has_room(k));
        assert_eq!(budget.front_searches(), searches, "floor probe");
        let (guard, admission) = budget.try_charge_at(k, now).expect("floor");
        assert_eq!((admission.before, admission.quota), (0, 1));
        assert_eq!(budget.front_searches(), searches, "floor charge");
        floors.push(guard);
    }
    let a_pool = budget.try_charge_at(a, now).expect("free pool").0;
    assert_eq!(budget.front_searches(), searches + 1);
    let searches = budget.front_searches();
    assert!(matches!(
        budget.try_charge_at(b, now),
        Err(BudgetError::LimitReached)
    ));
    assert!(!budget.has_room(c));
    assert_eq!(budget.front_searches(), searches, "full pool");
    assert_eq!(budget.test_demand_at(b), Some(now));
    assert_eq!(budget.test_demand_at(c), Some(now));
    drop(a_pool);

    // A advanced its pass. B and C are tied at zero, so B precedes C.
    assert!(matches!(
        budget.try_charge_at(a, now),
        Err(BudgetError::LimitReached)
    ));
    let boundary = now + Duration::from_secs(1);
    let before = boundary - Duration::from_nanos(1);
    budget.set_test_now(before);
    assert!(!budget.has_room(c));
    assert_eq!(budget.test_demand_at(b), Some(now));
    assert_eq!(budget.test_demand_at(c), Some(before));
    budget.set_test_now(boundary);
    let searches = budget.front_searches();
    assert!(budget.has_room(c));
    assert_eq!(budget.front_searches(), searches + 1);
    assert_eq!(budget.test_demand_at(b), None);
    assert_eq!(budget.test_demand_at(c), Some(before));
    let _pool = budget.try_charge_at(c, boundary).expect("C wins").0;
    assert_eq!(budget.test_demand_at(c), None);
    assert!(budget.lock().demand_expiry.is_empty());
}

#[test]
fn an_expired_backlog_is_removed_by_one_admission_and_never_competes_again() {
    let budget = capped(1);
    let winner = key(255);
    let mut members = vec![(winner, 1)];
    for seed in 0..20_u8 {
        members.push((key(seed), 1));
    }
    let _joined = join(&budget, &members);
    let now = Instant::now();
    let held = budget.try_charge_at(winner, now).expect("initial grant").0;
    for &(k, _) in &members[1..] {
        assert!(matches!(
            budget.try_charge_at(k, now),
            Err(BudgetError::LimitReached)
        ));
    }
    drop(held);
    let boundary = now + Duration::from_secs(1);
    budget.set_test_now(boundary);
    assert!(budget.has_room(winner), "every lower pass has expired");
    // An admission that read its clock before the probe and gets the lock after it.
    let delayed = boundary - Duration::from_nanos(1);
    let _grant = budget.try_charge_at(winner, delayed).expect("no leftover");
    let inner = budget.lock();
    assert!(inner.demand.is_empty() && inner.demand_expiry.is_empty());
}

#[test]
fn strong_skew_rotates_the_pool_at_the_1000_1_1_stride_ratio() {
    let budget = capped(2);
    let heavy = key(1);
    let order = [heavy, key(2), key(3)];
    let joined = join(&budget, &[(heavy, 1000), (order[1], 1), (order[2], 1)]);
    // Total 2, weights 1000:1:1: floors are floor(2000/1002)=1 and 0/0, pool = 1. The
    // mandated per-grant stride rule `(2^64)/weight` gives the heavy stride 2^64/1000
    // and each light 2^64; the fractional-remainder view does not apply and this test
    // pins the stride rule.
    assert_eq!(budget.quota(heavy), Some(1));
    assert_eq!(budget.quota(order[1]), Some(0));
    assert_eq!(budget.quota(order[2]), Some(0));
    let rounds = 400_u32;
    let now = Instant::now();
    let (turns, pool, heavy_floor) = run_skew(&budget, &order, heavy, rounds, now);
    // Hand derivation from the mandated stride ratio 1000:1:1, counting the heavy key's
    // setup pool grant: the setup grant advances the heavy pass to 2^64/1000, so the
    // first two released slots go to the lights (their passes sit at zero; ties resolve
    // by ascending key bytes and the lights tie at 0). Thereafter the heavy pass would
    // need 1000 wins of stride 2^64/1000 to reach a light pass of 2^64 — far more than
    // the 398 remaining released slots — so the heavy key takes every later slot:
    // heavy = 1 + 398 = 399, each light = 1; sum = 401 = 400 releases + the setup grant.
    assert_eq!(turns.iter().sum::<u32>(), rounds + 1);
    assert_eq!(turns[0], 399, "heavy takes the 1000-share: {turns:?}");
    assert_eq!(turns[1], 1, "each light wins once: {turns:?}");
    assert_eq!(turns[2], 1, "each light wins once: {turns:?}");
    drop(pool);
    drop(heavy_floor);
    drop(joined);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn moderate_skew_rotates_the_pool_at_the_moderate_ratio() {
    let budget = capped(2);
    let heavy = key(1);
    let order = [heavy, key(2), key(3)];
    let joined = join(&budget, &[(heavy, 10), (order[1], 1), (order[2], 1)]);
    // Total 2, weights 10:1:1: floors floor(20/12)=1 and 0/0, pool = 1; the mandated
    // stride rule gives the 10:1:1 ratio (heavy stride 2^64/10, lights 2^64), clearly
    // distinct from the 1000:1:1 of the strong case.
    assert_eq!(budget.quota(heavy), Some(1));
    assert_eq!(budget.quota(order[1]), Some(0));
    assert_eq!(budget.quota(order[2]), Some(0));
    let rounds = 400_u32;
    let now = Instant::now();
    let (turns, pool, heavy_floor) = run_skew(&budget, &order, heavy, rounds, now);
    // Hand derivation from the mandated stride ratio 10:1:1, counting the heavy key's
    // setup pool grant. The setup grant advances the heavy pass to 2^64/10, so the first
    // two released slots go to the lights. From release 3 the cycle is exactly heavy ten
    // times, then light0, light1 (period twelve): the heavy pass needs ten wins of stride
    // 2^64/10 to advance one full light stride, and ascending-key ties keep the lights
    // alternating. The 398 remaining releases = 33 full cycles (330 heavy, 33 per light)
    // plus 2 trailing heavy grants. Counting the setup grant: heavy = 1 + 330 + 2 = 333,
    // lights = 1 + 33 = 34 each; sum = 401.
    assert_eq!(turns.iter().sum::<u32>(), rounds + 1);
    assert!(
        (330..=336).contains(&turns[0]),
        "heavy takes the 10-share (expected 333): {turns:?}"
    );
    for count in &turns[1..] {
        assert!(
            (32..=36).contains(count),
            "each light takes its 1-share (expected 34): {turns:?}"
        );
    }
    drop(pool);
    drop(heavy_floor);
    drop(joined);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn light_skew_rotates_the_pool_at_the_2_1_1_stride_ratio() {
    let budget = capped(2);
    let heavy = key(1);
    let order = [heavy, key(2), key(3)];
    let joined = join(&budget, &[(heavy, 2), (order[1], 1), (order[2], 1)]);
    // Total 2, weights 2:1:1: floors 1/0/0, pool = 1; the mandated stride ratio is the
    // raw-weight 2:1:1 (heavy stride 2^63, lights 2^64).
    assert_eq!(budget.quota(heavy), Some(1));
    assert_eq!(budget.quota(order[1]), Some(0));
    assert_eq!(budget.quota(order[2]), Some(0));
    let rounds = 400_u32;
    let now = Instant::now();
    let (turns, pool, heavy_floor) = run_skew(&budget, &order, heavy, rounds, now);
    // Hand derivation of the mandated per-grant stride `(2^64)/weight`: heavy stride
    // 2^63, lights 2^64. The heavy key's setup pool grant advances its pass to 2^63 while
    // the lights sit at 0, so the first two of the 400 released slots go to the lights
    // (ascending key bytes). Thereafter the served cycle is exactly heavy, heavy,
    // light0, light1 (period four): the heavy pass ties each cycle at the lights' pass
    // and wins the tie by ascending key bytes, granting twice before each light
    // advances. Of the remaining 398 slots that gives 99 full cycles (198 heavy, 99
    // per light) plus 2 trailing heavy grants. Counting the setup grant: heavy = 1 +
    // 198 + 2 = 201, lights = 1 + 99 = 100 each; sum = 401. NOTE: this
    // is the mandated stride ratio 2:1:1; the fractional-remainder view 0:2:2 (which
    // would give the lights 200 each) does not hold under the stride rule, and this
    // test pins the rule.
    assert_eq!(turns.iter().sum::<u32>(), rounds + 1);
    assert!(
        (198..=204).contains(&turns[0]),
        "heavy takes its stride share (expected 201): {turns:?}"
    );
    for count in &turns[1..] {
        assert!(
            (97..=103).contains(count),
            "each light takes its stride share (expected 100): {turns:?}"
        );
    }
    drop(pool);
    drop(heavy_floor);
    drop(joined);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn a_quiet_demand_record_stops_blocking_after_the_one_second_horizon() {
    let budget = capped(2);
    let heavy = key(1);
    let quiet_a = key(2);
    let quiet_b = key(3);
    let live = key(4);
    let joined = join(
        &budget,
        &[(heavy, 3), (quiet_a, 1), (quiet_b, 1), (live, 1)],
    );
    // Total 2, weights 3:1:1:1: floors floor(6/6)=1 and 0/0/0, pool = 1. The heavy key's
    // floor share AND the live key's pool slot are both taken, so the program total sits
    // full at 2 before any drop: the quiet refusals below then happen with no global room
    // left, yet they are genuine pool refusals — the pool is full — so they still record
    // bounded demand. Explicit instants only: `t(m)` is `base` plus `m` milliseconds; no
    // sleeps anywhere.
    let base = Instant::now();
    let t = |millis: u64| base + Duration::from_millis(millis);
    // The heavy key takes its floor share and the live key takes the pool slot directly (a
    // free pool with no fresh demanders admits the first OPEN immediately), filling the
    // program total.
    let heavy_floor = budget
        .try_charge_at(heavy, t(0))
        .expect("the heavy key takes its floor share")
        .0;
    let pool = budget
        .try_charge_at(live, t(0))
        .expect("the sole demanding key takes the pool")
        .0;
    assert_eq!(budget.test_pool(), (1, 1));
    assert_eq!(budget.total_charges(), 2, "the program total is full");
    // The two quiet lights record demand at t(0) despite the full total — the pool is full,
    // which is a qualifying refusal cause — and never retry.
    assert!(matches!(
        budget.try_charge_at(quiet_a, t(0)),
        Err(BudgetError::LimitReached)
    ));
    assert!(matches!(
        budget.try_charge_at(quiet_b, t(0)),
        Err(BudgetError::LimitReached)
    ));
    assert!(budget.test_demand_at(quiet_a).is_some());
    assert!(budget.test_demand_at(quiet_b).is_some());
    // The live key releases the slot; it is immediately free (nothing reserves it). Only
    // the heavy floor remains, so the program total falls to 1.
    drop(pool);
    assert_eq!(budget.test_pool(), (0, 1));
    assert_eq!(budget.total_charges(), 1, "only the heavy floor remains");
    // At t(999) — 999 ms after the quiet demand stamps — the records are still fresh
    // (999 ms < 1 s horizon), so the minimum pass belongs to the fresh quiet `quiet_a`
    // and the live retry loses the comparison. That lost comparison is itself a
    // qualifying refusal cause, so the retry refreshes the live key's own demand record
    // too and the slot stays free.
    assert!(matches!(
        budget.try_charge_at(live, t(999)),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(budget.total_charges(), 1, "the slot stays free");
    assert_eq!(budget.test_pool(), (0, 1));
    // At exactly t(1000) the quiet records are one second old: the freshness predicate
    // is age < 1 s, so they are stale exactly at the horizon — they no longer contend
    // and they are removed lazily by this admission, so the live retry wins the free
    // slot. (No 1100 ms probe: the boundary itself is the oracle.)
    let served = budget
        .try_charge_at(live, t(1000))
        .expect("the expired quiet records stop blocking exactly at the horizon")
        .0;
    assert_eq!(budget.charges(live), Some(1));
    assert_eq!(budget.total_charges(), 2);
    assert_eq!(budget.test_pool(), (1, 1));
    assert!(
        budget.test_demand_at(quiet_a).is_none(),
        "the expired record was removed lazily"
    );
    assert!(budget.test_demand_at(quiet_b).is_none());
    drop(served);
    drop(heavy_floor);
    drop(joined);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn the_pool_counter_stays_bounded_under_pseudo_random_interleaving() {
    let budget = capped(3);
    let heavy = key(1);
    let order = [heavy, key(2), key(3), key(4)];
    let joined = join(
        &budget,
        &[(heavy, 3), (order[1], 1), (order[2], 1), (order[3], 1)],
    );
    // Total 3, weights 3:1:1:1: floors floor(9/6)=1 and 0/0/0, pool = 3 - 1 = 2.
    assert_eq!(budget.quota(heavy), Some(1));
    assert_eq!(budget.test_pool(), (0, 2));
    // Fill the program: the heavy floor, one heavy pool charge and one light pool charge.
    let now = Instant::now();
    let (heavy_floor, _admission) = budget
        .try_charge_at(heavy, now)
        .expect("the heavy floor share");
    let heavy_extra = take_pool(&budget, heavy, now);
    let light_pool = take_pool(&budget, order[1], now);
    assert_eq!(budget.test_pool(), (2, 2));
    for key in &order {
        assert!(matches!(
            budget.try_charge_at(*key, now),
            Err(BudgetError::LimitReached)
        ));
    }
    // The unused-floor case of the original counterexample, reached by construction. Both
    // heavy guards end: the first drop takes the heavy key from 2 charges to 1 (above its
    // floor of 1, so one pool slot frees: pool 2 -> 1), the second takes it to 0 (no slot).
    // Key 3 then wins the freed slot (pass 0 and the lowest key among the pass-0
    // demanders), so the pool is full again while only 2 of the 3 program charges are held:
    // key 4 can be refused only by the pool counter, never by the program cap.
    drop(heavy_floor);
    drop(heavy_extra);
    assert_eq!(budget.test_pool(), (1, 2));
    let mut held: Vec<([u8; 32], ChargeGuard)> = vec![(order[1], light_pool)];
    held.push((order[2], take_pool(&budget, order[2], now)));
    assert_eq!(budget.test_pool(), (2, 2));
    assert_eq!(budget.total_charges(), 2);
    assert!(matches!(
        budget.try_charge_at(order[3], now),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(
        budget.total_charges(),
        2,
        "refused by the full pool while the program cap still has room"
    );
    // The unused heavy floor is still admitted directly and takes no pool slot.
    let (floor_again, admission) = budget
        .try_charge_at(heavy, now)
        .expect("the unused heavy floor");
    assert_eq!((admission.before, admission.quota), (0, 1));
    held.push((heavy, floor_again));
    assert_eq!(budget.test_pool(), (2, 2));
    assert_eq!(budget.total_charges(), 3);
    // Deterministic pseudo-random interleaving: a 64-bit LCG decides each step's operation
    // (open versus release) and its key; a release drops any held guard, so floors are
    // released and retaken at random. A guard is not tied to a slot kind (a key above its
    // floor frees a pool slot whichever of its guards ends), so after EVERY operation the
    // pool counter must equal the sum over the keys of the live charges above the floor,
    // and the program total must equal the held guards and stay within the cap. No threads,
    // no sleeps, fully reproducible; all attempts use the pinned `now`.
    let mut state = 0x1234_5678_9abc_def0_u64;
    for _ in 0..600 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let key = order[(state >> 33) as usize % 4];
        if (state >> 32) & 1 == 0 {
            if let Ok((guard, _admission)) = budget.try_charge_at(key, now) {
                held.push((key, guard));
            }
        } else if !held.is_empty() {
            let pick = (state >> 40) as usize % held.len();
            drop(held.remove(pick));
        }
        let expected: u64 = order
            .iter()
            .map(|owner| {
                let live = held
                    .iter()
                    .filter(|(held_key, _)| held_key == owner)
                    .count() as u64;
                live.saturating_sub(u64::from(budget.quota(*owner).unwrap_or(0)))
            })
            .sum();
        assert_eq!(
            budget.test_pool().0,
            expected,
            "the pool counter equals the live charges above the floors"
        );
        assert!(
            budget.test_pool().0 <= u64::from(budget.test_pool().1),
            "the pool counter never exceeds the pool"
        );
        assert_eq!(budget.total_charges(), held.len() as u64);
        assert!(budget.total_charges() <= 3, "the total is never exceeded");
    }
    drop(held);
    drop(joined);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn a_pass_at_the_top_of_its_range_fails_closed_instead_of_wrapping() {
    let budget = capped(2);
    let keys = [key(1), key(2), key(3)];
    let joined = join(&budget, &[(keys[0], 1), (keys[1], 1), (keys[2], 1)]);
    // Two pool slots for three equal keys; keys[0] and keys[1] each hold one pool charge.
    let now = Instant::now();
    let first = take_pool(&budget, keys[0], now);
    let second = take_pool(&budget, keys[1], now);
    assert_eq!(budget.test_pool(), (2, 2));
    assert_eq!(budget.total_charges(), 2);
    let stride = 1_u128 << 64;
    let injected = u128::MAX - stride + 1;
    budget.test_force_pass(keys[0], injected);
    // Pin the other two passes above the injected one (the hook accepts `u128::MAX`), so
    // keys[0] is the strict minimum and no fresh demand record of the others can ever
    // out-compete it: the refusals below are exercised by the checked advance, not by
    // losing the comparison.
    budget.test_force_pass(keys[1], u128::MAX);
    budget.test_force_pass(keys[2], u128::MAX);
    assert_eq!(budget.test_pass(keys[0]), Some(injected));
    // Boundary derivation: `injected + stride` would be `u128::MAX + 1`, so the full
    // stride of 2^64 cannot be added — one past the largest value (`u128::MAX - stride`)
    // from which the advance would still succeed, landing exactly at `u128::MAX`. This
    // state is intentionally impossible to reach in normal operation — the maximum stride
    // is 2^64 (weight 1), so a pass from zero arrives there only after about 2^64 pool
    // grants — and exists purely to prove the checked advance fails closed.
    // Free one pool slot and retry keys[0]: the pool has space and keys[0] wins the
    // minimum-pass comparison, but the checked stride addition overflows, so the grant
    // fails closed: typed refusal, no wrap, no admission, pass untouched. Neither
    // qualifying refusal cause applies — the pool is not full and the comparison is won —
    // so no demand record is created.
    drop(second);
    assert_eq!(budget.test_pool(), (1, 2));
    assert!(matches!(
        budget.try_charge(keys[0]),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(budget.test_pass(keys[0]), Some(injected), "no wrap");
    assert_eq!(budget.test_pool(), (1, 2), "nothing was admitted");
    assert_eq!(budget.total_charges(), 1);
    assert!(
        budget.test_demand_at(keys[0]).is_none(),
        "the fail-closed overflow refusal is not a qualifying demand cause"
    );
    // Restore a small pass for keys[2] so the final open is a normal small-pass grant.
    budget.test_force_pass(keys[2], 0);
    // Another contender with a small pass takes the same freed slot normally.
    let served = budget
        .try_charge(keys[2])
        .expect("a small-pass contender is served normally");
    assert_eq!(budget.total_charges(), 2);
    drop((served, first));
    drop(joined);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn has_room_is_false_when_the_total_is_full_despite_unused_quota() {
    let budget = capped(4);
    let heavy = key(17);
    let light = key(16);
    // The heavy key joins first and takes the whole total in non-revocable charges.
    let heavy_registration = budget.register(heavy, 1).expect("register");
    let heavy_active = heavy_registration.activate().expect("activate");
    let heavy_guards = take_all(&budget, heavy, 4);
    assert_eq!(budget.charges(heavy), Some(4));
    // Activating the light key recomputes membership before any release: the floors
    // become 2/2, yet the held charges are never revoked, so the heavy key stays at 4
    // and the light key truly has unused floor quota.
    let light_registration = budget.register(light, 1).expect("register");
    let light_active = light_registration.activate().expect("activate");
    assert_eq!(budget.quota(heavy), Some(2));
    assert_eq!(budget.quota(light), Some(2));
    assert_eq!(budget.charges(heavy), Some(4), "held charges are not cut");
    assert_eq!(budget.charges(light), Some(0));
    assert_eq!(budget.total_charges(), 4, "the program total is full");
    // The light key's unused floor quota cannot admit past the full total: both the
    // probe and the charge must refuse, typed and prompt, with the total unchanged.
    assert!(!budget.has_room(light), "no room while the total is full");
    assert!(matches!(
        budget.try_charge(light),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(budget.total_charges(), 4);
    drop(heavy_guards);
    drop(light_active);
    drop(heavy_active);
    drop(light_registration);
    drop(heavy_registration);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn a_seven_to_one_demand_refuses_through_has_room_then_takes_the_freed_pool_slot() {
    let budget = capped(19);
    let a = key(40);
    let b = key(41);
    let a_registration = budget.register(a, 7).expect("register");
    let b_registration = budget.register(b, 1).expect("register");
    let a_active = a_registration.activate().expect("activate");
    let b_active = b_registration.activate().expect("activate");
    // Weights 7:1 over nineteen: floors floor(19*7/8) = 16 and floor(19/8) = 2, so the
    // floor sum is 18 and the shared pool is exactly 1.
    assert_eq!(budget.quota(a), Some(16));
    assert_eq!(budget.quota(b), Some(2));
    // A fills its 16 floor charges; B fills its 2 floor charges and takes the single pool
    // slot directly (a free pool with no fresh demanders admits the first OPEN): the
    // program total sits full at 19 with the pool state (1, 1).
    let now = Instant::now();
    let a_floors = take_all(&budget, a, 16);
    let b_floors = take_all(&budget, b, 2);
    let b_pool = take_pool(&budget, b, now);
    assert_eq!(budget.total_charges(), 19);
    assert_eq!(budget.test_pool(), (1, 1));
    // A sits exactly on its floor with the pool full: the `has_room` probe refuses
    // without taking a charge — A stays at 16 and the total stays 19 — and the
    // qualifying full-pool cause records A's bounded demand entry.
    assert!(!budget.has_room(a), "the full pool leaves A no room");
    assert_eq!(
        budget.charges(a),
        Some(16),
        "the probe never takes a charge"
    );
    assert_eq!(budget.total_charges(), 19);
    assert!(
        budget.test_demand_at(a).is_some(),
        "the probe records demand"
    );
    // B releases the pool slot (its charge sat above B's floor of 2, so the pool counter
    // drops with it) and then retries: B's pass advanced one full stride (2^64) through
    // the earlier pool grant while A's fresh demand competes at A's pass of 0, so B
    // loses the minimum-pass comparison — a qualifying refusal that records B's own
    // demand stamped at the pinned instant and leaves the slot free.
    drop(b_pool);
    assert_eq!(budget.test_pool(), (0, 1));
    assert_eq!(budget.total_charges(), 18);
    assert!(matches!(
        budget.try_charge_at(b, now),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(
        budget.test_demand_at(b),
        Some(now),
        "B's lost retry stamps demand at the pinned instant"
    );
    assert_eq!(
        budget.test_pool(),
        (0, 1),
        "the lost comparison leaves the slot free"
    );
    // A next takes the freed slot: A's pass 0 beats B's advanced pass, the pool grant
    // clears A's demand record, and B's remains recorded.
    let (a_pool, _admission) = budget
        .try_charge_at(a, now)
        .expect("A's fresh lower pass takes the freed pool slot");
    assert_eq!(budget.charges(a), Some(17));
    assert_eq!(budget.total_charges(), 19);
    assert_eq!(budget.test_pool(), (1, 1));
    assert!(
        budget.test_demand_at(a).is_none(),
        "the pool grant clears A's demand"
    );
    assert!(
        budget.test_demand_at(b).is_some(),
        "B's demand record remains"
    );
    drop((a_pool, b_floors, a_floors));
    drop(b_active);
    drop(a_active);
    drop(b_registration);
    drop(a_registration);
    assert_eq!(budget.total_charges(), 0);
}
