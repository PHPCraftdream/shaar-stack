//! Observable tests of the shared-pool stride rotation under skew, the demand horizon,
//! the pool-counter bound under deterministic pseudo-random interleaving, and the checked
//! pass-advance boundary: pool shares follow the mandated per-grant stride `(2^64)/weight`,
//! quiet demand records stop blocking after the 1-second horizon, the pool counter never
//! exceeds the pool for new admissions, and a pass at the very top of its range fails closed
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

/// Takes one shared pool slot for `key` at the pinned instant `now`: a free pool with no
/// fresh demanders admits the first OPEN immediately; a `LimitReached` refusal records the
/// bounded demand and the retry takes the slot; any other error fails the test.
fn take_pool(budget: &Budget, key: [u8; 32], now: Instant) -> ChargeGuard {
    match budget.try_charge_at(key, now) {
        Ok(guard) => guard,
        Err(BudgetError::LimitReached) => budget
            .try_charge_at(key, now)
            .expect("the recorded demand takes the pool slot"),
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
/// qualified-cause rule. `rounds` releases are then served one admission each, trying
/// every contender in ascending key order — all on the one pinned `now` — and the held
/// floor guard is returned alongside the pool guard.
fn run_skew(
    budget: &Budget,
    order: &[[u8; 32]; 3],
    heavy: [u8; 32],
    rounds: u32,
    now: Instant,
) -> ([u32; 3], ChargeGuard, ChargeGuard) {
    let floor = budget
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
        for _ in 0..2 {
            for (index, key) in order.iter().enumerate() {
                if let Ok(guard) = budget.try_charge_at(*key, now) {
                    assert!(served.is_none(), "at most one admission per release");
                    served = Some((index, guard));
                }
            }
            if served.is_some() {
                break;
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
        assert_eq!(budget.total_charges(), 2, "the released slot refills while the floor stays held");
    }
    (turns, pool, floor)
}

#[test]
fn strong_skew_rotates_the_pool_at_the_499_ratio() {
    let budget = capped(2);
    let heavy = key(1);
    let order = [heavy, key(2), key(3)];
    let joined = join(&budget, &[(heavy, 1000), (order[1], 1), (order[2], 1)]);
    // Total 2, weights 1000:1:1: floors are floor(2000/1002)=1 and 0/0, pool = 1. The
    // fractional remainders are 998:2:2, i.e. a 499:1:1 rotation of the released slot.
    assert_eq!(budget.quota(heavy), Some(1));
    assert_eq!(budget.quota(order[1]), Some(0));
    assert_eq!(budget.quota(order[2]), Some(0));
    let rounds = 400_u32;
    let now = Instant::now();
    let (turns, pool, heavy_floor) = run_skew(&budget, &order, heavy, rounds, now);
    // Hand derivation from 998:2:2 (ratio 499:1:1), counting the
    // heavy key's setup pool grant: of 400 released slots the heavy share is 400*499/501
    // ~= 398.4 and each light ~= 0.8. The
    // mandated stride arithmetic (2^64/1000 vs 2^64) lands in the same windows: the two
    // lights win once each while their passes still sit at zero, then the heavy pass needs
    // 1000 wins of stride 2^64/1000 to reach their 2^64, so the heavy key takes every later
    // slot: 1 + 398 = 399. Sum = 400 + 1 = 401.
    assert_eq!(turns.iter().sum::<u32>(), rounds + 1);
    assert!(
        (396..=401).contains(&turns[0]),
        "heavy takes the 499-share: {turns:?}"
    );
    for count in &turns[1..] {
        assert!(*count <= 3, "each light stays near its 1-share: {turns:?}");
    }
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
    // Total 2, weights 10:1:1: floors floor(20/12)=1 and 0/0, pool = 1; the fractional
    // remainders are 8:2:2, i.e. a 4:1:1 rotation — clearly distinct from the 499:1:1 of
    // the 1000-weight case.
    assert_eq!(budget.quota(heavy), Some(1));
    assert_eq!(budget.quota(order[1]), Some(0));
    assert_eq!(budget.quota(order[2]), Some(0));
    let rounds = 400_u32;
    let now = Instant::now();
    let (turns, pool, heavy_floor) = run_skew(&budget, &order, heavy, rounds, now);
    // Hand derivation. Remainder view 8:2:2 (4:1:1), counting the heavy key's setup pool
    // grant. The mandated cycle is heavy ten times, then light0, light1 (period twelve).
    // The two initial lights win first (their passes sit below the heavy pass), leaving
    // 398 released slots = 33 full cycles (330 heavy, 33 per light) plus 2 trailing heavy
    // grants. Counting the setup grant and the initial light grants: heavy = 1 + 330 + 2
    // = 333, lights = 1 + 33 = 34 each; sum = 401.
    assert_eq!(turns.iter().sum::<u32>(), rounds + 1);
    assert!(
        (320..=345).contains(&turns[0]),
        "heavy takes the 4-share: {turns:?}"
    );
    for count in &turns[1..] {
        assert!(
            (30..=45).contains(count),
            "each light takes its 1-share: {turns:?}"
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
    // Total 2, weights 2:1:1: floors 1/0/0, pool = 1; the fractional remainders are
    // 0:2:2 (the heavy key has no remainder entitlement in the floor split).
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
    // is the raw-weight stride ratio the mandated stride rule produces; the
    // fractional-remainder view 0:2:2 (which would give the lights 200 each) does not
    // hold under that rule, and this test pins the rule.
    assert_eq!(turns.iter().sum::<u32>(), rounds + 1);
    assert!(
        (190..=210).contains(&turns[0]),
        "heavy takes its stride share: {turns:?}"
    );
    for count in &turns[1..] {
        assert!(
            (90..=110).contains(count),
            "each light takes its stride share: {turns:?}"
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
    // floor share AND the pool slot are both taken, so the program total is full at 2: the
    // quiet refusals below then happen with no global room left, yet they are genuine pool
    // refusals — the pool is full — so they still record bounded demand. Explicit instants
    // only: `t(m)` is `base` plus `m` milliseconds; no sleeps anywhere.
    let base = Instant::now();
    let t = |millis: u64| base + Duration::from_millis(millis);
    // The heavy key takes its floor share and the live key takes the pool slot directly (a
    // free pool with no fresh demanders admits the first OPEN immediately), filling the
    // program total.
    let heavy_floor = budget
        .try_charge_at(heavy, t(0))
        .expect("the heavy key takes its floor share");
    let pool = budget
        .try_charge_at(live, t(0))
        .expect("the sole demanding key takes the pool");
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
    // The live key releases the slot; it is immediately free (nothing reserves it).
    drop(pool);
    assert_eq!(budget.test_pool(), (0, 1));
    // Half a second later the quiet records are still fresh (0.5s < 1s horizon), so the
    // minimum pass belongs to the quiet `quiet_a` and the live retry loses and must wait.
    // That lost comparison is itself a qualifying refusal cause, so the retry refreshes
    // the live key's own demand record too.
    assert!(matches!(
        budget.try_charge_at(live, t(500)),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(budget.total_charges(), 2, "the slot stays free");
    assert_eq!(budget.test_pool(), (0, 1));
    // After the one-second horizon the quiet records are stale: they no longer contend and
    // they are removed lazily by this admission, so the live retry wins the free slot.
    let served = budget
        .try_charge_at(live, t(1100))
        .expect("the expired quiet records stop blocking within one second");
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
    // Occupy the heavy floor and both pool slots so every later open must contend.
    let heavy_floor = budget.try_charge(heavy).expect("the heavy floor share");
    let now = Instant::now();
    let mut held = vec![
        take_pool(&budget, heavy, now),
        take_pool(&budget, order[1], now),
    ];
    assert_eq!(budget.test_pool(), (2, 2));
    for key in &order {
        assert!(matches!(
            budget.try_charge(*key),
            Err(BudgetError::LimitReached)
        ));
    }
    // Deterministic pseudo-random interleaving: a 64-bit LCG decides each step's operation
    // (open versus release) and its key. No threads, no sleeps, fully reproducible.
    let mut state = 0x1234_5678_9abc_def0_u64;
    for _ in 0..600 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let key = order[(state >> 33) as usize % 4];
        if (state >> 32) & 1 == 0 {
            if let Ok(guard) = budget.try_charge_at(key, now) {
                held.push(guard);
            }
        } else if !held.is_empty() {
            drop(held.remove((state >> 40) as usize % held.len()));
        }
        assert!(
            budget.test_pool().0 <= 2,
            "the pool counter never exceeds the pool"
        );
        assert!(budget.total_charges() <= 3, "the total is never exceeded");
    }
    drop(held);
    drop(heavy_floor);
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
