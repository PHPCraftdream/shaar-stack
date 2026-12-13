//! Observable tests of the floor/pool scheduler: exact integral shares with an empty pool,
//! membership recomputation before releases, bounded pool occupancy, generation-isolated
//! restarts, round-robin pool rotation under sustained equal demand with an idle fourth key
//! toggling across releases, work-conserving use of free capacity by a sole demanding key,
//! rebalance survival of running streams, restored floor room admitting directly, and the
//! corrected equal-weight floor expectation. Rotation loops and every demand-recording
//! assertion run on explicit pinned `Instant`s.

use std::time::Instant;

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
        Ok(guard) => guard,
        Err(BudgetError::LimitReached) => budget
            .try_charge_at(key, now)
            .expect("the recorded demand takes the pool slot"),
        Err(other) => panic!("unexpected budget error: {other:?}"),
    }
}

#[test]
fn exact_integral_shares_hold_in_both_registration_orders() {
    let heavy = key(1);
    let light = key(2);
    // The weights stay 3 and 1; only the registration order flips.
    for registrations_order in [[heavy, light], [light, heavy]] {
        let budget = capped(8);
        let weights = |k: [u8; 32]| if k == heavy { 3_u32 } else { 1 };
        let registrations: Vec<_> = registrations_order
            .iter()
            .map(|&k| budget.register(k, weights(k)).expect("register"))
            .collect();
        let activations: Vec<_> = registrations
            .iter()
            .map(|reg| reg.activate().expect("activate"))
            .collect();
        // 3:1 of 8 divides exactly: floors 6 and 2, pool = 8 - 8 = 0, independent of order.
        assert_eq!(budget.quota(heavy), Some(6));
        assert_eq!(budget.quota(light), Some(2));
        let heavy_guards = take_all(&budget, heavy, 6);
        // The pool is empty, so a seventh heavy stream is refused even while the light key
        // is idle: the exact entitlement stays 6/2.
        assert!(matches!(
            budget.try_charge(heavy),
            Err(BudgetError::LimitReached)
        ));
        assert_eq!(budget.total_charges(), 6);
        let light_guards = take_all(&budget, light, 2);
        assert!(matches!(
            budget.try_charge(heavy),
            Err(BudgetError::LimitReached)
        ));
        assert_eq!(budget.total_charges(), 8);
        drop(heavy_guards);
        drop(light_guards);
        drop(activations);
        drop(registrations);
        assert_eq!(budget.total_charges(), 0);
    }
}

#[test]
fn activating_the_second_identity_updates_membership_before_any_release() {
    let budget = capped(8);
    let heavy = key(3);
    let light = key(4);
    let heavy_registration = budget.register(heavy, 3).expect("register");
    let heavy_active = heavy_registration.activate().expect("activate");
    let held = take_all(&budget, heavy, 8);
    assert_eq!(budget.quota(heavy), Some(8));
    // Activating the second key recomputes membership before any release happens.
    let light_registration = budget.register(light, 1).expect("register");
    let light_active = light_registration.activate().expect("activate");
    assert_eq!(budget.quota(heavy), Some(6));
    assert_eq!(budget.quota(light), Some(2));
    assert_eq!(budget.charges(heavy), Some(8), "held charges are not cut");
    // The ninth charge is refused for both keys, prompt and typed.
    assert!(matches!(
        budget.try_charge(heavy),
        Err(BudgetError::LimitReached)
    ));
    assert!(matches!(
        budget.try_charge(light),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(budget.total_charges(), 8, "no ninth charge");
    drop(held);
    drop(light_active);
    drop(heavy_active);
    drop(light_registration);
    drop(heavy_registration);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn a_stale_generation_guard_never_credits_or_debits_the_restart() {
    let budget = capped(8);
    let only = key(5);
    let registration = budget.register(only, 2).expect("register");
    let first = registration.activate().expect("activate");
    let mut stale = take_all(&budget, only, 7);
    // Drop one stale guard before the restart: it releases its own total charge.
    drop(stale.pop());
    assert_eq!(budget.total_charges(), 6);
    drop(first);
    // Deactivation retired the generation; the stale guards still hold the total.
    assert_eq!(budget.charges(only), Some(0));
    assert_eq!(budget.total_charges(), 6);
    let second = registration.activate().expect("restart");
    let fresh = budget.try_charge(only).expect("charge after restart");
    assert_eq!(budget.charges(only), Some(1));
    // The program bound counts the stale guards too: never above the total.
    assert!(budget.total_charges() <= 8);
    assert_eq!(budget.total_charges(), 7);
    // A second fresh charge succeeds and the next is refused at the cap of eight.
    let fresh_two = budget.try_charge(only).expect("second charge after restart");
    assert_eq!(budget.charges(only), Some(2));
    assert!(matches!(
        budget.try_charge(only),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(budget.total_charges(), 8, "the cap counts the stale guards");
    // Dropping the stale guards releases only their global charges; the restarted
    // generation's per-key usage is never debited or credited by them, leaving exactly
    // the two current-generation charges.
    drop(stale);
    assert_eq!(budget.charges(only), Some(2));
    assert_eq!(budget.total_charges(), 2);
    drop((fresh, fresh_two));
    drop(second);
    drop(registration);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn floor_charges_are_free_and_only_one_pool_slot_sits_above_floor() {
    let budget = capped(5);
    let heavy = key(11);
    let light = key(12);
    let heavy_registration = budget.register(heavy, 3).expect("register");
    let light_registration = budget.register(light, 1).expect("register");
    let heavy_active = heavy_registration.activate().expect("activate");
    let light_active = light_registration.activate().expect("activate");
    let now = Instant::now();
    // 3:1 of 5: floors floor(15/4)=3 and floor(5/4)=1; pool = 5 - 4 = 1.
    assert_eq!(budget.quota(heavy), Some(3));
    assert_eq!(budget.quota(light), Some(1));
    // Only the heavy key takes its floor charges; the light key's floor stays untouched.
    let floor_heavy = take_all(&budget, heavy, 3);
    assert_eq!(budget.total_charges(), 3);
    // The heavy key's extra charge takes the single pool slot directly: a free pool with
    // no fresh demanders admits the first OPEN immediately.
    let pool = take_pool(&budget, heavy, now);
    assert_eq!(budget.charges(heavy), Some(4));
    assert_eq!(budget.test_pool(), (1, 1));
    assert_eq!(budget.total_charges(), 4);
    // With the pool slot occupied, a further above-floor attempt refuses even though the
    // program total has one free slot: the pool, not the total, is the blocker. The
    // refusal records demand at the pinned instant that the hand derivation below relies
    // on staying fresh.
    assert!(matches!(
        budget.try_charge_at(heavy, now),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(budget.total_charges(), 4);
    // The light key consumes its untouched floor quota without touching the pool.
    let floor_light = budget
        .try_charge(light)
        .expect("the untouched floor quota serves the light key");
    assert_eq!(budget.charges(light), Some(1));
    assert_eq!(budget.total_charges(), 5, "the program bound is reached");
    // With the total full, both keys refuse their next open, typed and prompt.
    assert!(matches!(
        budget.try_charge_at(light, now),
        Err(BudgetError::LimitReached)
    ));
    assert!(matches!(
        budget.try_charge_at(heavy, now),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(budget.total_charges(), 5);
    // Dropping the heavy pool stream frees the pool slot immediately (nothing reserves it);
    // the light key — pass zero, below the heavy key's advanced stride — wins the
    // minimum-pass comparison over the heavy key's fresh demand record and takes it on its
    // next OPEN. Hand derivation: the light pass is 0 and the heavy pass advanced one
    // stride (2^64/3), so the light key wins the comparison outright.
    drop(pool);
    assert_eq!(budget.test_pool(), (0, 1));
    let served = budget
        .try_charge(light)
        .expect("the released pool slot serves the minimum-pass demander");
    assert_eq!(budget.charges(light), Some(2));
    assert_eq!(budget.total_charges(), 5);
    assert_eq!(budget.test_pool(), (1, 1), "the peak never exceeded the pool");
    drop((served, floor_light, floor_heavy));
    drop(light_active);
    drop(heavy_active);
    drop(light_registration);
    drop(heavy_registration);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn a_zero_floor_key_records_demand_on_a_full_pool_then_takes_the_freed_slot() {
    let budget = capped(3);
    let head = key(12);
    let keys = [key(13), key(14), key(15)];
    // The head key is active but never opens: its unused floor share keeps the program
    // total below the cap while the pool is full, so the zero-floor contender's refusal
    // below is a genuine pool refusal that records demand.
    let head_registration = budget.register(head, 2).expect("register head");
    let head_active = head_registration.activate().expect("activate head");
    let registrations: Vec<_> = keys
        .iter()
        .map(|&k| budget.register(k, 1).expect("register"))
        .collect();
    let activations: Vec<_> = registrations
        .iter()
        .map(|reg| reg.activate().expect("activate"))
        .collect();
    // Three equal keys plus the head over three slots: every contender floor is
    // floor(3/5) = 0, the head floor is 1, and the whole remainder pool is 2.
    for key in &keys {
        assert_eq!(budget.quota(*key), Some(0));
    }
    assert_eq!(budget.quota(head), Some(1));
    // The pool is free and no fresh demanders exist: the first two OPENs are admitted
    // immediately and fill it. keys[2] opens into the full pool: the refusal is prompt
    // and typed, and it records
    // the one bounded demand entry (the total still has the head key's floor as room).
    // Every open below sits on one pinned instant so the demand horizon can never
    // invalidate the hand derivation.
    let now = Instant::now();
    let first = budget.try_charge_at(keys[0], now).expect("the free pool admits");
    let second = budget.try_charge_at(keys[1], now).expect("the free pool admits");
    assert_eq!(budget.test_pool(), (2, 2));
    assert_eq!(budget.total_charges(), 2);
    assert!(matches!(
        budget.try_charge_at(keys[2], now),
        Err(BudgetError::LimitReached)
    ));
    assert!(budget.test_demand_at(keys[2]).is_some(), "demand is recorded");
    // Release one slot: the recorded demand of keys[2] (pass zero) takes the freed slot
    // on the retry, and taking the slot clears the demand record again.
    drop(first);
    assert_eq!(budget.test_pool(), (1, 2));
    let guard = budget
        .try_charge_at(keys[2], now)
        .expect("the recorded demand takes the freed slot");
    assert_eq!(budget.charges(keys[2]), Some(1));
    assert_eq!(budget.test_pool(), (2, 2));
    assert_eq!(budget.total_charges(), 2);
    assert!(budget.test_demand_at(keys[2]).is_none(), "demand is cleared");
    drop((guard, second));
    drop(activations);
    drop(registrations);
    drop(head_active);
    drop(head_registration);
    assert_eq!(budget.total_charges(), 0);
}

/// Sustained-equality core shared by the plain rotation and the idle-toggle rotation: three
/// equal demanding keys over two pool slots (the active head key's unused floor keeps the
/// program total below the cap while the pool is full, so refusals record demand), one
/// release per round, and an exact round-robin — all on the one pinned `now`.
fn rotate_three_equal_keys(
    budget: &Budget,
    keys: &[[u8; 32]; 3],
    rounds: u32,
    now: Instant,
) -> [u32; 3] {
    // The pool is free and no fresh demanders exist: the first two OPENs take both slots
    // directly (the helper only retries after a refusal).
    let held = vec![
        take_pool(budget, keys[0], now),
        take_pool(budget, keys[1], now),
    ];
    for key in keys {
        assert!(matches!(
            budget.try_charge_at(*key, now),
            Err(BudgetError::LimitReached)
        ));
    }
    let mut held = held;
    let mut turns = [1_u32, 1, 0];
    for round in 0..rounds {
        // Release one held stream; the freed slot is immediately free for the next OPEN.
        drop(held.remove((round % 2) as usize));
        let mut served = None;
        // At most two attempts per key: the refusal re-records demand, the retry takes the
        // slot; the first success refills the pool, so exactly one key can serve.
        for _ in 0..2 {
            for (index, key) in keys.iter().enumerate() {
                if let Ok(guard) = budget.try_charge_at(*key, now) {
                    assert!(served.is_none(), "at most one admission per release");
                    served = Some((index, guard));
                }
            }
            if served.is_some() {
                break;
            }
        }
        let (index, guard) = served.expect("a freed slot serves a demanding key");
        turns[index] += 1;
        held.push(guard);
        assert!(budget.test_pool().0 <= 2, "the pool counter stays bounded");
        assert_eq!(budget.total_charges(), 2, "the global bound stays full");
    }
    turns
}

#[test]
fn three_equal_demanding_keys_rotate_the_pool_per_release() {
    let budget = capped(3);
    let head = key(5);
    let keys = [key(6), key(7), key(8)];
    // The head key is active but never opens: its unused floor share keeps the program
    // total below the cap while the pool is full, so the contenders' refusals in the
    // rotation core are genuine pool refusals that record bounded demand.
    let head_registration = budget.register(head, 2).expect("register head");
    let head_active = head_registration.activate().expect("activate head");
    let mut registrations: Vec<_> = keys
        .iter()
        .map(|&k| budget.register(k, 1).expect("register"))
        .collect();
    let mut activations: Vec<_> = registrations
        .iter()
        .map(|reg| reg.activate().expect("activate"))
        .collect();
    for key in &keys {
        assert_eq!(budget.quota(*key), Some(0), "every floor rounds to zero");
    }
    assert_eq!(budget.quota(head), Some(1), "the head holds the floor headroom");
    // Hand derivation: equal strides (2^64 each) and a minimum-pass winner that alone
    // advances make the rotation an exact cycle key2, key0, key1. Over 30 rounds each key
    // wins 10; with the 2 initial grants the totals are 11, 11, 10: max-min <= 1 and each
    // key is at the ceil(30/3) = 10 bound (+1 for the key starting the cycle).
    let now = Instant::now();
    let rounds = 30_u32;
    let turns = rotate_three_equal_keys(&budget, &keys, rounds, now);
    let max = turns.iter().max().expect("nonempty");
    let min = turns.iter().min().expect("nonempty");
    assert!(max - min <= 1, "bounded spread over sustained demand: {turns:?}");
    for count in turns {
        assert!(count >= rounds / 3, "no key starves: {turns:?}");
    }
    assert_eq!(turns.iter().sum::<u32>(), rounds + 2);
    registrations.push(head_registration);
    activations.push(head_active);
    drop_registrations(&budget, &keys, registrations, activations);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn an_idle_fourth_key_toggles_across_releases_without_erasing_rotation() {
    let budget = capped(3);
    let head = key(5);
    let keys = [key(6), key(7), key(8)];
    let idle = key(9);
    // The head key is active but never opens: its unused floor share keeps the program
    // total below the cap while the pool is full, so refusals record demand. The idle key
    // stays floorless (weights 2:1:1:1:1 give floors 1:0:0:0:0).
    let head_registration = budget.register(head, 2).expect("register head");
    let head_active = head_registration.activate().expect("activate head");
    let registrations: Vec<_> = keys
        .iter()
        .map(|&k| budget.register(k, 1).expect("register"))
        .collect();
    let activations: Vec<_> = registrations
        .iter()
        .map(|reg| reg.activate().expect("activate"))
        .collect();
    let idle_registration = budget.register(idle, 1).expect("register idle");
    // One full activation/deactivation cycle so the counted phase below only ever repeats
    // the first activation (join at the current active minimum pass).
    drop(idle_registration.activate().expect("activate idle"));
    for key in &keys {
        assert_eq!(budget.quota(*key), Some(0));
    }
    assert_eq!(budget.quota(idle), Some(0), "the idle key stays floorless");
    // Replaying the sustained-equality core with an activate/deactivate cycle of the idle
    // fourth key before every release: activation joins at the active minimum pass and
    // deactivation removes only the idle key's own (empty) demand, so the demand records
    // and pass order of the three contenders survive intact and the cycle stays exact.
    let now = Instant::now();
    let rounds = 30_u32;
    let mut held: Vec<ChargeGuard> = Vec::new();
    let mut turns = [1_u32, 1, 0];
    // Manually unrolled variant of `rotate_three_equal_keys` with the toggle inserted.
    held.push(take_pool(&budget, keys[0], now));
    held.push(take_pool(&budget, keys[1], now));
    for key in &keys {
        assert!(matches!(
            budget.try_charge_at(*key, now),
            Err(BudgetError::LimitReached)
        ));
    }
    for round in 0..rounds {
        // The toggle: activate, then deactivate the idle identity before the release.
        drop(idle_registration.activate().expect("activate idle"));
        drop(held.remove((round % 2) as usize));
        let mut served = None;
        for _ in 0..2 {
            for (index, key) in keys.iter().enumerate() {
                if let Ok(guard) = budget.try_charge_at(*key, now) {
                    assert!(served.is_none(), "at most one admission per release");
                    served = Some((index, guard));
                }
            }
            if served.is_some() {
                break;
            }
        }
        let (index, guard) = served.expect("a freed slot serves a demanding key");
        turns[index] += 1;
        held.push(guard);
        assert!(budget.test_pool().0 <= 2, "the pool counter stays bounded");
        assert_eq!(budget.total_charges(), 2, "the global bound stays full");
    }
    // Same exact-cycle hand derivation as the plain rotation: 10 wins each in the phase,
    // totals 11/11/10, max-min <= 1 across the toggles.
    let max = turns.iter().max().expect("nonempty");
    let min = turns.iter().min().expect("nonempty");
    assert!(max - min <= 1, "tight bounded share across toggles: {turns:?}");
    for count in turns {
        assert!(count >= rounds / 3, "every key advances: {turns:?}");
    }
    assert_eq!(turns.iter().sum::<u32>(), rounds + 2);
    drop(held);
    drop(idle_registration);
    drop(head_active);
    drop(head_registration);
    drop_registrations(&budget, &keys, registrations, activations);
    assert_eq!(budget.total_charges(), 0);
}

/// Drops the activations and then the registrations of the joined keys.
fn drop_registrations(
    _budget: &Budget,
    _keys: &[[u8; 32]; 3],
    registrations: Vec<super::Registration>,
    activations: Vec<super::Activation>,
) {
    drop(activations);
    drop(registrations);
}

#[test]
fn a_running_stream_survives_a_rebalance_of_the_membership() {
    let budget = capped(8);
    let heavy = key(9);
    let light = key(10);
    let heavy_registration = budget.register(heavy, 1).expect("register");
    let heavy_active = heavy_registration.activate().expect("activate");
    let held = take_all(&budget, heavy, 4);
    assert_eq!(budget.charges(heavy), Some(4));
    let light_registration = budget.register(light, 1).expect("register");
    let light_active = light_registration.activate().expect("activate");
    // 1:1 of 8: floors 4/4, pool 0; the held four charges sit exactly on the floor.
    assert_eq!(budget.quota(heavy), Some(4));
    assert_eq!(budget.quota(light), Some(4));
    // Reweight toward the light key: floors 1/6, pool 1; the running stream is not revoked,
    // so the pool counter (3 above the new floor of 1) temporarily exceeds the pool of 1.
    budget.reweight(light, 5).expect("reweight");
    assert_eq!(budget.quota(heavy), Some(1));
    assert_eq!(budget.quota(light), Some(6));
    assert_eq!(budget.charges(heavy), Some(4), "the stream survives");
    assert_eq!(budget.test_pool(), (3, 1), "survivors may exceed the pool");
    assert_eq!(budget.total_charges(), 4);
    // Releasing the held guards frees the temporary over-pool occupancy exactly.
    drop(held);
    assert_eq!(budget.test_pool(), (0, 1));
    let heavy_guards = take_all(&budget, heavy, 1);
    let light_guards = take_all(&budget, light, 6);
    assert_eq!(budget.total_charges(), 7);
    drop(heavy_guards);
    drop(light_guards);
    drop(light_active);
    drop(heavy_active);
    drop(light_registration);
    drop(heavy_registration);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn restored_floor_room_admits_directly_and_clears_the_demand() {
    let budget = capped(5);
    let head = key(20);
    let big = key(18);
    let other = key(19);
    // The head key is active but never opens: its unused floor share keeps the program
    // total below the cap while the pool is full, so `big`'s refusal below is a genuine
    // pool refusal that records demand. Weights 2:1:1 over five: `big` and `other` each
    // hold one floor charge and `other` takes the single pool slot (pool state (1, 1)).
    let head_registration = budget.register(head, 2).expect("register head");
    let head_active = head_registration.activate().expect("activate head");
    let big_registration = budget.register(big, 1).expect("register");
    let other_registration = budget.register(other, 1).expect("register");
    let big_active = big_registration.activate().expect("activate");
    let other_active = other_registration.activate().expect("activate");
    let now = Instant::now();
    assert_eq!(budget.quota(big), Some(1));
    assert_eq!(budget.quota(other), Some(1));
    // Both identities saturate their floors and `other` takes the single pool slot
    // directly (a free pool with no fresh demanders admits the first OPEN).
    let big_floors = take_all(&budget, big, 1);
    let other_floors = take_all(&budget, other, 1);
    let other_pool = take_pool(&budget, other, now);
    assert_eq!(budget.test_pool(), (1, 1));
    // `big` sits exactly on its floor with the pool full while the total still has room
    // (the head key's two floor slots): the refusal is typed and records its demand.
    assert!(matches!(
        budget.try_charge_at(big, now),
        Err(BudgetError::LimitReached)
    ));
    assert!(budget.test_demand_at(big).is_some(), "demand is recorded");
    // The reweight moves the floors to head 1, `big` 2, `other` 0, pool 2; the running
    // charges are never revoked, so `other` now sits two above its floor of 0 (pool state
    // (2, 2)) and `big` gains one slot of floor room. The demand record of `big` persists
    // across the rebalance.
    budget.reweight(big, 3).expect("reweight");
    assert_eq!(budget.quota(big), Some(2));
    assert_eq!(budget.quota(other), Some(0));
    assert_eq!(budget.test_pool(), (2, 2), "the survivor sits at the pool");
    assert!(budget.test_demand_at(big).is_some());
    // Releasing `other`'s pool guard first: that charge sat above `other`'s floor of 0,
    // so the pool counter drops with it and one program slot frees.
    drop(other_pool);
    assert_eq!(budget.test_pool(), (1, 2));
    assert_eq!(budget.total_charges(), 2);
    // `big` is admitted straight through its restored floor room — no pool grant exists
    // here — and taking the slot clears its demand record.
    let big_floor = budget
        .try_charge_at(big, now)
        .expect("floor room serves big");
    assert_eq!(budget.charges(big), Some(2));
    assert_eq!(budget.total_charges(), 3);
    assert_eq!(budget.test_pool(), (1, 2));
    assert!(budget.test_demand_at(big).is_none(), "demand is cleared");
    // Releasing the sole remaining `other_floors` guard: that was `other`'s last charge
    // (1 -> 0), above its floor of 0, so the pool counter drops with it (pool state
    // (0, 2)) and one program slot frees.
    let mut other_guards = other_floors;
    drop(other_guards.pop());
    assert_eq!(budget.total_charges(), 2);
    // `other`'s retry — a zero-floor key with no fresh demanders of its own — is a pool
    // admission that takes a free pool slot directly: its charge rises 0 -> 1 (pool state
    // (1, 2), program total 3).
    let other_pool_retry = budget
        .try_charge_at(other, now)
        .expect("the free pool serves the zero-floor key");
    assert_eq!(budget.charges(other), Some(1));
    assert_eq!(budget.test_pool(), (1, 2));
    drop((big_floor, other_pool_retry, other_guards, big_floors));
    drop(other_active);
    drop(big_active);
    drop(head_active);
    drop(head_registration);
    drop(other_registration);
    drop(big_registration);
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
