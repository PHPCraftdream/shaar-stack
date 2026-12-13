//! Observable tests of the floor/pool scheduler: exact integral shares with an empty pool,
//! membership recomputation before releases, bounded pool occupancy, generation-isolated
//! restarts, exact round-robin pool rotation under sustained equal demand with an idle fourth
//! key toggling across releases, work-conserving use of free capacity by a sole demanding key,
//! rebalance survival of running streams, restored floor room admitting directly while
//! preserving demand, demand-preserving floor grants with a fresh-lower-pass pool reclaim, and
//! the corrected equal-weight floor expectation. Rotation loops and every demand-recording
//! assertion run on explicit pinned `Instant`s.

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
    let fresh_two = budget
        .try_charge(only)
        .expect("second charge after restart");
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
    assert_eq!(
        budget.test_pool(),
        (1, 1),
        "the peak never exceeded the pool"
    );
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
    let (first, _admission) = budget
        .try_charge_at(keys[0], now)
        .expect("the free pool admits");
    let (second, _admission) = budget
        .try_charge_at(keys[1], now)
        .expect("the free pool admits");
    assert_eq!(budget.test_pool(), (2, 2));
    assert_eq!(budget.total_charges(), 2);
    assert!(matches!(
        budget.try_charge_at(keys[2], now),
        Err(BudgetError::LimitReached)
    ));
    assert!(
        budget.test_demand_at(keys[2]).is_some(),
        "demand is recorded"
    );
    // Release one slot: the recorded demand of keys[2] (pass zero) takes the freed slot
    // on the retry, and taking the slot clears the demand record again.
    drop(first);
    assert_eq!(budget.test_pool(), (1, 2));
    let (guard, _admission) = budget
        .try_charge_at(keys[2], now)
        .expect("the recorded demand takes the freed slot");
    assert_eq!(budget.charges(keys[2]), Some(1));
    assert_eq!(budget.test_pool(), (2, 2));
    assert_eq!(budget.total_charges(), 2);
    assert!(
        budget.test_demand_at(keys[2]).is_none(),
        "demand is cleared"
    );
    drop((guard, second));
    drop(activations);
    drop(registrations);
    drop(head_active);
    drop(head_registration);
    assert_eq!(budget.total_charges(), 0);
}

/// Sustained-equality core shared by the plain rotation and the idle-toggle rotation: three
/// equal keys over two pool slots on a total of 2 (so a saturated pool is also a saturated
/// program total — under the qualifying-cause rule every loser refusal still records demand),
/// one release per round with every contender retried, and an exact round-robin — all on the
/// one pinned `now`. Every retried loser refuses with the pool full again, so its demand
/// record is refreshed and the minimum-pass front stays complete and deterministic.
fn rotate_three_equal_keys(
    budget: &Budget,
    keys: &[[u8; 32]; 3],
    rounds: u32,
    now: Instant,
) -> [u32; 3] {
    // The pool is free and no fresh demanders exist: the first two OPENs take both slots
    // directly (the helper only retries after a refusal).
    let mut held = vec![
        take_pool(budget, keys[0], now),
        take_pool(budget, keys[1], now),
    ];
    // keys[2] refuses with the pool full — a qualifying cause that records demand — while
    // the two served keys hold no demand of their own.
    assert!(matches!(
        budget.try_charge_at(keys[2], now),
        Err(BudgetError::LimitReached)
    ));
    assert!(
        budget.test_demand_at(keys[2]).is_some(),
        "demand is recorded"
    );
    assert!(budget.test_demand_at(keys[0]).is_none());
    assert!(budget.test_demand_at(keys[1]).is_none());
    let mut turns = [0_u32; 3];
    for round in 0..rounds {
        // Release the oldest held stream (FIFO); the freed slot is immediately free.
        drop(held.remove(0));
        // Retry EVERY contender: exactly one slot is free, so exactly one key succeeds and
        // each loser's refusal refreshes its demand under the re-saturated pool.
        let mut served = None;
        for (index, key) in keys.iter().enumerate() {
            match budget.try_charge_at(*key, now) {
                Ok((guard, _admission)) => {
                    assert!(served.is_none(), "at most one admission per release");
                    served = Some((index, guard));
                }
                Err(BudgetError::LimitReached) => {}
                Err(other) => panic!("unexpected budget error: {other:?}"),
            }
        }
        let (index, guard) = served.expect("a freed slot serves a demanding key");
        // Exact hand-traced order (equal strides of s = 2^64, ties by ascending key bytes;
        // the pool front is the minimum (pass, key) over fresh demand records): the setup
        // leaves passes s/s/0 with keys[2] holding the only fresh demand record (pass 0),
        // so round 0 goes to keys[2]. Round 1: keys[0] wins the tie vs keys[1] at pass s;
        // round 2: keys[1] wins, with keys[2]'s refusal re-recording demand at pass s.
        // Round 3: keys[2] wins (pass s vs keys[0]/keys[1] at 2s); round 4 keys[0];
        // round 5 keys[1]; round 6 keys[2]. From round 3 onward the steady cycle is
        // keys[2], keys[0], keys[1], and the exact formula keys[(round + 2) % 3] holds
        // for ALL rounds, repeated through round 29.
        let expected = ((round + 2) % 3) as usize;
        assert_eq!(index, expected, "exact rotation order");
        turns[index] += 1;
        held.push(guard);
        assert!(budget.test_pool().0 <= 2, "the pool counter stays bounded");
        assert_eq!(
            budget.test_pool().0,
            held.len() as u64,
            "the pool counter equals the outstanding pool guards"
        );
        assert_eq!(budget.total_charges(), 2, "the global bound stays full");
    }
    turns
}

#[test]
fn three_equal_demanding_keys_rotate_the_pool_per_release() {
    let budget = capped(2);
    let keys = [key(6), key(7), key(8)];
    // Total 2 with exactly three equal-weight keys and no head key: every floor rounds to
    // zero and the whole total is the shared pool, so a saturated pool is also a saturated
    // program total — the qualifying-cause rule keeps the refusals recording demand, which
    // keeps the rotation exact.
    let registrations: Vec<_> = keys
        .iter()
        .map(|&k| budget.register(k, 1).expect("register"))
        .collect();
    let activations: Vec<_> = registrations
        .iter()
        .map(|reg| reg.activate().expect("activate"))
        .collect();
    for key in &keys {
        assert_eq!(budget.quota(*key), Some(0), "every floor rounds to zero");
    }
    assert_eq!(budget.test_pool(), (0, 2));
    // Hand derivation: equal strides (s = 2^64 each) with a refreshed loser-demand front
    // give the exact order keys[(r+2)%3] (first five wins: 2,0,1,2,0), so each of the 30
    // rounds serves exactly ten wins per key: 30 served grants plus the 2 setup grants.
    let now = Instant::now();
    let rounds = 30_u32;
    let turns = rotate_three_equal_keys(&budget, &keys, rounds, now);
    for count in turns {
        assert_eq!(count, rounds / 3, "exact equal share: {turns:?}");
    }
    assert_eq!(turns.iter().sum::<u32>(), rounds);
    drop(activations);
    drop(registrations);
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn an_idle_fourth_key_toggles_across_releases_without_erasing_rotation() {
    let budget = capped(2);
    let keys = [key(6), key(7), key(8)];
    let idle = key(9);
    // Total 2 with three equal keys plus the idle fourth key: weights 1:1:1:1 over the
    // active membership give every contender (and the idle key) floor 0, so the whole
    // total is the shared pool and saturated-pool refusals keep recording demand.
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
    // Replay the sustained-equality core with an activate/deactivate cycle of the idle
    // fourth key before every release: activation joins at the active minimum pass and
    // deactivation removes only the idle key's own (empty) demand, so the contender
    // passes, demand records, and the exact ascending cycle survive the toggles.
    let now = Instant::now();
    let rounds = 30_u32;
    let mut held = vec![
        take_pool(&budget, keys[0], now),
        take_pool(&budget, keys[1], now),
    ];
    assert!(matches!(
        budget.try_charge_at(keys[2], now),
        Err(BudgetError::LimitReached)
    ));
    let mut turns = [0_u32; 3];
    for round in 0..rounds {
        // The toggle: activate, then deactivate the idle identity before the release.
        drop(idle_registration.activate().expect("activate idle"));
        drop(held.remove(0));
        let mut served = None;
        for (index, key) in keys.iter().enumerate() {
            match budget.try_charge_at(*key, now) {
                Ok((guard, _admission)) => {
                    assert!(served.is_none(), "at most one admission per release");
                    served = Some((index, guard));
                }
                Err(BudgetError::LimitReached) => {}
                Err(other) => panic!("unexpected budget error: {other:?}"),
            }
        }
        let (index, guard) = served.expect("a freed slot serves a demanding key");
        // Same exact formula keys[(r+2)%3] as the plain rotation — the idle key joins at
        // the active minimum pass and leaves only its own empty demand behind, so passes,
        // demand records, and the rotation survive the toggles.
        let expected = ((round + 2) % 3) as usize;
        assert_eq!(index, expected, "exact rotation order across toggles");
        turns[index] += 1;
        held.push(guard);
        assert!(budget.test_pool().0 <= 2, "the pool counter stays bounded");
        assert_eq!(
            budget.test_pool().0,
            held.len() as u64,
            "the pool counter equals the outstanding pool guards"
        );
        assert_eq!(budget.total_charges(), 2, "the global bound stays full");
    }
    for count in turns {
        assert_eq!(
            count,
            rounds / 3,
            "exact equal share across toggles: {turns:?}"
        );
    }
    drop(held);
    drop(idle_registration);
    drop(activations);
    drop(registrations);
    assert_eq!(budget.total_charges(), 0);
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
fn restored_floor_room_admits_directly_and_preserves_the_demand() {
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
    // here — and a floor grant takes no pool slot, so its demand record is preserved.
    let (big_floor, _admission) = budget
        .try_charge_at(big, now)
        .expect("floor room serves big");
    assert_eq!(budget.charges(big), Some(2));
    assert_eq!(budget.total_charges(), 3);
    assert_eq!(budget.test_pool(), (1, 2));
    assert!(
        budget.test_demand_at(big).is_some(),
        "a floor grant preserves demand"
    );
    // Releasing the sole remaining `other_floors` guard: that was `other`'s last charge
    // (1 -> 0), above its floor of 0, so the pool counter drops with it (pool state
    // (0, 2)) and one program slot frees.
    let mut other_guards = other_floors;
    drop(other_guards.pop());
    assert_eq!(budget.total_charges(), 2);
    // `other`'s retry runs exactly one second after `big`'s demand stamp: the record is
    // stale (the freshness predicate is age < 1 s), so it is pruned lazily by this very
    // admission and cannot block the zero-floor key, which then takes a free pool slot
    // directly (pool state (1, 2), program total 3).
    let later = now + Duration::from_millis(1000);
    let (other_pool_retry, _admission) = budget
        .try_charge_at(other, later)
        .expect("the free pool serves the zero-floor key");
    assert_eq!(budget.charges(other), Some(1));
    assert_eq!(budget.test_pool(), (1, 2));
    assert!(
        budget.test_demand_at(big).is_none(),
        "the stale record was pruned lazily"
    );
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
fn a_floor_grant_preserves_demand_and_a_fresh_lower_pass_reclaims_the_pool() {
    let budget = capped(5);
    let a = key(30);
    let b = key(31);
    let a_registration = budget.register(a, 3).expect("register");
    let b_registration = budget.register(b, 1).expect("register");
    let a_active = a_registration.activate().expect("activate");
    let b_active = b_registration.activate().expect("activate");
    let now = Instant::now();
    // Weights 3:1 over five: floors floor(15/4) = 3 and floor(5/4) = 1, pool = 5 - 4 = 1.
    assert_eq!(budget.quota(a), Some(3));
    assert_eq!(budget.quota(b), Some(1));
    // Stage 1 — A holds its three floor charges, B its one floor charge plus the single
    // pool slot: the program total sits full at 5 and the pool state is (1, 1).
    let mut a_floors = take_all(&budget, a, 3);
    let b_floor = budget.try_charge(b).expect("the B floor share");
    let b_pool = take_pool(&budget, b, now);
    assert_eq!(budget.total_charges(), 5);
    assert_eq!(budget.test_pool(), (1, 1));
    // Stage 2 — A refuses above its full floor: the pool is full, which qualifies even
    // though the total is also full, so a fresh demand record stamped at pass 0 appears.
    assert!(matches!(
        budget.try_charge_at(a, now),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(budget.test_demand_at(a), Some(now));
    // Stage 3 — drop and refill one A floor charge: the drop releases only its own total
    // charge (the three charges sat exactly on the floor, so the pool counter is untouched),
    // and the refill is a pure floor admission that must NOT clear the demand record.
    drop(a_floors.pop());
    assert_eq!(budget.charges(a), Some(2));
    assert_eq!(budget.total_charges(), 4);
    assert_eq!(budget.test_pool(), (1, 1));
    let (refilled, _admission) = budget
        .try_charge_at(a, now)
        .expect("the restored floor room serves A");
    assert_eq!(budget.charges(a), Some(3));
    assert_eq!(budget.total_charges(), 5);
    assert_eq!(
        budget.test_demand_at(a),
        Some(now),
        "a floor grant preserves demand"
    );
    // Stage 4 — B releases the pool slot (its charge sat above B's floor of 1, so the pool
    // counter drops with it) and then attempts to retake it: B's pass advanced one full
    // stride (2^64) through the earlier pool grant while A's fresh demand sits at pass 0,
    // so B loses the minimum-pass comparison — a qualifying refusal that records B's own
    // demand and leaves the slot free.
    drop(b_pool);
    assert_eq!(budget.test_pool(), (0, 1));
    assert_eq!(budget.total_charges(), 4);
    assert!(matches!(
        budget.try_charge_at(b, now),
        Err(BudgetError::LimitReached)
    ));
    assert_eq!(budget.test_demand_at(b), Some(now));
    assert_eq!(
        budget.test_pool(),
        (0, 1),
        "the lost comparison leaves the slot free"
    );
    // Stage 5 — A takes the pool: the candidate's own record is skipped, so the front is
    // B's advanced pass and A's pass-0 demand wins the comparison outright. The pool grant
    // clears A's demand record; B's remains recorded.
    let (a_pool, _admission) = budget
        .try_charge_at(a, now)
        .expect("the fresh lower pass reclaims the pool");
    assert_eq!(budget.charges(a), Some(4));
    assert_eq!(budget.total_charges(), 5);
    assert_eq!(budget.test_pool(), (1, 1));
    assert!(
        budget.test_demand_at(a).is_none(),
        "the pool grant clears A's demand"
    );
    assert!(
        budget.test_demand_at(b).is_some(),
        "B's demand record remains"
    );
    drop((a_pool, refilled, b_floor, a_floors));
    drop(b_active);
    drop(a_active);
    drop(b_registration);
    drop(a_registration);
    assert_eq!(budget.total_charges(), 0);
}
