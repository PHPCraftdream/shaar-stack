//! Acceptance tests of the pure stream budget registry: exact quota arithmetic, generation
//! accounting, RAII reservations and concurrent admission without any socket, sleep or runtime.

use std::sync::{Arc, Barrier};

use super::{Admission, Budget, BudgetError};

fn key(seed: u8) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    bytes[0] = seed;
    bytes
}

fn capped(total: u32) -> Budget {
    Budget::new(Some(total)).expect("valid capped total")
}

fn take_all(budget: &Budget, key: [u8; 32], count: u32) -> Vec<super::ChargeGuard> {
    (0..count)
        .map(|_| budget.try_charge(key).expect("charge within quota"))
        .collect()
}

#[test]
fn weighted_shares_conserve_total_independent_of_registration_order() {
    let heavy = key(1);
    let light = key(2);
    // The fixed heavy/light identities keep weights 3 and 1; only the registration order flips.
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
        assert_eq!(budget.quota(heavy), Some(6));
        assert_eq!(budget.quota(light), Some(2));
        let heavy_guards = take_all(&budget, heavy, 6);
        let light_guards = take_all(&budget, light, 2);
        assert!(matches!(
            budget.try_charge(heavy),
            Err(BudgetError::LimitReached)
        ));
        assert!(matches!(
            budget.try_charge(light),
            Err(BudgetError::LimitReached)
        ));
        assert_eq!(budget.total_charges(), 8);
        drop(heavy_guards);
        drop(light_guards);
        assert_eq!(budget.total_charges(), 0);
        drop(activations);
        drop(registrations);
    }
}

#[test]
fn single_key_receives_the_whole_total() {
    let budget = capped(8);
    let only = key(9);
    let registration = budget.register(only, 1).expect("register");
    let activation = registration.activate().expect("activate");
    assert_eq!(budget.quota(only), Some(8));
    let guards = take_all(&budget, only, 8);
    assert!(matches!(
        budget.try_charge(only),
        Err(BudgetError::LimitReached)
    ));
    drop(guards);
    assert!(budget.try_charge(only).is_ok());
    drop(activation);
    drop(registration);
}

#[test]
fn more_keys_than_slots_leaves_zero_quota_keys_refused() {
    let budget = capped(2);
    let keys = [key(3), key(4), key(5)];
    let registrations: Vec<_> = keys
        .iter()
        .map(|&k| budget.register(k, 1).expect("register"))
        .collect();
    // Every activation is retained for the whole assertion scope: binding them inside the loop
    // would drop each guard at the end of its iteration.
    let activations: Vec<_> = registrations
        .iter()
        .map(|reg| reg.activate().expect("activate"))
        .collect();
    assert_eq!(budget.quota(keys[0]), Some(1));
    assert_eq!(budget.quota(keys[1]), Some(1));
    assert_eq!(budget.quota(keys[2]), Some(0));
    let first_guards = take_all(&budget, keys[0], 1);
    let second_guards = take_all(&budget, keys[1], 1);
    assert!(matches!(
        budget.try_charge(keys[2]),
        Err(BudgetError::LimitReached)
    ));
    drop(first_guards);
    drop(second_guards);
    drop(activations);
    drop(registrations);
    // A single slot shared by three equal keys gives one key everything.
    let budget = capped(1);
    let registrations: Vec<_> = keys
        .iter()
        .map(|&k| budget.register(k, 1).expect("register"))
        .collect();
    let activations: Vec<_> = registrations
        .iter()
        .map(|reg| reg.activate().expect("activate"))
        .collect();
    assert_eq!(budget.quota(keys[0]), Some(1));
    assert_eq!(budget.quota(keys[1]), Some(0));
    assert_eq!(budget.quota(keys[2]), Some(0));
    drop(activations);
    drop(registrations);
}

#[test]
fn leftover_ties_break_by_ascending_key_bytes() {
    let budget = capped(4);
    let keys = [key(30), key(10), key(20)];
    let registrations: Vec<_> = keys
        .iter()
        .map(|&k| budget.register(k, 1).expect("register"))
        .collect();
    let activations: Vec<_> = registrations
        .iter()
        .map(|reg| reg.activate().expect("activate"))
        .collect();
    // Floors 1, 1, 1 with one leftover slot; the smallest key bytes win the tie.
    assert_eq!(budget.quota(keys[1]), Some(2));
    assert_eq!(budget.quota(keys[2]), Some(1));
    assert_eq!(budget.quota(keys[0]), Some(1));
    drop(activations);
    drop(registrations);
}

#[test]
fn zero_weight_and_sum_overflow_are_rejected_without_mutation() {
    let budget = capped(8);
    let first = key(6);
    let refused = key(7);
    let first_registration = budget.register(first, u32::MAX - 1).expect("register");
    let refused_registration = budget.register(refused, 1).expect("register");
    assert!(matches!(
        budget.register(refused, 0),
        Err(BudgetError::ZeroWeight)
    ));
    assert!(matches!(
        budget.register(refused, 3),
        Err(BudgetError::ConflictingWeight)
    ));
    assert!(matches!(
        budget.register(first, u32::MAX),
        Err(BudgetError::ConflictingWeight)
    ));
    assert!(matches!(
        budget.try_charge(refused),
        Err(BudgetError::NotActive)
    ));
    assert_eq!(budget.quota(refused), Some(0));
    assert_eq!(budget.charges(first), Some(0));
    // An invalid reweight leaves the state untouched.
    assert_eq!(budget.reweight(refused, 0), Err(BudgetError::ZeroWeight));
    assert_eq!(
        budget.reweight(first, u32::MAX),
        Err(BudgetError::WeightSumOverflow)
    );
    budget.reweight(first, 3).expect("valid reweight");
    let first_active = first_registration.activate().expect("activate");
    let refused_active = refused_registration.activate().expect("activate");
    assert_eq!(budget.quota(first), Some(6));
    assert_eq!(budget.quota(refused), Some(2));
    drop(first_active);
    drop(refused_active);
    drop(first_registration);
    drop(refused_registration);
}

#[test]
fn duplicate_activations_share_one_account_and_late_guards_release_only_the_global_charge() {
    let budget = capped(8);
    let shared = key(11);
    let registration = budget.register(shared, 2).expect("register");
    let first = registration.activate().expect("first activation");
    let guard = budget.try_charge(shared).expect("charge");
    let second = registration
        .clone()
        .activate()
        .expect("duplicate activation");
    // A duplicate registration with a conflicting weight must not touch the live identity.
    assert!(matches!(
        budget.register(shared, 3),
        Err(BudgetError::ConflictingWeight)
    ));
    drop(first);
    assert!(budget.try_charge(shared).is_ok());
    drop(second);
    assert!(matches!(
        budget.try_charge(shared),
        Err(BudgetError::NotActive)
    ));
    // The last activation dropped: the per-key usage of the old generation is cleared,
    // but its live guard keeps its charge in the program total until the guard drops.
    assert_eq!(budget.charges(shared), Some(0));
    assert_eq!(budget.total_charges(), 1);
    // Restart the identity; a new charge must coexist with the old guard's outstanding
    // global charge, while the late old guard can never debit the new generation.
    let restarted = registration.clone().activate().expect("reactivation");
    let restarted_guard = budget.try_charge(shared).expect("charge after restart");
    assert_eq!(budget.charges(shared), Some(1));
    assert_eq!(budget.total_charges(), 2);
    // Dropping the old-generation guard releases only its own global charge; the
    // restarted generation's accounting is untouched.
    drop(guard);
    assert_eq!(budget.charges(shared), Some(1));
    assert_eq!(budget.total_charges(), 1);
    drop(restarted_guard);
    drop(restarted);
    // The registration still holds the account: per-key usage reads zero while the
    // identity stays live.
    assert_eq!(budget.charges(shared), Some(0));
    drop(registration);
    // Final teardown: the account is pruned, not merely reset to zero usage.
    assert_eq!(budget.total_charges(), 0);
    assert_eq!(budget.charges(shared), None);
    assert!(matches!(
        budget.try_charge(shared),
        Err(BudgetError::NotRegistered)
    ));
}

#[test]
fn dropped_unstarted_registration_returns_its_weight_reservation() {
    let budget = capped(8);
    let big = key(40);
    let registration = budget.register(big, u32::MAX).expect("register max weight");
    drop(registration);
    let other = key(41);
    // The reservation was returned: a weight whose checked sum would overflow against the
    // unreturned u32::MAX reservation now registers successfully.
    let other_registration = budget.register(other, 1).expect("reservation returned");
    assert!(matches!(
        budget.register(big, u32::MAX),
        Err(BudgetError::WeightSumOverflow)
    ));
    drop(other_registration);
    // With every registration dropped, the full maximum fits again.
    let registration = budget.register(big, u32::MAX).expect("re-register");
    let activation = registration.activate().expect("activate");
    drop(activation);
    drop(registration);
}

#[test]
fn registration_drop_while_active_preserves_reservation_until_last_activation() {
    let budget = capped(8);
    let shared = key(42);
    let other = key(43);
    let registration = budget.register(shared, u32::MAX).expect("register");
    let activation = registration.activate().expect("activate");
    // Drop every registration while the identity stays active.
    let second_registration = registration.clone();
    drop(registration);
    drop(second_registration);
    // The active account keeps its reservation: the checked sum is still full.
    assert!(matches!(
        budget.register(other, 1),
        Err(BudgetError::WeightSumOverflow)
    ));
    drop(activation);
    // The last activation dropped with no registrations left releases the reservation.
    let other_registration = budget.register(other, 1).expect("reservation returned");
    drop(other_registration);
}

#[test]
fn reweight_changes_new_admission_only_and_release_restores_it() {
    let budget = capped(8);
    let heavy = key(12);
    let light = key(13);
    let heavy_registration = budget.register(heavy, 1).expect("register");
    let heavy_active = heavy_registration.activate().expect("activate");
    assert_eq!(budget.quota(heavy), Some(8));
    let held = take_all(&budget, heavy, 8);
    // Eight charges are live; activating a second key never cuts them.
    let light_registration = budget.register(light, 1).expect("register");
    let light_active = light_registration.activate().expect("activate");
    assert_eq!(budget.quota(heavy), Some(4));
    assert_eq!(budget.quota(light), Some(4));
    assert_eq!(budget.charges(heavy), Some(8));
    assert!(matches!(
        budget.try_charge(heavy),
        Err(BudgetError::LimitReached)
    ));
    assert!(matches!(
        budget.try_charge(light),
        Err(BudgetError::LimitReached)
    ));
    // Reweight toward the light key; the held charges survive untouched.
    budget.reweight(light, 3).expect("reweight");
    assert_eq!(budget.quota(heavy), Some(2));
    assert_eq!(budget.quota(light), Some(6));
    assert_eq!(budget.charges(heavy), Some(8));
    assert!(matches!(
        budget.try_charge(light),
        Err(BudgetError::LimitReached)
    ));
    // Releasing every held guard restores admission under the new weights.
    drop(held);
    assert_eq!(budget.total_charges(), 0);
    let heavy_guards = take_all(&budget, heavy, 2);
    let light_guards = take_all(&budget, light, 6);
    assert!(matches!(
        budget.try_charge(heavy),
        Err(BudgetError::LimitReached)
    ));
    assert!(matches!(
        budget.try_charge(light),
        Err(BudgetError::LimitReached)
    ));
    drop(heavy_guards);
    drop(light_guards);
    drop(light_active);
    drop(heavy_active);
    drop(light_registration);
    drop(heavy_registration);
}

#[test]
fn uncapped_mode_holds_more_than_512_charges() {
    let budget = Budget::new(None).expect("valid uncapped total");
    let only = key(14);
    let registration = budget.register(only, 1).expect("register");
    let activation = registration.activate().expect("activate");
    let guards = take_all(&budget, only, 600);
    assert_eq!(budget.charges(only), Some(600));
    drop(guards);
    assert_eq!(budget.total_charges(), 0);
    drop(activation);
    drop(registration);
}

#[test]
fn sealed_budget_refuses_a_late_total_change() {
    let budget = capped(8);
    let only = key(15);
    let registration = budget.register(only, 1).expect("register");
    budget.set_total(Some(16)).expect("total before activation");
    let activation = registration.activate().expect("activate");
    assert_eq!(budget.set_total(None), Err(BudgetError::InvalidTotal));
    assert_eq!(budget.set_total(Some(0)), Err(BudgetError::InvalidTotal));
    assert_eq!(budget.set_total(Some(4)), Err(BudgetError::InvalidTotal));
    assert_eq!(budget.quota(only), Some(16));
    drop(activation);
    drop(registration);
}

#[test]
fn concurrent_charge_drop_and_membership_changes_stay_within_total() {
    let budget = Arc::new(capped(8));
    let heavy = key(16);
    let light = key(17);
    let changer = key(18);
    let heavy_registration = budget.register(heavy, 3).expect("register");
    let light_registration = budget.register(light, 1).expect("register");
    let changer_registration = budget.register(changer, 1).expect("register");
    let heavy_active = heavy_registration.activate().expect("activate");
    let light_active = light_registration.activate().expect("activate");
    let start = Arc::new(Barrier::new(5));
    let workers: Vec<_> = (0..4)
        .map(|i| {
            let budget = Arc::clone(&budget);
            let start = Arc::clone(&start);
            let key = if i % 2 == 0 { heavy } else { light };
            std::thread::spawn(move || {
                start.wait();
                for _ in 0..200 {
                    if let Ok(guard) = budget.try_charge(key) {
                        // While this guard is live, the registry's aggregate counter must
                        // reflect every membership change yet never exceed the total. The
                        // registry counter is the only oracle: a separate `live`/`peak`
                        // pair of atomics can observe a transient peak above the total
                        // because a guard's drop debits the registry before the releasing
                        // thread's atomic decrement becomes visible to a concurrent acquirer.
                        assert!(budget.total_charges() <= 8);
                        drop(guard);
                    }
                    assert!(matches!(
                        budget.try_charge(key),
                        Ok(_) | Err(BudgetError::LimitReached)
                    ));
                }
            })
        })
        .collect();
    let controller = {
        let budget = Arc::clone(&budget);
        let changer_registration = changer_registration.clone();
        let start = Arc::clone(&start);
        std::thread::spawn(move || {
            start.wait();
            for round in 0..100 {
                let activation = changer_registration.activate().expect("activate changer");
                budget
                    .reweight(changer, 1 + (round % 3) as u32)
                    .expect("reweight");
                drop(budget.try_charge(changer).ok());
                // Dropping the activation deactivates the changer; guards of its former
                // generation release only their global charge, never the new generation's
                // account usage.
                drop(activation);
            }
        })
    };
    for worker in workers {
        worker.join().expect("worker thread");
    }
    controller.join().expect("controller thread");
    assert_eq!(budget.total_charges(), 0);
    assert_eq!(budget.charges(heavy), Some(0));
    assert_eq!(budget.charges(light), Some(0));
    drop(light_active);
    drop(heavy_active);
    drop(light_registration);
    drop(heavy_registration);
    drop(changer_registration);
}

#[test]
fn reweight_of_a_deactivated_account_without_registrations_is_not_registered() {
    let budget = capped(8);
    let only = key(19);
    let registration = budget.register(only, 2).expect("register");
    let activation = registration.activate().expect("activate");
    drop(activation);
    drop(registration);
    // Registration handles are gone and the identity is inactive: the reservation was
    // returned, so a reweight must not silently create a new reservation.
    assert_eq!(budget.reweight(only, 4), Err(BudgetError::NotRegistered));
    // Re-registering with the original weight still works, and an active account with zero
    // registration handles keeps its reservation and remains reweightable.
    let registration = budget.register(only, 2).expect("re-register");
    let activation = registration.activate().expect("activate");
    drop(registration);
    budget.reweight(only, 5).expect("reweight active account");
    assert_eq!(budget.quota(only), Some(8));
    drop(activation);
    // Once it deactivates with no registrations left, reweighting is refused again.
    assert_eq!(budget.reweight(only, 4), Err(BudgetError::NotRegistered));
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn zero_total_is_rejected_at_construction() {
    assert!(matches!(
        Budget::new(Some(0)),
        Err(BudgetError::InvalidTotal)
    ));
}

#[test]
fn a_released_key_may_return_with_another_weight() {
    let budget = capped(8);
    let only = key(20);
    drop(budget.register(only, 2).expect("register"));
    let registration = budget.register(only, 5).expect("released key returns");
    let activation = registration.activate().expect("activate");
    assert_eq!(budget.quota(only), Some(8));
    assert!(matches!(
        budget.register(only, 2),
        Err(BudgetError::ConflictingWeight)
    ));
    drop(activation);
    drop(registration);
}

#[test]
fn has_room_mirrors_try_charge_and_never_takes_a_charge() {
    let budget = capped(4);
    let first = key(30);
    let second = key(31);
    assert!(!budget.has_room(first), "an unregistered key has no room");
    let registration = budget.register(first, 1).expect("register");
    assert!(!budget.has_room(first), "an inactive key has no room");
    let other = budget.register(second, 1).expect("register");
    let activation = registration.activate().expect("activate");
    let other_activation = other.activate().expect("activate");
    assert_eq!(budget.quota(first), Some(2));
    assert!(budget.has_room(first));
    assert_eq!(budget.total_charges(), 0, "the probe takes no charge");
    let held = take_all(&budget, first, 2);
    assert!(!budget.has_room(first), "at the key quota");
    assert!(matches!(
        budget.try_charge(first),
        Err(BudgetError::LimitReached)
    ));
    assert!(budget.has_room(second), "the other key keeps its share");
    drop(held);
    assert!(budget.has_room(first), "release returns the room");
    assert_eq!(budget.total_charges(), 0);
    let uncapped = Budget::new(None).expect("uncapped");
    let third = key(32);
    let third_registration = uncapped.register(third, 1).expect("register");
    assert!(!uncapped.has_room(third), "membership still applies");
    let third_activation = third_registration.activate().expect("activate");
    assert!(uncapped.has_room(third), "uncapped mode has room");
    drop((third_activation, third_registration));
    drop((other_activation, activation, other, registration));
}

#[test]
fn counted_charge_reports_exact_admission_classification() {
    let budget = capped(4);
    let only = key(33);
    let registration = budget.register(only, 4).expect("register");
    let activation = registration.activate().expect("activate");
    assert_eq!(budget.quota(only), Some(4));
    let (first_guard, first) = budget.try_charge_counted(only).expect("first charge");
    assert_eq!(
        first,
        Admission {
            before: 0,
            quota: 4
        }
    );
    let (second_guard, second) = budget.try_charge_counted(only).expect("second charge");
    assert_eq!(
        second,
        Admission {
            before: 1,
            quota: 4
        }
    );
    drop((first_guard, second_guard));
    let held: Vec<_> = (0..3)
        .map(|_| budget.try_charge(only).expect("charge within quota"))
        .collect();
    let (last_guard, last) = budget.try_charge_counted(only).expect("fourth charge");
    assert_eq!(
        last,
        Admission {
            before: 3,
            quota: 4
        }
    );
    assert!(matches!(
        budget.try_charge_counted(only),
        Err(BudgetError::LimitReached)
    ));
    drop(last_guard);
    drop(held);
    drop(activation);
    drop(registration);
    // An uncapped total reports the effective uncapped limit as the quota, so the caller's
    // `before >= soft.min(quota)` classification keys off the soft threshold, never zero.
    let uncapped = Budget::new(None).expect("uncapped");
    let streaming = key(34);
    let uncapped_registration = uncapped.register(streaming, 1).expect("register");
    let uncapped_activation = uncapped_registration.activate().expect("activate");
    let (_, first_uncapped) = uncapped
        .try_charge_counted(streaming)
        .expect("uncapped charge");
    assert_eq!(first_uncapped.quota, u32::MAX);
    drop(uncapped_activation);
    drop(uncapped_registration);
}

#[test]
fn concurrent_counted_charges_produce_unique_before_values_within_quota() {
    let budget = Arc::new(capped(4));
    let only = key(35);
    let registration = budget.register(only, 4).expect("register");
    let activation = registration.activate().expect("activate");
    assert_eq!(budget.quota(only), Some(4));
    let attempts = 16;
    let start = Arc::new(Barrier::new(attempts as usize + 1));
    let workers: Vec<_> = (0..attempts)
        .map(|_| {
            let budget = Arc::clone(&budget);
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                budget.try_charge_counted(only)
            })
        })
        .collect();
    start.wait();
    let mut successes = Vec::new();
    let mut guards = Vec::new();
    let mut refusals = 0;
    for worker in workers {
        match worker.join().expect("worker thread") {
            Ok((guard, admission)) => {
                guards.push(guard);
                successes.push(admission);
            }
            Err(BudgetError::LimitReached) => refusals += 1,
            Err(error) => panic!("unexpected refusal: {error}"),
        }
    }
    assert_eq!(successes.len(), 4);
    assert_eq!(refusals, attempts - 4);
    let mut before: Vec<_> = successes.iter().map(|a| a.before).collect();
    before.sort_unstable();
    assert_eq!(before, [0, 1, 2, 3]);
    assert!(successes.iter().all(|a| a.quota == 4));
    assert_eq!(budget.total_charges(), 4);
    drop(guards);
    drop(successes);
    drop(activation);
    drop(registration);
    assert_eq!(budget.total_charges(), 0);
}
