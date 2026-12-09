//! Contract tests for the budget registry's account-removal (prune) behavior.

use super::{Admission, Budget, BudgetError};

/// A valid capped budget used by most tests.
fn capped(total: u32) -> Budget {
    Budget::new(Some(total)).expect("valid capped total")
}

fn key(byte: u8) -> [u8; 32] {
    [byte; 32]
}

#[test]
fn all_registrations_dropped_prunes_every_account() {
    let budget = capped(8);
    let mut handles = Vec::new();
    for i in 0..4u8 {
        let registration = budget.register(key(i), 1).expect("register");
        handles.push(registration);
    }
    let (accounts, weight_sum) = budget.test_state();
    assert_eq!(accounts, 4);
    assert_eq!(weight_sum, 4);
    handles.clear();
    let (accounts, weight_sum) = budget.test_state();
    assert_eq!(accounts, 0);
    assert_eq!(weight_sum, 0);
}

#[test]
fn live_activation_blocks_prune_until_deactivated_and_unregistered() {
    let budget = capped(8);
    let registration = budget.register(key(1), 2).expect("register");
    let activation = registration.activate().expect("activate");
    drop(registration);
    let (accounts, weight_sum) = budget.test_state();
    assert_eq!(accounts, 1);
    assert_eq!(weight_sum, 2);
    drop(activation);
    // Deactivation released the reservation because no registration handle remains.
    let (accounts, weight_sum) = budget.test_state();
    assert_eq!(accounts, 0);
    assert_eq!(weight_sum, 0);
    assert_eq!(budget.quota(key(1)), None);
}

#[test]
fn outstanding_charge_guard_defers_prune_until_guard_release() {
    let budget = capped(8);
    let registration = budget.register(key(1), 2).expect("register");
    let activation = registration.activate().expect("activate");
    let charge = budget.try_charge(key(1)).expect("charge");
    // Deactivate first so the only thing keeping the account alive is the guard.
    drop(activation);
    drop(registration);
    let (accounts, weight_sum) = budget.test_state();
    assert_eq!(accounts, 1);
    assert_eq!(weight_sum, 0);
    assert_eq!(budget.total_charges(), 1);
    drop(charge);
    let (accounts, weight_sum) = budget.test_state();
    assert_eq!(accounts, 0);
    assert_eq!(weight_sum, 0);
    assert_eq!(budget.total_charges(), 0);
}

/// Runs one full stale-guard cycle for the given drop order and asserts exact counters
/// after each guard drop, that the full quota charges again, and that nothing leaks.
fn stale_guard_cycle_for_order(budget: &Budget, drop_stale_first: bool) {
    let k = key(1);
    // G1 outlives the initial registration: the registration is dropped in this
    // scope, and only the outstanding charge guard keeps the account alive.
    let stale_guard = {
        let registration = budget.register(k, 8).expect("register");
        let first_activation = registration.activate().expect("activate");
        let stale_guard = budget.try_charge(k).expect("charge in generation 1");
        drop(first_activation);
        drop(registration);
        assert_eq!(budget.test_state(), (1, 0));
        stale_guard
    };
    let registration = budget.register(k, 8).expect("re-register");
    let second_activation = registration.activate().expect("reactivate");
    // Two current-generation charges stay live across the stale drop in the fresh-first
    // order; a single one suffices when the stale guard drops first.
    let extra_fresh_guard = if drop_stale_first {
        None
    } else {
        Some(budget.try_charge(k).expect("second charge in generation 2"))
    };
    let fresh_guard = budget.try_charge(k).expect("charge in generation 2");
    // Current-generation per-key charges: 1 when the stale drops first, 2 otherwise.
    let current_charges: u32 = if drop_stale_first { 1 } else { 2 };
    assert_eq!(budget.charges(k), Some(current_charges));
    assert_eq!(budget.total_charges(), u64::from(current_charges) + 1);

    let (first_guard, second_guard) = if drop_stale_first {
        (stale_guard, fresh_guard)
    } else {
        (fresh_guard, stale_guard)
    };
    drop(first_guard);
    if drop_stale_first {
        // The stale guard never debits the current generation: the fresh charge is
        // untouched and only its own global charge is released.
        assert_eq!(budget.charges(k), Some(1));
        assert_eq!(budget.total_charges(), 1);
    } else {
        // Dropping a fresh charge leaves the other fresh one and the stale global.
        assert_eq!(budget.charges(k), Some(1));
        assert_eq!(budget.total_charges(), 2);
    }
    drop(second_guard);
    // Exactly one guard debited the current generation; the stale drop releases only
    // its own global charge and nothing underflowed or leaked.
    if drop_stale_first {
        // The fresh guard was the only current-generation charge left.
        assert_eq!(budget.charges(k), Some(0));
        assert_eq!(budget.total_charges(), 0);
    } else {
        // The extra fresh guard and the stale global charge remain.
        assert_eq!(budget.charges(k), Some(1));
        assert_eq!(budget.total_charges(), 1);
    }
    drop(extra_fresh_guard);
    assert_eq!(budget.charges(k), Some(0));
    assert_eq!(budget.total_charges(), 0);

    // The retired generation left the new one clean, so the SAME live activation can
    // consume the ENTIRE quota: charge all eight units, then hit the limit.
    let (first_counted_guard, admission) = budget
        .try_charge_counted(k)
        .expect("full quota available again");
    assert_eq!(
        admission,
        Admission {
            before: 0,
            quota: 8
        }
    );
    let mut retained_guards = Vec::new();
    retained_guards.push(first_counted_guard);
    for i in 0..7u32 {
        let guard = budget.try_charge(k).expect("charge fills the quota");
        assert_eq!(budget.charges(k), Some(i + 2));
        assert_eq!(budget.total_charges(), u64::from(i + 2));
        retained_guards.push(guard);
    }
    assert_eq!(budget.charges(k), Some(8));
    assert_eq!(budget.total_charges(), 8);
    assert!(matches!(
        budget.try_charge(k),
        Err(BudgetError::LimitReached)
    ));
    // Releasing every guard drains the account fully again.
    drop(retained_guards);
    assert_eq!(budget.charges(k), Some(0));
    assert_eq!(budget.total_charges(), 0);
    drop(second_activation);
    drop(registration);
    assert_eq!(budget.test_state(), (0, 0));
}

#[test]
fn stale_guard_releases_exactly_once_when_stale_drops_before_fresh() {
    let budget = capped(8);
    stale_guard_cycle_for_order(&budget, true);
}

#[test]
fn stale_guard_releases_exactly_once_when_fresh_drops_before_stale() {
    let budget = capped(8);
    stale_guard_cycle_for_order(&budget, false);
}

#[test]
fn released_key_re_registers_with_different_weight() {
    let budget = capped(8);
    let registration = budget.register(key(1), 2).expect("register");
    drop(registration);
    assert_eq!(budget.test_state(), (0, 0));
    let registration = budget.register(key(1), 5).expect("re-register");
    let (_, weight_sum) = budget.test_state();
    assert_eq!(weight_sum, 5);
    drop(registration);
    assert_eq!(budget.test_state(), (0, 0));
}

#[test]
fn full_churn_prunes_every_account_and_resets_counters() {
    let budget = capped(1000);
    let mut handles = Vec::new();
    let mut probe = [0u8; 32];
    probe[..4].copy_from_slice(&500u32.to_le_bytes());
    let mut probe_registration = None;
    for i in 0..1000u32 {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&i.to_le_bytes());
        let registration = budget.register(key, 1).expect("register");
        if i == 500 {
            probe_registration = Some(registration);
        } else {
            handles.push(registration);
        }
    }
    let probe_registration = probe_registration.expect("probe registered");
    let (accounts, weight_sum) = budget.test_state();
    assert_eq!(accounts, 1000);
    assert_eq!(weight_sum, 1000);
    // Churn must actually use the registry: activate and charge the probe key while
    // all 1,000 registrations stay live, then release and verify zero usage.
    let activation = probe_registration.activate().expect("activate probe");
    let charge = budget.try_charge(probe).expect("charge probe");
    assert_eq!(budget.charges(probe), Some(1));
    assert_eq!(budget.total_charges(), 1);
    drop(charge);
    assert_eq!(budget.charges(probe), Some(0));
    drop(activation);
    drop(probe_registration);
    handles.clear();
    assert_eq!(budget.test_state(), (0, 0));
    assert_eq!(budget.total_charges(), 0);
}

#[test]
fn registration_first_teardown_keeps_account_while_guard_is_live() {
    let budget = capped(8);
    let k = key(1);
    let registration = budget.register(k, 2).expect("register");
    let activation = registration.activate().expect("activate");
    let charge = budget.try_charge(k).expect("charge");
    // Drop the registration FIRST while the guard is still live: the account must
    // remain because it is active and its weight reservation still stands.
    drop(registration);
    let (accounts, weight_sum) = budget.test_state();
    assert_eq!(accounts, 1);
    assert_eq!(weight_sum, 2);
    assert_eq!(budget.charges(k), Some(1));
    assert_eq!(budget.total_charges(), 1);
    // Dropping the activation returns the weight reservation; the account survives
    // solely because of the outstanding charge guard.
    drop(activation);
    let (accounts, weight_sum) = budget.test_state();
    assert_eq!(accounts, 1);
    assert_eq!(weight_sum, 0);
    assert_eq!(budget.charges(k), Some(0));
    assert_eq!(budget.total_charges(), 1);
    // Releasing the guard lets the pruner remove the account entirely.
    drop(charge);
    let (accounts, weight_sum) = budget.test_state();
    assert_eq!(accounts, 0);
    assert_eq!(weight_sum, 0);
    assert_eq!(budget.total_charges(), 0);
    assert_eq!(budget.charges(k), None);
}
