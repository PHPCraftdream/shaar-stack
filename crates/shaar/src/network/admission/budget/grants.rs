//! Locking, lifecycle drops and the shared-pool release path.
//!
//! The floor/pool scheduler has no granted-but-unused allowance and no turn grant on release:
//! a released pool slot is immediately unreserved and free, and only a subsequent OPEN takes
//! it. A current-generation guard drop therefore only frees its per-key usage, adjusts the
//! pool counter when the charge sat above the current floor, and releases its program-total
//! charge. The registration drop prunes dead accounts; the activation drop retires a
//! generation, removes the identity's demand record and recomputes floors and pool counters.

use std::sync::{Mutex, MutexGuard};

use super::{Activation, Budget, ChargeGuard, Inner, Registration};

/// Locks `state`, recovering from poisoning by taking the guarded data: a prior panic in a
/// critical section must not turn later use or drops into a panic.
pub(super) fn lock_inner(state: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut guard = lock_inner(&self.budget.state);
        let inner = &mut *guard;
        if let Some(account) = inner.accounts.get_mut(&self.key) {
            account.registrations = account.registrations.saturating_sub(1);
            if account.registrations == 0 && !account.is_active() && account.reserved {
                inner.registered_weight_sum -= u64::from(account.weight);
                account.reserved = false;
            }
            if account.is_dead() {
                inner.demand.remove(&self.key);
                inner.accounts.remove(&self.key);
            }
        }
    }
}

impl Drop for Activation {
    fn drop(&mut self) {
        let mut guard = lock_inner(&self.budget.state);
        let inner = &mut *guard;
        // Decide while the account is borrowed; the whole-`Inner` recompute needs the
        // mutable entry borrow to end first, so the removal is deferred behind a flag.
        let mut deactivated = false;
        let mut prune = false;
        if let Some(account) = inner.accounts.get_mut(&self.key) {
            account.activations = account.activations.saturating_sub(1);
            if account.activations == 0 {
                // Deactivate: clear this generation's per-key usage and retire the
                // generation. Outstanding guards remain counted in `total_charges`;
                // they release their global charge when each guard itself drops.
                account.charges = 0;
                account.floor = 0;
                account.generation += 1;
                if account.registrations == 0 && account.reserved {
                    inner.registered_weight_sum -= u64::from(account.weight);
                    account.reserved = false;
                }
                deactivated = true;
                prune = account.is_dead();
            }
        }
        if deactivated {
            // Deactivation removes the identity's demand record together with the rebalance.
            inner.demand.remove(&self.key);
            inner.refresh();
            if prune {
                inner.accounts.remove(&self.key);
            }
        }
    }
}

impl Drop for ChargeGuard {
    fn drop(&mut self) {
        let mut guard = lock_inner(&self.state);
        let inner = &mut *guard;
        if let Some(account) = inner.accounts.get_mut(&self.key) {
            account.outstanding = account.outstanding.saturating_sub(1);
            if account.generation == self.generation {
                // An above-floor ending charge frees its shared pool slot immediately: the
                // slot is unreserved, and only a later OPEN takes it.
                if u64::from(account.charges) > u64::from(account.floor) {
                    inner.pool_in_use = inner.pool_in_use.saturating_sub(1);
                }
                account.charges = account.charges.saturating_sub(1);
            }
            if account.is_dead() {
                inner.demand.remove(&self.key);
                inner.accounts.remove(&self.key);
            }
        }
        inner.total_charges = inner.total_charges.saturating_sub(1);
    }
}

impl Budget {
    /// Whether `try_charge(key)` would succeed right now, without taking a charge. The answer can
    /// change before a later charge; it lets a caller refuse early without a provisional charge
    /// that another session of the same key could see. It never records demand.
    pub(crate) fn has_room(&self, key: [u8; 32]) -> bool {
        let inner = self.lock();
        let Some(account) = inner.accounts.get(&key) else {
            return false;
        };
        if !account.is_active() {
            return false;
        }
        let Some(total) = inner.total else {
            return true;
        };
        if inner.total_charges >= u64::from(total.get()) {
            return false;
        }
        if u64::from(account.charges) < u64::from(account.floor) {
            return true;
        }
        if inner.pool_in_use >= u64::from(inner.pool) {
            return false;
        }
        let now = inner.now();
        let wins = match inner.fresh_demand_front(now) {
            Some(front) => (account.pass, key) <= front,
            None => true,
        };
        wins && account.pass.checked_add(account.stride()).is_some()
    }

    /// The cached floor of `key`, or `None` when it is not registered.
    pub(crate) fn quota(&self, key: [u8; 32]) -> Option<u32> {
        self.lock().accounts.get(&key).map(|a| a.floor)
    }

    /// The number of live charges of `key`, or `None` when it is not registered.
    pub(crate) fn charges(&self, key: [u8; 32]) -> Option<u32> {
        self.lock().accounts.get(&key).map(|a| a.charges)
    }

    /// The number of live charges across the whole budget.
    pub(crate) fn total_charges(&self) -> u64 {
        self.lock().total_charges
    }
}

impl std::fmt::Debug for Budget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.lock();
        f.debug_struct("Budget")
            .field("total", &inner.total)
            .field("total_charges", &inner.total_charges)
            .field("keys", &inner.accounts.len())
            .finish()
    }
}
