//! Locking, lifecycle drops and the shared-pool release path.
//!
//! The floor/pool scheduler has no granted-but-unused allowance and no turn grant on release:
//! a released pool slot is immediately unreserved and free, and only a subsequent OPEN takes
//! it. A current-generation guard drop therefore only frees its per-key usage, adjusts the
//! pool counter when the charge sat above the current floor, and releases its program-total
//! charge. The registration drop prunes dead accounts; the activation drop retires a
//! generation, removes the identity's demand record and recomputes floors and pool counters.

use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use super::{
    Activation, Budget, BudgetError, ChargeGuard, DEMAND_HORIZON, Inner, MAX_WEIGHT_SUM,
    Registration,
};

impl Inner {
    /// Whether `at` is still fresh: younger than [`DEMAND_HORIZON`]. A clock pinned before the
    /// record's own stamp yields a zero age instead of panicking.
    pub(super) fn is_fresh(at: Instant, now: Instant) -> bool {
        now.checked_duration_since(at).unwrap_or_default() < DEMAND_HORIZON
    }

    /// The minimum `(pass, key)` among the demanders other than `skip`; `now` still decides, for a
    /// record that an admission with a later clock has stamped.
    pub(super) fn front(&mut self, now: Instant, skip: &[u8; 32]) -> Option<(u128, [u8; 32])> {
        let mut front: Option<(u128, [u8; 32])> = None;
        #[cfg(test)]
        {
            self.front_searches += 1;
        }
        for (key, at) in &self.demand {
            if key == skip || !Self::is_fresh(*at, now) {
                continue;
            }
            let Some(account) = self.accounts.get(key) else {
                continue;
            };
            let candidate = (account.pass, *key);
            front = Some(match front {
                Some(current) if current <= candidate => current,
                _ => candidate,
            });
        }
        front
    }

    pub(super) fn record_demand(&mut self, key: [u8; 32], at: Instant) {
        if let Some(previous) = self.demand.insert(key, at) {
            self.demand_expiry.remove(&(previous, key));
        }
        self.demand_expiry.insert((at, key));
    }

    pub(super) fn remove_demand(&mut self, key: &[u8; 32]) {
        if let Some(at) = self.demand.remove(key) {
            self.demand_expiry.remove(&(at, *key));
        }
    }

    /// Removes every expired record, oldest first: a record is removed once, so the cost belongs
    /// to the refusal that made it. None may stay: the clock of an admission is read before the
    /// lock, and a later one with an earlier time would take a leftover for a fresh demand.
    pub(super) fn prune_expired(&mut self, now: Instant) {
        while let Some(&(at, key)) = self.demand_expiry.first()
            && !Self::is_fresh(at, now)
        {
            self.demand_expiry.pop_first();
            self.demand.remove(&key);
        }
    }

    pub(super) fn above_floor_refusal_qualifies(
        &mut self,
        pass: u128,
        key: [u8; 32],
        now: Instant,
    ) -> bool {
        self.pool_in_use >= u64::from(self.pool)
            || self
                .front(now, &key)
                .is_some_and(|front| (pass, key) > front)
    }
}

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
                inner.remove_demand(&self.key);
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
            inner.remove_demand(&self.key);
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
                inner.remove_demand(&self.key);
                inner.accounts.remove(&self.key);
            }
        }
        inner.total_charges = inner.total_charges.saturating_sub(1);
    }
}

impl Budget {
    /// Whether `try_charge(key)` would succeed right now, without taking a charge. The answer
    /// can change before a later charge; it lets a caller refuse early without a provisional
    /// charge that another session of the same key could see. The probe runs the same capped
    /// admission arithmetic: bounded expiry cleanup always runs, but a fresh-demand front search
    /// is performed only for an above-floor candidate while the shared pool has room. It
    /// refreshes the key's demand entry on a qualifying above-floor refusal (full pool or lost
    /// minimum-pass comparison) even when the program total is full. It never takes a charge,
    /// never advances a pass, and never clears a demand record.
    pub(crate) fn has_room(&self, key: [u8; 32]) -> bool {
        let mut guard = self.lock();
        has_room(&mut guard, key)
    }

    /// Read-only registration-compatibility probe: mirrors `register`'s own
    /// refusal rules (a zero weight, a different weight on a reserved
    /// account, a registered-sum overflow) without reserving anything, so a
    /// caller can validate a whole transaction before its first mutation.
    ///
    /// Guarantee: EXACT for every writer that participates in the process
    /// budget transaction, because they all serialize on the budget
    /// singleton mutex while probing and registering. It is advisory for an
    /// out-of-band registration on a shared isolated handle: `register`
    /// re-checks atomically under the registry's own lock and still refuses
    /// (writing nothing), so the transaction's failure modes are unchanged —
    /// only the earlier, cheaper refusal point is not provably the one that
    /// fires.
    pub(crate) fn check_registration(&self, key: [u8; 32], weight: u32) -> Result<(), BudgetError> {
        let inner = self.lock();
        if weight == 0 {
            return Err(BudgetError::ZeroWeight);
        }
        let same_weight_reserved = matches!(
            inner.accounts.get(&key),
            Some(account) if account.reserved && account.weight == weight,
        );
        if let Some(account) = inner.accounts.get(&key)
            && account.reserved
            && account.weight != weight
        {
            return Err(BudgetError::ConflictingWeight);
        }
        if !same_weight_reserved && inner.registered_weight_sum + u64::from(weight) > MAX_WEIGHT_SUM
        {
            return Err(BudgetError::WeightSumOverflow);
        }
        Ok(())
    }

    /// Whether the first activation sealed the total: a sealed budget refuses
    /// `set_total`, so a caller planning a total change can pre-validate.
    /// Read-only, and advisory in the same sense as
    /// [`Budget::check_registration`]: the facade's activation path
    /// (`ServerBudget::activate_for_role`) seals only under the budget
    /// singleton lock, so it cannot interleave with a facade transaction's
    /// total change; a DIRECT registry-level `activate` (lower-level tests
    /// and embedders of this module) still can, and `set_total` re-checks
    /// the seal under the registry's own lock and refuses before writing,
    /// so such an interleave fails typed in the transaction instead of
    /// corrupting anything.
    pub(crate) fn is_sealed(&self) -> bool {
        self.lock().sealed
    }

    /// The cached floor of `key`, or `None` when it is not registered.
    #[cfg(test)]
    pub(crate) fn quota(&self, key: [u8; 32]) -> Option<u32> {
        self.lock().accounts.get(&key).map(|a| a.floor)
    }

    /// The number of live charges of `key`, or `None` when it is not registered.
    #[cfg(test)]
    pub(crate) fn charges(&self, key: [u8; 32]) -> Option<u32> {
        self.lock().accounts.get(&key).map(|a| a.charges)
    }

    /// The number of live charges across the whole budget.
    #[cfg(test)]
    pub(crate) fn total_charges(&self) -> u64 {
        self.lock().total_charges
    }
}

/// Shared probe body of [`Budget::has_room`]: mirrors [`Budget::charge_at`] on a mutable
/// `Inner` without taking a charge. Above-floor candidates classify through the same refusal
/// helper as the charging path and record demand on a qualifying cause, so a probe can never
/// make a later charge more permissive than a charge itself would have been.
fn has_room(inner: &mut Inner, key: [u8; 32]) -> bool {
    // Copy the candidate scalars out so the account borrow ends before the demand map is
    // pruned or mutated; the `accounts` and `demand` borrows stay disjoint.
    let (charges, floor, pass, weight) = match inner.accounts.get(&key) {
        None => return false,
        Some(account) if !account.is_active() => return false,
        Some(account) => (account.charges, account.floor, account.pass, account.weight),
    };
    let Some(total) = inner.total else {
        return true;
    };
    let now = inner.now();
    // Expiry cleanup is independent of arbitration, and never scans active accounts.
    inner.prune_expired(now);
    let total_full = inner.total_charges >= u64::from(total.get());
    if u64::from(charges) < u64::from(floor) {
        // A floor candidate needs only program-total room; it never records demand.
        return !total_full;
    }
    if inner.above_floor_refusal_qualifies(pass, key, now) {
        // Qualifying cause: record or refresh the demand even when the total is also full.
        inner.record_demand(key, now);
        return false;
    }
    // Pool space free and the comparison won: only the full program total can refuse, and
    // that refusal alone creates no demand. Fail closed on a pass-advance overflow.
    let stride = (1_u128 << 64) / u128::from(weight.max(1));
    !total_full && pass.checked_add(stride).is_some()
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
