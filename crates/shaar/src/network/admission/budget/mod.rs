//! A pure, synchronous registry that apportions a program-wide total of concurrent admitted
//! bidirectional service streams across weighted Server identity keys.
//!
//! The registry is independent of networking: it holds no sockets, no async and no configuration
//! parsing. The embedding program or a Server configuration supplies the total (`None` means no
//! program-wide cap); each Server identity registers its key with a nonzero weight at build time
//! and activates it once it starts serving. Charges are taken per admitted stream and released by
//! a drop guard that accounts exactly for its own activation generation.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

/// The maximum registered weight sum; exceeding it fails the reservation at build time.
const MAX_WEIGHT_SUM: u64 = u32::MAX as u64;

/// Typed outcomes of the budget registry operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum BudgetError {
    /// A weight of zero was supplied; weights must be positive.
    ZeroWeight,
    /// The sum of registered weights would exceed the representable maximum.
    WeightSumOverflow,
    /// The stream total was changed after the budget had been sealed by a first activation.
    InvalidTotal,
    /// An existing identity was registered or reweighted with a different weight.
    ConflictingWeight,
    /// The key has no reservation in the registry.
    NotRegistered,
    /// The key is registered but has no live activation.
    NotActive,
    /// The key's quota or the program total is exhausted.
    LimitReached,
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::ZeroWeight => "budget weight must be nonzero",
            Self::WeightSumOverflow => "budget weight sum overflows",
            Self::InvalidTotal => "budget total is invalid or already sealed",
            Self::ConflictingWeight => "budget weight conflicts with a live identity",
            Self::NotRegistered => "budget key is not registered",
            Self::NotActive => "budget key is not active",
            Self::LimitReached => "budget limit reached",
        };
        f.write_str(text)
    }
}

impl std::error::Error for BudgetError {}

/// One registered key: its weight, its activation refcount and its live charges.
struct Account {
    weight: u32,
    /// Live `Registration` handles for this key; same-key same-weight registrations share the
    /// account, and the last dropped handle releases the reservation if no identity is active.
    registrations: u32,
    activations: u32,
    /// Bumped whenever the account deactivates, so guards of a former generation release only
    /// their global charge: they never touch a new generation's account usage.
    generation: u64,
    charges: u32,
    /// Live `ChargeGuard`s for any generation of this key; the account cannot be removed while
    /// any guard refers to it. Kept at `u64` width: in uncapped mode stale charges can
    /// accumulate across many activation generations even though each generation's
    /// per-generation `charges` counter is `u32`.
    outstanding: u64,
    /// Cached hard share, recomputed only on active membership or weight changes.
    quota: u32,
    /// Whether the weight currently counts toward the registered sum.
    reserved: bool,
}

impl Account {
    fn is_active(&self) -> bool {
        self.activations > 0
    }

    /// No registration, activation or guard refers to the account: it can be removed.
    fn is_dead(&self) -> bool {
        self.registrations == 0 && self.activations == 0 && self.outstanding == 0
    }
}

struct Inner {
    total: Option<NonZeroU32>,
    /// Set at the first activation; the total may not change afterwards.
    sealed: bool,
    registered_weight_sum: u64,
    total_charges: u64,
    accounts: BTreeMap<[u8; 32], Account>,
}

impl Inner {
    /// Recomputes the cached quotas from the active set: floors of `total * weight / sum`, then
    /// the leftover distributed by largest remainder with ascending key bytes breaking ties.
    /// Inactive accounts keep a zero quota; an uncapped total skips the computation.
    fn refresh_quotas(&mut self) {
        let Some(total) = self.total else {
            return;
        };
        let total_value = total.get();
        let total = u64::from(total_value);
        let sum: u64 = self
            .accounts
            .values()
            .filter(|a| a.is_active())
            .map(|a| u64::from(a.weight))
            .sum();
        if sum == 0 {
            for account in self.accounts.values_mut() {
                account.quota = 0;
            }
            return;
        }
        let mut remainder_order: Vec<([u8; 32], u64)> = Vec::new();
        for (key, account) in self.accounts.iter_mut() {
            if account.is_active() {
                let product = total * u64::from(account.weight);
                account.quota = (product / sum) as u32;
                remainder_order.push((*key, product % sum));
            } else {
                account.quota = 0;
            }
        }
        let distributed: u32 = self
            .accounts
            .values()
            .filter(|a| a.is_active())
            .map(|a| a.quota)
            .sum();
        let leftover = total_value.saturating_sub(distributed);
        // BTreeMap iteration is ascending by key; a stable sort keeps ties ascending.
        remainder_order.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        for (key, _) in remainder_order
            .into_iter()
            .take(usize::try_from(leftover).unwrap_or(usize::MAX))
        {
            if let Some(account) = self.accounts.get_mut(&key) {
                account.quota += 1;
            }
        }
    }
}

/// The admission classification observed atomically with a successful charge: `before` is the
/// number of the key's live charges immediately before this one, and `quota` is the hard share
/// (or, for an uncapped total, the effective uncapped limit) the caller classifies against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub(crate) before: u32,
    pub(crate) quota: u32,
}

/// Locks `state`, recovering from poisoning by taking the guarded data: a prior panic in a
/// critical section must not turn later use or drops into a panic.
fn lock_inner(state: &Mutex<Inner>) -> std::sync::MutexGuard<'_, Inner> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A cloneable handle to one program-wide stream budget.
#[derive(Clone)]
pub(crate) struct Budget {
    state: Arc<Mutex<Inner>>,
}

impl Budget {
    /// Creates a budget with the given program total; `None` means uncapped and `Some(0)` is
    /// refused as an invalid total.
    pub(crate) fn new(total: Option<u32>) -> Result<Self, BudgetError> {
        let total = match total {
            Some(0) => return Err(BudgetError::InvalidTotal),
            Some(value) => Some(NonZeroU32::new(value).expect("nonzero total checked above")),
            None => None,
        };
        Ok(Self {
            state: Arc::new(Mutex::new(Inner {
                total,
                sealed: false,
                registered_weight_sum: 0,
                total_charges: 0,
                accounts: BTreeMap::new(),
            })),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        lock_inner(&self.state)
    }

    /// Reserves `weight` for `key` against the checked registered sum and returns a RAII handle:
    /// when the last handle for a key is dropped while that key has no live activation, the
    /// reservation is returned. Registering an existing key requires the same weight; a
    /// conflicting weight is refused without touching the live identity.
    pub(crate) fn register(&self, key: [u8; 32], weight: u32) -> Result<Registration, BudgetError> {
        let mut guard = self.lock();
        // A plain reference lets the fields below be borrowed separately.
        let inner = &mut *guard;
        if weight == 0 {
            return Err(BudgetError::ZeroWeight);
        }
        let registered_sum = inner.registered_weight_sum;
        let account = match inner.accounts.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let account = entry.into_mut();
                if account.reserved {
                    if account.weight != weight {
                        return Err(BudgetError::ConflictingWeight);
                    }
                } else {
                    // A released key has no live identity: it may come back with any weight.
                    if registered_sum + u64::from(weight) > MAX_WEIGHT_SUM {
                        return Err(BudgetError::WeightSumOverflow);
                    }
                    inner.registered_weight_sum += u64::from(weight);
                    account.weight = weight;
                    account.reserved = true;
                }
                account
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                if registered_sum + u64::from(weight) > MAX_WEIGHT_SUM {
                    return Err(BudgetError::WeightSumOverflow);
                }
                inner.registered_weight_sum += u64::from(weight);
                entry.insert(Account {
                    weight,
                    registrations: 0,
                    activations: 0,
                    generation: 0,
                    charges: 0,
                    outstanding: 0,
                    quota: 0,
                    reserved: true,
                })
            }
        };
        account.registrations += 1;
        Ok(Registration {
            budget: self.clone(),
            key,
        })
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
    pub(crate) fn check_registration(
        &self,
        key: [u8; 32],
        weight: u32,
    ) -> Result<(), BudgetError> {
        let inner = self.lock();
        if weight == 0 {
            return Err(BudgetError::ZeroWeight);
        }
        let same_weight_reserved = matches!(
            inner.accounts.get(&key),
            Some(account) if account.reserved && account.weight == weight,
        );
        if let Some(account) = inner.accounts.get(&key) {
            if account.reserved && account.weight != weight {
                return Err(BudgetError::ConflictingWeight);
            }
        }
        if !same_weight_reserved
            && inner.registered_weight_sum + u64::from(weight) > MAX_WEIGHT_SUM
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

    /// Changes the weight of `key`. The new weight affects only the cached quotas of new
    /// admissions; live charges are never revoked. An invalid weight leaves the state untouched.
    pub(crate) fn reweight(&self, key: [u8; 32], weight: u32) -> Result<(), BudgetError> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        if weight == 0 {
            return Err(BudgetError::ZeroWeight);
        }
        let Some(account) = inner.accounts.get(&key) else {
            return Err(BudgetError::NotRegistered);
        };
        // An account whose registration handles are gone and which is inactive has already
        // returned its reservation: reweighting it would silently re-reserve the weight.
        if !account.reserved {
            return Err(BudgetError::NotRegistered);
        }
        let old_sum = inner.registered_weight_sum - u64::from(account.weight);
        if old_sum + u64::from(weight) > MAX_WEIGHT_SUM {
            return Err(BudgetError::WeightSumOverflow);
        }
        let Some(account) = inner.accounts.get_mut(&key) else {
            return Err(BudgetError::NotRegistered);
        };
        if account.weight == weight {
            // No weight change: the cached quotas are already correct, so skip the recompute.
            return Ok(());
        }
        inner.registered_weight_sum = old_sum + u64::from(weight);
        account.weight = weight;
        inner.refresh_quotas();
        Ok(())
    }

    /// Sets the program total. `Some(0)` is an invalid total, and any change is refused once
    /// an activation has sealed the budget.
    pub(crate) fn set_total(&self, total: Option<u32>) -> Result<(), BudgetError> {
        let mut inner = self.lock();
        if inner.sealed {
            return Err(BudgetError::InvalidTotal);
        }
        inner.total = match total {
            Some(0) => return Err(BudgetError::InvalidTotal),
            Some(value) => Some(NonZeroU32::new(value).expect("nonzero total checked above")),
            None => None,
        };
        inner.refresh_quotas();
        Ok(())
    }

    /// Charges one admitted stream against `key`'s cached quota and the program total. In
    /// uncapped mode only the membership checks apply. One short critical section; no allocation.
    pub(crate) fn try_charge(&self, key: [u8; 32]) -> Result<ChargeGuard, BudgetError> {
        self.try_charge_counted(key)
            .map(|(charge, _admission)| charge)
    }

    /// Like [`Budget::try_charge`], but returns the admission classification read inside the
    /// same critical section that successfully increments the charges: `before` live charges of
    /// the key preceded this one and `quota` is its hard share, or the effective uncapped limit
    /// (`u32::MAX`) when the total is uncapped. Refusals leave the state untouched.
    pub(crate) fn try_charge_counted(
        &self,
        key: [u8; 32],
    ) -> Result<(ChargeGuard, Admission), BudgetError> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let Some(account) = inner.accounts.get_mut(&key) else {
            return Err(BudgetError::NotRegistered);
        };
        if !account.is_active() {
            return Err(BudgetError::NotActive);
        }
        if let Some(total) = inner.total
            && (u64::from(account.charges) >= u64::from(account.quota)
                || inner.total_charges >= u64::from(total.get()))
        {
            return Err(BudgetError::LimitReached);
        }
        let admission = Admission {
            before: account.charges,
            quota: if inner.total.is_some() {
                account.quota
            } else {
                u32::MAX
            },
        };
        account.charges += 1;
        account.outstanding += 1;
        inner.total_charges += 1;
        Ok((
            ChargeGuard {
                state: Arc::clone(&self.state),
                key,
                generation: account.generation,
            },
            admission,
        ))
    }

    /// Whether `try_charge(key)` would succeed right now, without taking a charge. The answer can
    /// change before a later charge; it lets a caller refuse early without a provisional charge
    /// that another session of the same key could see.
    pub(crate) fn has_room(&self, key: [u8; 32]) -> bool {
        let inner = self.lock();
        let Some(account) = inner.accounts.get(&key) else {
            return false;
        };
        account.is_active()
            && inner.total.is_none_or(|total| {
                u64::from(account.charges) < u64::from(account.quota)
                    && inner.total_charges < u64::from(total.get())
            })
    }

    /// The cached quota of `key`, or `None` when it is not registered.
    pub(crate) fn quota(&self, key: [u8; 32]) -> Option<u32> {
        self.lock().accounts.get(&key).map(|a| a.quota)
    }

    /// The number of live charges of `key`, or `None` when it is not registered.
    pub(crate) fn charges(&self, key: [u8; 32]) -> Option<u32> {
        self.lock().accounts.get(&key).map(|a| a.charges)
    }

    /// The number of live charges across the whole budget.
    pub(crate) fn total_charges(&self) -> u64 {
        self.lock().total_charges
    }

    /// Test-only view of the account map size and the registered weight sum.
    #[cfg(test)]
    pub(super) fn test_state(&self) -> (usize, u64) {
        let inner = self.lock();
        (inner.accounts.len(), inner.registered_weight_sum)
    }
}

impl fmt::Debug for Budget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.lock();
        f.debug_struct("Budget")
            .field("total", &inner.total)
            .field("total_charges", &inner.total_charges)
            .field("keys", &inner.accounts.len())
            .finish()
    }
}

/// A RAII registration of one key's weight reservation. Cloning shares the same reserved
/// account; dropping the last handle returns the reservation once no identity is active.
/// Activation requires a registration, so an unregistered key cannot start.
pub(crate) struct Registration {
    budget: Budget,
    key: [u8; 32],
}

impl Clone for Registration {
    fn clone(&self) -> Self {
        let mut inner = lock_inner(&self.budget.state);
        if let Some(account) = inner.accounts.get_mut(&self.key) {
            account.registrations += 1;
        }
        Self {
            budget: self.budget.clone(),
            key: self.key,
        }
    }
}

impl Registration {
    /// Activates the registered key for serving. Same-key activations share one account by
    /// refcount; the last deactivation retires the current generation — resetting the
    /// account's per-key usage — while each outstanding guard keeps its total charge until it
    /// drops.
    pub(crate) fn activate(&self) -> Result<Activation, BudgetError> {
        let mut guard = lock_inner(&self.budget.state);
        let inner = &mut *guard;
        let Some(account) = inner.accounts.get_mut(&self.key) else {
            return Err(BudgetError::NotRegistered);
        };
        let first_activation = account.activations == 0;
        account.activations += 1;
        inner.sealed = true;
        if first_activation {
            inner.refresh_quotas();
        }
        Ok(Activation {
            budget: self.budget.clone(),
            key: self.key,
        })
    }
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
                inner.accounts.remove(&self.key);
            }
        }
    }
}

/// A RAII activation of one key; dropping it gives back one activation refcount.
/// Dropping the last activation deactivates the account: its generation's per-key usage
/// is removed from the account (`charges` reset to zero) and the generation is bumped so
/// outstanding guards can no longer debit or credit it — but each of those guards keeps
/// its charge in `total_charges` until the guard itself drops.
pub(crate) struct Activation {
    budget: Budget,
    key: [u8; 32],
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
                account.quota = 0;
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
            inner.refresh_quotas();
            if prune {
                inner.accounts.remove(&self.key);
            }
        }
    }
}

/// A RAII charge of one admitted stream. Dropping it releases exactly its own charge:
/// if the account is still in the guard's generation, both the per-key usage and the
/// program total are decremented; if the generation has since been retired (deactivation
/// or restart), only the guard's outstanding entry in the program total is released and
/// the new generation's account is never touched.
pub(crate) struct ChargeGuard {
    state: Arc<Mutex<Inner>>,
    key: [u8; 32],
    generation: u64,
}

impl Drop for ChargeGuard {
    fn drop(&mut self) {
        let mut guard = lock_inner(&self.state);
        let inner = &mut *guard;
        if let Some(account) = inner.accounts.get_mut(&self.key) {
            account.outstanding = account.outstanding.saturating_sub(1);
            if account.generation == self.generation {
                account.charges = account.charges.saturating_sub(1);
            }
            if account.is_dead() {
                inner.accounts.remove(&self.key);
            }
        }
        inner.total_charges = inner.total_charges.saturating_sub(1);
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "prune_tests.rs"]
mod prune_tests;
