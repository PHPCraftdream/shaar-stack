//! A pure, synchronous registry that apportions a program-wide total of concurrent admitted
//! bidirectional service streams across weighted Server identity keys.
//!
//! The registry is independent of networking: it holds no sockets, no async and no configuration
//! parsing. The embedding program or a Server configuration supplies the total (`None` means no
//! program-wide cap); each Server identity registers its key with a nonzero weight at build time
//! and activates it once it starts serving. Charges are taken per admitted stream and released by
//! a drop guard that accounts exactly for its own activation generation.
//!
//! Admission order under a cap: (1) floor admission — a key below its cached floor
//! `floor(total * weight / active weight sum)` is admitted whenever the global total has room;
//! (2) pool admission — the unreserved shared remainder `pool = total - sum(floors)` is taken
//! only while `pool_in_use < pool` and only by the key with the minimum pass among the candidate
//! plus the currently fresh demanders (ties by ascending key bytes); the lowest pass wins, and
//! demand timestamps only establish freshness (younger than [`DEMAND_HORIZON`]), never rank.
//! Above-floor streams may also be admitted from the unreserved pool or through restored floor
//! room; a candidate is refused when the shared pool is full, when it loses the minimum-pass
//! comparison, or when the program total is full — progress then needs releases and retries
//! within the freshness horizon. Floors are recomputed on activation, reweight and deactivation;
//! the pool counter counts outstanding current-generation charges above the current floors,
//! is recomputed exactly on every rebalance, and is adjusted on current-generation drops.
//! A released pool slot is immediately free — nothing reserves it; only a subsequent OPEN takes
//! it. Nonrevocable survivors of a rebalance may temporarily push the
//! pool counter above the pool, but new admissions always require `pool_in_use < pool`.
//!
//! Demand is one bounded record per identity (`BTreeMap<[u8; 32], Instant>`), overwritten on
//! every refusal of an above-floor candidate caused by a full shared pool or by losing the
//! minimum-pass comparison — including when the program total is full at the same time — and
//! fresh iff younger than [`DEMAND_HORIZON`] — timestamps never rank, they only gate freshness.
//! A refusal caused solely by a full program total, with pool space free and the candidate
//! winning the comparison, never creates demand. Expired records are ignored and removed lazily
//! by the next admission. Only above-floor candidates with pool room scan demand records.
//! Each account holds a `u128` pass; every pool grant advances it by
//! `stride = 2^64 / weight`. A newly activated key joins at the minimum pass among the existing
//! active keys (or zero), so it neither jumps ahead nor starves. Reweighting changes the stride
//! only and keeps the pass. There is no rebase machinery: a pass is advanced with checked
//! addition and a would-be overflow fails closed (the open is refused, the pass is unchanged).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The maximum registered weight sum; exceeding it fails the reservation at build time.
const MAX_WEIGHT_SUM: u64 = u32::MAX as u64;

/// How long a demand record stays fresh. An older record no longer contends for pool slots and
/// is removed lazily during the next admission; no timers are involved.
const DEMAND_HORIZON: Duration = Duration::from_secs(1);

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
    /// Cached floor share `floor(total * weight / active weight sum)`, recomputed only on
    /// active membership or weight changes. Pool slots live strictly above this floor.
    floor: u32,
    /// Fixed-point scheduling pass; every pool grant advances it by the account's stride
    /// `2^64 / weight` with checked addition (a would-be overflow fails closed).
    pass: u128,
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

    /// Pass advance per pool grant. The weight is always nonzero for a live account; the
    /// `.max(1)` only keeps the division total for a defensive read.
    ///
    /// Overflow bound: the stride is at most `2^64` (weight 1), so a pass starting at zero
    /// reaches the `u128` limit only after about `2^64` pool grants — a count no real
    /// deployment reaches, and even then the advance fails closed instead of wrapping.
    fn stride(&self) -> u128 {
        (1_u128 << 64) / u128::from(self.weight.max(1))
    }
}

struct Inner {
    total: Option<NonZeroU32>,
    /// Set at the first activation; the total may not change afterwards.
    sealed: bool,
    registered_weight_sum: u64,
    total_charges: u64,
    /// Unreserved shared remainder capacity: `total - sum(floors)` over the active membership,
    /// recomputed on every rebalance. Zero whenever the weighted split is exact.
    pool: u32,
    /// Outstanding current-generation charges above their current floors, i.e.
    /// `sum(charges.saturating_sub(floor))`: recomputed exactly on every rebalance and adjusted
    /// on current-generation drops. Above-floor streams are never revoked, so after a rebalance
    /// this may temporarily exceed `pool`; new admissions always require it below `pool`.
    pool_in_use: u64,
    /// One bounded demand record per identity: the time of the latest refusal of an
    /// above-floor candidate caused by a full shared pool or a lost minimum-pass comparison
    /// (even when the program total is full at the same time). Fresh iff younger than
    /// [`DEMAND_HORIZON`]; expired records are removed lazily at admission.
    demand: BTreeMap<[u8; 32], Instant>,
    /// The same records ordered by age, so that an admission finds the expired ones at once.
    demand_expiry: BTreeSet<(Instant, [u8; 32])>,
    accounts: BTreeMap<[u8; 32], Account>,
    #[cfg(test)]
    front_searches: u64,
    /// Test-only clock override so admission can run on explicit `Instant`s.
    #[cfg(test)]
    test_now: Option<Instant>,
}

impl Inner {
    /// The registry clock: production uses [`Instant::now`]; tests may pin it.
    #[cfg(not(test))]
    fn now(&self) -> Instant {
        Instant::now()
    }

    #[cfg(test)]
    fn now(&self) -> Instant {
        self.test_now.unwrap_or_else(Instant::now)
    }

    /// Recomputes the cached floor shares and the pool counters from the active set: the exact
    /// proportional `total * weight / sum` when integral, the floor of that quotient otherwise.
    /// `pool = total - sum(floors)` (zero for an exact split); pool usage is recomputed exactly
    /// from current-generation charges above the new floors. Inactive accounts keep zero floor.
    fn refresh(&mut self) {
        let Some(total) = self.total else {
            return;
        };
        let total = u64::from(total.get());
        let sum: u64 = self
            .accounts
            .values()
            .filter(|a| a.is_active())
            .map(|a| u64::from(a.weight))
            .sum();
        let mut floor_sum = 0_u64;
        let mut above = 0_u64;
        for account in self.accounts.values_mut() {
            let share = total * u64::from(account.weight);
            account.floor = if account.is_active() && sum > 0 {
                (share / sum) as u32
            } else {
                0
            };
            floor_sum += u64::from(account.floor);
            above += u64::from(account.charges.saturating_sub(account.floor));
        }
        // The floor shares partition at most `total`, so the difference is the shared remainder.
        self.pool = (total - floor_sum) as u32;
        self.pool_in_use = above;
    }
}

/// The admission classification observed atomically with a successful charge: `before` is the
/// number of the key's live charges immediately before this one, and `quota` is the key's floor
/// share (or, for an uncapped total, the effective uncapped limit) the caller classifies against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub(crate) before: u32,
    pub(crate) quota: u32,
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
                pool: 0,
                pool_in_use: 0,
                demand: BTreeMap::new(),
                demand_expiry: BTreeSet::new(),
                accounts: BTreeMap::new(),
                #[cfg(test)]
                front_searches: 0,
                #[cfg(test)]
                test_now: None,
            })),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        grants::lock_inner(&self.state)
    }

    /// Reserves `weight` for `key` against the checked registered sum and returns a RAII handle:
    /// when the last handle for a key is dropped while that key has no live activation, the
    /// reservation is returned. Registering an existing key requires the same weight; a
    /// conflicting weight is refused without touching the live identity.
    pub(crate) fn register(&self, key: [u8; 32], weight: u32) -> Result<Registration, BudgetError> {
        let mut guard = self.lock();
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
                    floor: 0,
                    pass: 0,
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

    /// Changes the weight of `key`. The new weight changes only the cached floors of new
    /// admissions and the account's stride; the scheduling pass is kept, and live charges are
    /// never revoked. An invalid weight leaves the state untouched.
    #[cfg(test)]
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
            // No weight change: the cached floors are already correct, so skip the recompute.
            return Ok(());
        }
        inner.registered_weight_sum = old_sum + u64::from(weight);
        account.weight = weight;
        inner.refresh();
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
        inner.refresh();
        Ok(())
    }

    /// Charges one admitted stream against `key`'s floor and the program total. In uncapped mode
    /// only the membership checks apply. A refusal of an above-floor candidate caused by a full
    /// shared pool or by losing the minimum-pass comparison records (or refreshes) one bounded
    /// per-key demand entry — even when the program total is full at the same time; it does not
    /// queue the refused stream.
    #[cfg(test)]
    pub(crate) fn try_charge(&self, key: [u8; 32]) -> Result<ChargeGuard, BudgetError> {
        self.charge_at(key, Instant::now())
            .map(|(charge, _admission)| charge)
    }

    /// Like [`Budget::try_charge`], but returns the admission classification read inside the
    /// same critical section that successfully increments the charges: `before` live charges of
    /// the key preceded this one and `quota` is its floor share, or the effective uncapped limit
    /// (`u32::MAX`) when the total is uncapped. `NotRegistered` and `NotActive` refusals do not
    /// create or refresh demand, though capped attempts may prune expired records.
    /// A refusal of an above-floor candidate caused by a full shared pool or a lost minimum-pass
    /// comparison records one bounded demand entry for the key, stamped at the admission time;
    /// no refused stream is queued.
    pub(crate) fn try_charge_counted(
        &self,
        key: [u8; 32],
    ) -> Result<(ChargeGuard, Admission), BudgetError> {
        self.charge_at(key, Instant::now())
    }

    /// Test-only explicit-time admission: identical to [`Budget::try_charge_counted`] but
    /// evaluated at the caller-supplied `Instant`, so demand freshness is deterministic.
    #[cfg(test)]
    pub(super) fn try_charge_at(
        &self,
        key: [u8; 32],
        now: Instant,
    ) -> Result<(ChargeGuard, Admission), BudgetError> {
        self.charge_at(key, now)
    }

    /// The single admission path. Under a cap, expiry cleanup is independent from pool
    /// arbitration; the front search runs only for an above-floor candidate with pool room.
    /// The candidate account is looked up once mutably for the grant. The candidate holds the
    /// minimum pass among fresh demand records other than itself, ties by ascending key bytes.
    /// Refusal records bounded demand only for pool-full or lost-front causes; total-only and
    /// pass-overflow refusals do not. Front iteration is bounded by demanders.
    fn charge_at(
        &self,
        key: [u8; 32],
        now: Instant,
    ) -> Result<(ChargeGuard, Admission), BudgetError> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let capped = inner.total.is_some();
        let global_room = inner
            .total
            .is_none_or(|total| inner.total_charges < u64::from(total.get()));
        if capped {
            // Expiry cleanup is independent of pool arbitration and is bounded by demanders.
            inner.prune_expired(now);
            let account = inner.accounts.get(&key).ok_or(BudgetError::NotRegistered)?;
            if !account.is_active() {
                return Err(BudgetError::NotActive);
            }
            let floor_room = u64::from(account.charges) < u64::from(account.floor);
            let mut next_pass: Option<u128> = None;
            if !floor_room {
                // Above-floor candidate: classify the refusal by its actual cause through the
                // shared helper (also used by the `has_room` probe). A full shared pool or a
                // lost minimum-pass comparison qualifies as demand — even when the program
                // total is also full; a refusal caused only by the total cap (pool space free
                // and the candidate winning) records no demand.
                let pass = account.pass;
                let stride = account.stride();
                if inner.above_floor_refusal_qualifies(pass, key, now) {
                    // One bounded record per identity, stamped at this refusal time.
                    inner.record_demand(key, now);
                    return Err(BudgetError::LimitReached);
                }
                // Fail closed: a pass at the very top of its range refuses the grant
                // instead of wrapping. Only a boundary-injected test produces that state.
                if let Some(np) = pass.checked_add(stride) {
                    next_pass = Some(np);
                } else {
                    return Err(BudgetError::LimitReached);
                }
            }
            if !global_room {
                // The program total is full while the candidate is otherwise admissible
                // (floor room, or a free pool slot it would win): refuse typed without
                // creating demand — nothing here is a qualifying refusal cause.
                return Err(BudgetError::LimitReached);
            }
            let account = inner
                .accounts
                .get_mut(&key)
                .ok_or(BudgetError::NotRegistered)?;
            let admission = Admission {
                before: account.charges,
                quota: account.floor,
            };
            account.charges += 1;
            account.outstanding += 1;
            let generation = account.generation;
            // A successful above-floor pool grant advances the pass so weighted rotation
            // progresses; floor admissions never advance it.
            if let Some(np) = next_pass {
                account.pass = np;
            }
            if u64::from(account.charges) > u64::from(account.floor) {
                // The charge occupies one shared pool slot; taking it clears the identity's own
                // demand record. A floor admission takes no pool slot, so its demand record is
                // intentionally preserved (a floor grant must not erase the very evidence that
                // the key demanded a pool slot).
                inner.pool_in_use += 1;
                inner.remove_demand(&key);
            }
            inner.total_charges += 1;
            return Ok((
                ChargeGuard {
                    state: Arc::clone(&self.state),
                    key,
                    generation,
                },
                admission,
            ));
        }
        // Uncapped mode: only the membership checks apply.
        let account = match inner.accounts.get_mut(&key) {
            None => return Err(BudgetError::NotRegistered),
            Some(account) => account,
        };
        if !account.is_active() {
            return Err(BudgetError::NotActive);
        }
        let admission = Admission {
            before: account.charges,
            quota: u32::MAX,
        };
        account.charges += 1;
        account.outstanding += 1;
        let generation = account.generation;
        inner.total_charges += 1;
        Ok((
            ChargeGuard {
                state: Arc::clone(&self.state),
                key,
                generation,
            },
            admission,
        ))
    }

    #[cfg(test)]
    pub(super) fn front_searches(&self) -> u64 {
        self.lock().front_searches
    }

    #[cfg(test)]
    pub(super) fn set_test_now(&self, now: Instant) {
        self.lock().test_now = Some(now);
    }

    #[cfg(test)]
    pub(super) fn test_state(&self) -> (usize, u64) {
        let inner = self.lock();
        (inner.accounts.len(), inner.registered_weight_sum)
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
        let mut inner = grants::lock_inner(&self.budget.state);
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
        let mut guard = grants::lock_inner(&self.budget.state);
        let inner = &mut *guard;
        let Some(account) = inner.accounts.get(&self.key) else {
            return Err(BudgetError::NotRegistered);
        };
        let first_activation = account.activations == 0;
        let mut minimum: Option<u128> = None;
        if first_activation {
            // A newly activated identity joins at the minimum pass over the other active keys
            // (zero when none), so it cannot jump ahead of an earlier contender and cannot
            // starve behind a large accumulated pass.
            for (other, account) in inner.accounts.iter() {
                if *other != self.key && account.is_active() {
                    minimum = Some(match minimum {
                        Some(current) => current.min(account.pass),
                        None => account.pass,
                    });
                }
            }
        }
        let join_pass = minimum.unwrap_or(0);
        let account = inner
            .accounts
            .get_mut(&self.key)
            .expect("registered account checked above");
        account.activations += 1;
        if first_activation {
            account.pass = join_pass;
        }
        inner.sealed = true;
        if first_activation {
            inner.refresh();
        }
        Ok(Activation {
            budget: self.budget.clone(),
            key: self.key,
        })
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

/// A RAII charge of one admitted stream. Dropping it releases exactly its own charge:
/// if the account is still in the guard's generation, both the per-key usage and the
/// program total are decremented (and an above-floor charge frees one pool slot); if the
/// generation has since been retired (deactivation or restart), only the guard's
/// outstanding entry in the program total is released and the new generation's account is
/// never touched.
pub(crate) struct ChargeGuard {
    state: Arc<Mutex<Inner>>,
    key: [u8; 32],
    generation: u64,
}

mod grants;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "grant_tests.rs"]
mod grant_tests;

#[cfg(test)]
#[path = "turn_tests.rs"]
mod turn_tests;

#[cfg(test)]
#[path = "prune_tests.rs"]
mod prune_tests;
