//! Generation-scoped work-gate wiring: the configured thread total and the
//! shared activation cell of the async-poll work gate.
//!
//! The cell exists once a thread total is installed, but allocates no
//! scheduler world until the first explicit-weight Server activates the
//! gate; the account boot commit, retirement and fail-open rules live in
//! [`ActivationCell`]. The worker slot count comes from the same
//! supervisor/host-reserving split the shared runtime uses.

use std::sync::{Arc, Mutex};

use std::sync::atomic::{AtomicU64, Ordering};

use crate::startup::facade::budget::work::runtime::ActivationCell;
#[cfg(test)]
use crate::startup::facade::budget::GateCounters;
#[cfg(test)]
use crate::startup::facade::budget::Owner;
use crate::startup::facade::budget::{BudgetError, WorkRole, WorkRoute};

/// Monotonic allocator of Server owner instances.
static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);
pub(crate) fn next_instance() -> u64 {
    NEXT_INSTANCE.fetch_add(1, Ordering::SeqCst)
}

/// The configured process thread total (`T`), installed by the budget
/// install before the first generation starts.
pub(super) static CONFIGURED_TOTAL: Mutex<Option<usize>> = Mutex::new(None);

/// The shared activation cell; `None` while no thread total is installed.
static WORK: Mutex<Option<Arc<ActivationCell>>> = Mutex::new(None);

/// The private test layout: supervisor=1, host=1, one worker, two blocking
/// slots — the whole SDK topology then fits a five-live-thread ceiling.
#[cfg(test)]
pub(super) fn test_layout() -> Option<(usize, usize)> {
    *super::super::probe::TEST_LAYOUT
        .lock()
        .expect("the test layout is not poisoned")
}

#[cfg(not(test))]
pub(super) fn test_layout() -> Option<(usize, usize)> {
    None
}

/// Installs a crate-internal process thread total and the activation cell;
/// `false` when a different total was already configured. Called only from
/// the budget install under the budget singleton mutex, so it never races a
/// competing value.
pub(super) fn install_total(total: usize) -> bool {
    let mut configured = CONFIGURED_TOTAL
        .lock()
        .expect("the thread total is not poisoned");
    if let Some(existing) = configured.as_ref() {
        return *existing == total;
    }
    let parallelism = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    let workers = super::sized_to_total(total, parallelism)
        .map(|(workers, _)| workers)
        .unwrap_or_else(|_| (total.saturating_sub(2) / 2).max(1));
    *WORK.lock().expect("the work cell is not poisoned") =
        Some(Arc::new(ActivationCell::new(workers)));
    *configured = Some(total);
    true
}

/// The installed thread total, if any (the shared-runtime sizing input).
pub(super) fn configured_total() -> Option<usize> {
    *CONFIGURED_TOTAL
        .lock()
        .expect("the thread total is not poisoned")
}

/// Admits one role: `Ok(None)` gates nothing (test spawn, no thread total,
/// or a default-weight Server); `Err` is the typed account-cap refusal,
/// raised BEFORE the role root is scheduled.
pub(crate) fn admit_role(role: Option<WorkRole>) -> Result<Option<WorkRoute>, BudgetError> {
    let Some(role) = role else { return Ok(None) };
    let cell = WORK.lock().expect("the work cell is not poisoned").clone();
    let Some(cell) = cell else { return Ok(None) };
    match role {
        WorkRole::Client => Ok(Some(cell.stage_client())),
        WorkRole::Server {
            explicit_weight: Some(weight),
        } => cell.stage_server(next_instance(), weight).map(Some),
        WorkRole::Server {
            explicit_weight: None,
        } => Ok(None),
    }
}

/// The single boot commit point: publishes the staged Server account live.
pub(crate) fn commit(route: Option<&WorkRoute>) {
    if let Some(route) = route {
        route.cell.commit(route.owner);
    }
}

/// Retires a Server account (its stop/retirement point).
pub(crate) fn retire(route: Option<&WorkRoute>) {
    if let Some(route) = route {
        route.cell.retire(route.owner);
    }
}

/// Unpublishes a staged route whose boot never succeeded. Kind-aware
/// (DECISION C): a failed Client boot never retires the shared Client
/// account; a failed Server boot releases its slot and cap.
pub(crate) fn unstage(route: Option<&WorkRoute>) {
    if let Some(route) = route {
        route.cell.unstage(route.owner);
    }
}

/// DECISION C: holds one staged work route until the boot commits; a drop
/// before [`StagedRouteGuard::commit`] unstages it, so a failed
/// `generation::admit`, a failed or cancelled boot, and a dropped pending
/// start future all release the staged slot/cap.
pub(crate) struct StagedRouteGuard {
    route: Option<WorkRoute>,
}

impl StagedRouteGuard {
    pub(crate) fn new(route: WorkRoute) -> Self {
        Self { route: Some(route) }
    }

    /// A clone of the held route, if any.
    pub(crate) fn route(&self) -> Option<WorkRoute> {
        self.route.clone()
    }

    /// The boot was accepted: publish the account and stop guarding.
    pub(crate) fn commit(&mut self) {
        commit(self.route.as_ref());
        self.route = None;
    }
}

impl Drop for StagedRouteGuard {
    fn drop(&mut self) {
        unstage(self.route.as_ref());
    }
}

/// DECISION C: the activation cell belongs to the GENERATION; the reset
/// replaces it with a FRESH INACTIVE cell, so a later Client-only
/// generation never inherits an active gate.
pub(crate) fn reset_activation() {
    let total = configured_total();
    let mut work = WORK.lock().expect("the work cell is not poisoned");
    *work = total.map(|total| {
        let parallelism = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1);
        let workers = super::sized_to_total(total, parallelism)
            .map(|(workers, _)| workers)
            .unwrap_or_else(|_| (total.saturating_sub(2) / 2).max(1));
        Arc::new(ActivationCell::new(workers))
    });
}

/// The exact test-visible counters, or zeros while nothing is gated.
#[cfg(test)]
pub(crate) fn counters() -> GateCounters {
    WORK.lock()
        .expect("the work cell is not poisoned")
        .as_ref()
        .map(|cell| cell.counters())
        .unwrap_or_default()
}

/// Test-only exact service oracle for ONE owner's account, read from the
/// CURRENT generation's cell (`None` while nothing is gated or the account
/// is unregistered).
#[cfg(test)]
pub(crate) fn service_of(owner: Owner) -> Option<u128> {
    WORK.lock()
        .expect("the work cell is not poisoned")
        .as_ref()
        .and_then(|cell| cell.service_of(owner))
}

/// Test-only aggregate: the exact summed service of every live account of
/// the CURRENT cell. Server instance owners are `next_instance()`-assigned
/// and not predictable from a fixture, so the whole-cell sum is the usable
/// production-level oracle; the underlying fold is saturating. No identity
/// or secret data is exposed — fixed-point service numbers only.
#[cfg(test)]
pub(crate) fn service_total() -> u128 {
    WORK.lock()
        .expect("the work cell is not poisoned")
        .as_ref()
        .map(|cell| cell.service_total())
        .unwrap_or(0)
}

/// Test-only: the exact count of LIVE registered task records of the
/// CURRENT generation's cell (`generation > 0 && !reclaimed`), so a
/// stop/join/restart fixture proves no stale registration survives the
/// generation reset — cumulative counters cannot, because the reset
/// replaces the cell (and zeroes its counters).
#[cfg(test)]
pub(crate) fn active_roots() -> usize {
    WORK.lock()
        .expect("the work cell is not poisoned")
        .as_ref()
        .map(|cell| cell.active_roots())
        .unwrap_or(0)
}
