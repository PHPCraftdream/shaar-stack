//! Generation-scoped work-gate wiring: the configured thread total and the
//! shared activation cell of the async-poll work gate.
//!
//! The cell exists once a thread total is installed, but allocates no
//! scheduler world until the first explicit-weight Server activates the
//! gate; the account boot commit, retirement and fail-open rules live in
//! [`ActivationCell`]. The worker slot count comes from the same
//! supervisor/host-reserving split the shared runtime uses.

use std::sync::{Arc, Mutex};

use crate::startup::facade::budget::BudgetError;
use crate::startup::facade::budget::work::runtime::{
    ActivationCell, GateCounters, WorkRole, WorkRoute, next_instance,
};

/// The configured process thread total (`T`), installed by the budget
/// install before the first generation starts.
pub(super) static CONFIGURED_TOTAL: Mutex<Option<usize>> = Mutex::new(None);

/// The shared activation cell; `None` while no thread total is installed.
static WORK: Mutex<Option<Arc<ActivationCell>>> = Mutex::new(None);

/// The private test layout: supervisor=1, host=1, one worker, two blocking
/// slots — the whole SDK topology then fits a five-live-thread ceiling.
#[cfg(test)]
pub(super) fn test_layout() -> Option<(usize, usize)> {
    *super::probe::TEST_LAYOUT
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
pub(super) fn admit_role(role: Option<WorkRole>) -> Result<Option<WorkRoute>, BudgetError> {
    let Some(role) = role else { return Ok(None) };
    let cell = WORK
        .lock()
        .expect("the work cell is not poisoned")
        .clone();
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
pub(super) fn commit(route: Option<&WorkRoute>) {
    if let Some(route) = route {
        route.cell.commit(route.owner);
    }
}

/// Retires a Server account (its stop/retirement point).
pub(super) fn retire(route: Option<&WorkRoute>) {
    if let Some(route) = route {
        route.cell.retire(route.owner);
    }
}

/// Unpublishes a staged route whose boot never succeeded.
pub(super) fn unstage(route: Option<&WorkRoute>) {
    if let Some(route) = route {
        route.cell.unstage(route.owner);
    }
}

/// The exact test-visible counters, or zeros while nothing is gated.
pub(crate) fn counters() -> GateCounters {
    WORK.lock()
        .expect("the work cell is not poisoned")
        .as_ref()
        .map(|cell| cell.counters())
        .unwrap_or_default()
}
