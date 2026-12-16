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

#[cfg(test)]
use crate::startup::facade::budget::GateCounters;
use crate::startup::facade::budget::work::runtime::ActivationCell;
use crate::startup::facade::budget::{
    BudgetError, Owner, WorkRole, WorkRoute, installed_client_weight,
};
use std::num::NonZeroU32;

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

/// Test-only install-attempt receipt: an armed seam signals WHEN the
/// installer's `install_total_checked` has *actually observed* the held
/// `CONFIGURED_TOTAL` lock via `try_lock` (`TryLockError::WouldBlock`),
/// proving the installer is parked at — not past — the reset's critical
/// section. `None` while the seam is disarmed.
#[cfg(test)]
static INSTALL_ATTEMPT_RECEIPT: Mutex<Option<std::sync::mpsc::Sender<()>>> = Mutex::new(None);

/// Test-only: arms (or disarms) the install-attempt receipt seam. The
/// sender is consumed by the next `install_total_checked` that finds the
/// `CONFIGURED_TOTAL` lock contended; until then it is stored untouched.
#[cfg(test)]
pub(crate) fn arm_install_attempt_receipt(sender: Option<std::sync::mpsc::Sender<()>>) {
    *INSTALL_ATTEMPT_RECEIPT
        .lock()
        .expect("the install-attempt receipt seam is not poisoned") = sender;
}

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

/// Untyped wrapper kept for the plain thread-total path: `false` when a
/// different total was already configured. It re-reads the installed static
/// weight, so its behavior matches the previously published weight exactly.
pub(super) fn install_total(total: usize) -> bool {
    install_total_checked(total, installed_client_weight()).is_ok()
}

/// Validates everything fallible BEFORE any mutation, then atomically
/// installs the thread total and reconfigures the cell, all under ONE lock
/// order (`CONFIGURED_TOTAL` -> `WORK` -> `INSTALLED_CLIENT_WEIGHT`, which
/// `reset_activation` shares by reading the weight under the `WORK` lock):
/// a conflicting total is a typed thread refusal, a conflicting
/// already-created Client account is typed
/// [`BudgetError::ConflictingClientWeight`], and BOTH leave the configured
/// total, the cell and the installed static untouched. The installed static
/// is published only INSIDE the `WORK` critical section AFTER the cell
/// validation succeeded, so a concurrent reset can never observe a half
/// install. Called under the budget singleton mutex from the install
/// transaction (explicit weight), or from the untyped wrapper (installed
/// weight).
pub(crate) fn install_total_checked(
    total: usize,
    client_weight: Option<NonZeroU32>,
) -> Result<(), BudgetError> {
    // Test seam: before the blocking acquisition, check whether the lock is
    // ALREADY held (e.g. by a reset parked in its critical section) and, if
    // so, send the receipt. The seam lock is dropped BEFORE the send so an
    // arming thread can never deadlock against this signal path; only a
    // clean `WouldBlock` counts — a poisoned lock falls through to the
    // ordinary `.expect` below. A `WouldBlock` try cannot poison anything,
    // so the subsequent blocking lock observes the same uncontended-on-our-
    // side state.
    #[cfg(test)]
    {
        let receipt = INSTALL_ATTEMPT_RECEIPT
            .lock()
            .expect("the install-attempt receipt seam is not poisoned")
            .take();
        if let Some(receipt) = receipt {
            if let Err(std::sync::TryLockError::WouldBlock) = CONFIGURED_TOTAL.try_lock() {
                let _ = receipt.send(());
            }
        }
    }
    let mut configured = CONFIGURED_TOTAL
        .lock()
        .expect("the thread total is not poisoned");
    let mut work = WORK.lock().expect("the work cell is not poisoned");
    if let Some(existing) = configured.as_ref() {
        if *existing != total {
            return Err(BudgetError::ConflictingProgramThreads);
        }
        if let (Some(weight), Some(cell)) = (client_weight, work.clone()) {
            // Fallible and all-or-nothing: validates before mutating.
            cell.set_client_weight(weight)?;
            ActivationCell::publish_installed_client_weight(weight);
        }
        return Ok(());
    }
    let weight = client_weight.or_else(installed_client_weight);
    let parallelism = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    let workers = super::sized_to_total(total, parallelism)
        .map(|(workers, _)| workers)
        .unwrap_or_else(|_| (total.saturating_sub(2) / 2).max(1));
    *work = Some(Arc::new(activation_cell(workers, weight)));
    *configured = Some(total);
    if let Some(weight) = weight {
        ActivationCell::publish_installed_client_weight(weight);
    }
    Ok(())
}

/// Applies a changed Client-class weight to the CURRENT cell without
/// touching the configured total (the threads-less weight install); the
/// static publication follows the cell validation inside the same `WORK`
/// critical section.
pub(crate) fn install_client_weight(client_weight: NonZeroU32) -> Result<(), BudgetError> {
    let work = WORK.lock().expect("the work cell is not poisoned");
    if let Some(cell) = work.as_ref() {
        cell.set_client_weight(client_weight)?;
    }
    ActivationCell::publish_installed_client_weight(client_weight);
    Ok(())
}

/// The activation cell for `workers` with the installed Client-class weight.
fn activation_cell(workers: usize, client_weight: Option<NonZeroU32>) -> ActivationCell {
    ActivationCell::with_client_weight(workers, client_weight)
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
        WorkRole::ClientKeyed { key } => {
            // Route by the Client's OWN key, never its destination: a live
            // same-key Server shares its single account, everyone else joins
            // the shared Client-class account.
            Ok(Some(cell.stage_client(Some(*key.as_bytes()))))
        }
        WorkRole::ServerKeyed {
            key,
            explicit_weight: Some(weight),
        } => cell
            .stage_server_keyed(Some(*key.as_bytes()), next_instance(), weight)
            .map(Some),
        WorkRole::ServerKeyed {
            key: _,
            explicit_weight: None,
        } => Ok(None),
        // The unkeyed roles are test drivers only.
        #[cfg(test)]
        WorkRole::Client => Ok(Some(cell.stage_client(None))),
        #[cfg(test)]
        WorkRole::Server {
            explicit_weight: Some(weight),
        } => cell.stage_server(next_instance(), weight).map(Some),
        #[cfg(test)]
        WorkRole::Server {
            explicit_weight: None,
        } => Ok(None),
    }
}

/// The single boot commit point: publishes the staged account live. The
/// commit is KIND-aware: a Client boot commits the generation's Client
/// class — never the Server owner the route may have captured at stage
/// time when a same-key Server was already active (committing that would
/// publish, and later retire, the Server's own account from the Client's
/// lifecycle); a Server boot commits its own account.
pub(crate) fn commit(route: Option<&WorkRoute>) {
    if let Some(route) = route {
        let owner = if route.client {
            Owner::Client
        } else {
            route.owner
        };
        route.cell.commit(owner);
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
        route.cell.unstage_route(route);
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
    // ONE consistent lock order, matching `install_total_checked`
    // (`CONFIGURED_TOTAL` -> `WORK` -> `INSTALLED_CLIENT_WEIGHT`): the
    // configured total is copied UNDER the held `CONFIGURED_TOTAL` lock,
    // so the reset can never observe a stale None/old total and then
    // overwrite a freshly installed cell after the install's critical
    // section released (the stale-cell interleaving). Both locks are
    // retained through the replacement, and the installed weight is read
    // under the held `WORK` lock, so weight publication and the cell it
    // configures cannot race a concurrent install or a competing reset.
    let configured = CONFIGURED_TOTAL
        .lock()
        .expect("the thread total is not poisoned");
    let mut work = WORK.lock().expect("the work cell is not poisoned");
    let total = *configured;
    let client_weight = installed_client_weight();
    *work = total.map(|total| {
        let parallelism = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1);
        let workers = super::sized_to_total(total, parallelism)
            .map(|(workers, _)| workers)
            .unwrap_or_else(|_| (total.saturating_sub(2) / 2).max(1));
        Arc::new(activation_cell(workers, client_weight))
    });
    drop(work);
    drop(configured);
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

/// Test-only: the exact count of LIVE account records of the CURRENT
/// generation's cell (registered cores), so a retire fixture proves the
/// account itself was unregistered — `service_total` cannot distinguish a
/// removed account from a retired zero-service tombstone.
#[cfg(test)]
pub(crate) fn live_accounts() -> usize {
    WORK.lock()
        .expect("the work cell is not poisoned")
        .as_ref()
        .map(|cell| cell.live_accounts())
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
