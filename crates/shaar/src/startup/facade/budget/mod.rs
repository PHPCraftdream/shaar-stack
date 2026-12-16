//! The program-wide budget: process totals, the singleton installer state,
//! and the budget registrations a Server attaches to.
//!
//! [`ProgramBudget::install`] reconciles the declared [`ProgramTotals`]
//! fields independently and atomically under one singleton mutex; the same
//! mutex serializes the uncapped-build mark with a stream install, so a
//! built uncapped Server and a late stream total can never interleave. The
//! builder and configuration attachments run ONE two-phase transaction on
//! that mutex: everything fallible is validated without persistent mutation
//! (including read-only registry weight/seal compatibility probes), then the
//! totals and the registration commit together — a refused build (a slowdown
//! with no account, a zero weight, a conflicting weight) leaves no trace.
//! An INSTALL-ONLY transaction commits totals alone: no identity, no
//! registration, no uncapped mark.

mod server;
mod transaction;

pub use server::{ServerActivation, ServerBudget};
pub(crate) use transaction::{
    attach_builder_budget, attach_config_budget, attach_sdk_config_budget,
};

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Wake, Waker};
use std::time::Instant;

use crate::identity::PeerKey;
use crate::network::{RegistryBudget, RegistryBudgetError};

/// Program-wide concurrent totals; an absent field inherits the installed
/// value (or no cap when nothing is installed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramTotals {
    /// Maximum concurrent service streams, or no cap when absent.
    pub streams: Option<NonZeroU32>,
    /// Shared-runtime thread total `T` (supervisor + host are reserved;
    /// accepted range `4..=u32::MAX`), or no cap when absent.
    pub threads: Option<NonZeroU32>,
}

impl ProgramTotals {
    /// Creates the program-wide stream total without a thread total.
    pub const fn new(streams: Option<NonZeroU32>) -> Self {
        Self {
            streams,
            threads: None,
        }
    }
}

/// Fixed, redacted budget setup or activation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BudgetError {
    /// A Server was built before the budget was installed, so it would stay outside it.
    ServerBuiltBeforeInstall,
    /// A server supplied zero weight.
    ZeroWeight,
    /// A server supplied a `weight` that conflicts with its live registration.
    ConflictingWeight,
    /// Registered weights exceed the representable sum.
    WeightSumOverflow,
    /// An explicit `program_streams` value conflicts with the installed totals.
    ConflictingProgramStreams,
    /// `program_threads` was configured on the role or binary path, which cannot honour a
    /// thread total yet (the SDK `Server::from_config*` accepts it).
    ProgramThreadsRefused,
    /// A declared `program_threads` conflicts with the installed thread total.
    ConflictingProgramThreads,
    /// A declared `program_threads` is below the minimum four threads.
    ProgramThreadsTooSmall,
    /// A new `program_threads` was declared after the first role started.
    ProgramThreadsAfterStart,
    /// A new `program_streams` was declared after a Server was built without one.
    ProgramStreamsAfterServerBuilt,
    /// A sink-free `Server::run` was attempted while a `program_threads`
    /// total is installed; only `start` or a configured log sink serves then.
    SinkFreeRunThreadsInstalled,
    /// The registry rejected registration or activation.
    Registry,
    /// A slowdown (`soft_streams`/`slow_bytes_per_second`) was configured
    /// but no budget account exists, so no gate could apply it.
    SlowPolicyNeedsBudget,
    /// The budget registration was made for a different identity than the
    /// Server it was attached to.
    IdentityMismatch,
    /// A declared Client-class work weight conflicts with the installed one.
    ConflictingClientWeight,
    /// A role was admitted beyond the 64 explicit Server accounts plus the
    /// one shared Client account of the async-poll work gate. This is the
    /// ONLY new refusal the work gate can produce; it is never a wire or
    /// forwarding status.
    WorkAccountCapacity,
}

impl std::fmt::Display for BudgetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ConflictingProgramStreams => {
                "program_streams conflicts with the installed program budget totals"
            }
            Self::ServerBuiltBeforeInstall => {
                "a Server was built before the program budget was installed"
            }
            Self::ZeroWeight => "budget weight must be nonzero",
            Self::ConflictingWeight => {
                "budget weight conflicts with the identity's live registration"
            }
            Self::WeightSumOverflow => "budget weight sum overflows",
            Self::ProgramThreadsRefused => "program_threads is not enforced in this version",
            Self::ConflictingProgramThreads => {
                "program_threads conflicts with the installed program budget totals"
            }
            Self::ProgramThreadsTooSmall => "program_threads must be at least four",
            Self::ProgramThreadsAfterStart => {
                "program_threads cannot be installed after the first role started"
            }
            Self::ProgramStreamsAfterServerBuilt => {
                "program_streams cannot follow an uncapped build"
            }
            Self::SinkFreeRunThreadsInstalled => {
                "program_threads is installed: a sink-free Server::run needs start or a log sink"
            }
            Self::Registry => "program budget operation failed",
            Self::SlowPolicyNeedsBudget => {
                "slow_bytes_per_second needs an installed nonzero program_streams budget"
            }
            Self::IdentityMismatch => {
                "the stream budget identity does not match the Server identity"
            }
            Self::WorkAccountCapacity => {
                "the work gate admits at most 64 explicit Server accounts plus one Client"
            }
            Self::ConflictingClientWeight => {
                "the Client-class work weight conflicts with the installed one"
            }
        })
    }
}

impl std::error::Error for BudgetError {}

impl From<RegistryBudgetError> for BudgetError {
    fn from(error: RegistryBudgetError) -> Self {
        match error {
            RegistryBudgetError::ZeroWeight => Self::ZeroWeight,
            RegistryBudgetError::ConflictingWeight => Self::ConflictingWeight,
            RegistryBudgetError::WeightSumOverflow => Self::WeightSumOverflow,
            _ => Self::Registry,
        }
    }
}

/// Process-budget handle; clones share one registry and totals cell (identity-checked at mark).
#[derive(Clone, Debug)]
pub struct ProgramBudget {
    pub(super) budget: RegistryBudget,
    pub(super) total: Arc<Mutex<ProgramTotals>>,
}

/// The singleton state: the installed budget (before it, `None`) and whether a
/// Server was built while nothing was installed. Both live behind one mutex, so
/// the install-or-refuse of [`ProgramBudget::install`] and the uncapped-build
/// mark of [`attach_builder_budget`] cannot interleave.
pub(super) struct BudgetState {
    pub(super) budget: Option<ProgramBudget>,
    pub(super) unbudgeted_server: bool,
    /// The pinned installed stream total; `None` until a stream total installs.
    pub(super) streams: Option<NonZeroU32>,
    /// The installed shared-runtime thread total; `None` until installed.
    pub(super) threads: Option<NonZeroU32>,
    /// Whether a generation (a Client or Server start, or a sink-free run)
    /// already began.
    pub(super) generation_started: bool,
    /// The explicitly installed Client-class work weight; `None` keeps the
    /// default weight of one.
    pub(super) client_weight: Option<u32>,
}

impl BudgetState {
    const UNINSTALLED: Self = Self {
        budget: None,
        unbudgeted_server: false,
        streams: None,
        threads: None,
        generation_started: false,
        client_weight: None,
    };

    pub(super) fn lock() -> std::sync::MutexGuard<'static, Self> {
        PROGRAM_BUDGET
            .get_or_init(|| Mutex::new(Self::UNINSTALLED))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

static PROGRAM_BUDGET: OnceLock<Mutex<BudgetState>> = OnceLock::new();

/// The installed Client-class work weight of the async-poll work gate; `None`
/// keeps the default weight of one. Written only by
/// [`ProgramBudget::install_with_client_weight`] under the budget singleton
/// mutex, and read by the generation install when it builds the activation cell.
static INSTALLED_CLIENT_WEIGHT: Mutex<Option<NonZeroU32>> = Mutex::new(None);

/// The explicitly installed Client-class work weight, if any (the activation
/// cell's shared Client account uses it when created).
pub(in crate::startup::facade) fn installed_client_weight() -> Option<NonZeroU32> {
    *INSTALLED_CLIENT_WEIGHT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl ProgramBudget {
    /// The critical section of the uncapped-build mark on an already-held
    /// singleton state: a Server built with an installed threads-only budget
    /// (or with nothing installed) is remembered as unbudgeted. Test-only:
    /// the production attachment marks through `commit_install_and_attach`,
    /// and the race hook below is the only other caller.
    #[cfg(test)]
    fn for_new_server_locked(state: &mut BudgetState) -> Option<Self> {
        if let Some(budget) = state.budget.as_ref() {
            if state.streams.is_some() {
                return Some(budget.clone());
            }
            // A threads-only budget has no stream account: the Server is uncapped and remembered.
            state.unbudgeted_server = true;
            return None;
        }
        state.unbudgeted_server = true;
        None
    }
    #[cfg(test)]
    pub(crate) fn isolated(total: Option<NonZeroU32>) -> Result<Self, BudgetError> {
        let budget = RegistryBudget::new(total.map(NonZeroU32::get)).map_err(BudgetError::from)?;
        let totals = Arc::new(Mutex::new(ProgramTotals::new(total)));
        Ok(Self {
            budget,
            total: totals,
        })
    }
    /// Installs the totals per-field (NEITHER field on conflict; omitted
    /// inherits) through the shared transactional commit; atomic.
    pub fn install(totals: ProgramTotals) -> Result<Self, BudgetError> {
        let mut state = BudgetState::lock();
        let (handle, _) =
            transaction::commit_install_and_attach(&mut state, None, None, Some(totals), 1, None, false)?;
        Ok(handle.expect("an install always resolves the process budget"))
    }

    /// Installs the totals and the Client-class work weight atomically: an
    /// equal re-install shares, a conflicting weight is refused typed and
    /// mutates neither the totals nor the weight. The weight applies to the
    /// shared Client-class account WHEN CREATED (the normal default stays 1)
    /// and never activates the gate by itself.
    pub fn install_with_client_weight(
        totals: ProgramTotals,
        client_weight: NonZeroU32,
    ) -> Result<Self, BudgetError> {
        let mut state = BudgetState::lock();
        if state
            .client_weight
            .is_some_and(|installed| installed != client_weight.get())
        {
            return Err(BudgetError::ConflictingClientWeight);
        }
        // Staged before the transaction so a fresh activation cell is built
        // with the weight in the same critical section; both cells are
        // restored on refusal, so a conflicting or failing install leaves no
        // trace (the singleton mutex excludes every concurrent observer).
        let previous_state_weight = state.client_weight;
        let previous_installed = installed_client_weight();
        state.client_weight = Some(client_weight.get());
        *INSTALLED_CLIENT_WEIGHT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(client_weight);
        let committed = transaction::commit_install_and_attach(
            &mut state,
            None,
            None,
            Some(totals),
            1,
            None,
            previous_state_weight != Some(client_weight.get()),
        );
        if committed.is_err() {
            state.client_weight = previous_state_weight;
            *INSTALLED_CLIENT_WEIGHT
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = previous_installed;
        }
        committed.map(|(handle, _)| handle.expect("an install always resolves the process budget"))
    }

    /// Atomically claims a generation start: `false` when a thread total is
    /// already installed. A sink-free `Server::run` refuses then, typed; a
    /// managed `start` may still serve through the sized generation.
    pub(crate) fn claim_generation_start() -> bool {
        let mut state = BudgetState::lock();
        if state.threads.is_some() {
            return false;
        }
        state.generation_started = true;
        true
    }
    /// Whether this handle's totals carry a stream account.
    pub(crate) fn has_stream_account(&self) -> bool {
        self.total
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .streams
            .is_some()
    }
    /// Test-only oracle: the current charge count of one registered key's account, exactly
    /// as the budget registry reports it. Used by the dispatch fixtures to observe real
    /// charges through the SAME [`ProgramBudget`] handle a real Server fixture registers with.
    #[cfg(test)]
    pub(crate) fn charges(&self, key: [u8; 32]) -> Option<u32> {
        self.budget.charges(key)
    }
}

/// Test-only seam for deterministic serialization of the singleton critical sections: runs `f`
/// while the singleton budget mutex is held, so a concurrent [`ProgramBudget::install`]
/// provably cannot complete until `f` returns. The test then observes a mark before
/// releasing the lock, pinning the "mark wins" interleaving that the barrier-based race
/// test cannot. No global hook state is added: the guard never leaves this module.
#[cfg(test)]
pub(crate) mod budget_test_hooks {
    /// The locked singleton state; only the mark operation is exposed.
    pub(crate) struct LockedBudgetState {
        guard: std::sync::MutexGuard<'static, super::BudgetState>,
    }

    impl LockedBudgetState {
        /// Reproduces the uncapped-build mark on an already-held singleton state.
        pub(crate) fn mark_unbudgeted_server(&mut self) {
            assert!(
                super::ProgramBudget::for_new_server_locked(&mut self.guard).is_none(),
                "no budget is installed before the mark"
            );
        }
    }

    pub(crate) fn lock<R>(f: impl FnOnce(&mut LockedBudgetState) -> R) -> R {
        let guard = super::BudgetState::lock();
        f(&mut LockedBudgetState { guard })
    }

    /// `true` exactly when the singleton budget mutex can be locked right now: the test's
    /// installer thread reports `false` while the main thread holds the lock through
    /// [`lock`], proving the blockage without any timed wait. Poisoning is not occupancy:
    /// `BudgetState::lock` recovers from poison, so only a live holder reports `false`.
    pub(crate) fn try_lock_available() -> bool {
        let probe = super::PROGRAM_BUDGET
            .get_or_init(|| super::Mutex::new(super::BudgetState::UNINSTALLED))
            .try_lock();
        !matches!(probe, Err(std::sync::TryLockError::WouldBlock))
    }

    /// `true` once any generation start (a role start or a sink-free run)
    /// claimed the startup slot.
    pub(crate) fn generation_started() -> bool {
        super::BudgetState::lock().generation_started
    }
}

pub(crate) mod work;

// The public gate types live here (not in `work::runtime`) so the adapter
// module stays within the per-file line cap; they are re-exported verbatim.
/// The lane of one wrapped task: `Host` is the role root, `Worker` a descendant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum WorkLane {
    #[default]
    Host,
    Worker,
}
/// The admitted role of a spawned root: an explicit weight activates. The
/// keyed variants carry the role's OWN peer key (never a destination): a
/// keyed Client routes by that key, sharing the single account of a
/// same-key explicit-weight Server when one is live, and a keyed Server
/// names its single account so same-key Clients can find it. The unkeyed
/// variants keep the pre-keying admission shape (test drivers).
#[derive(Clone, Copy, Debug)]
pub(crate) enum WorkRole {
    Client,
    /// A Client admitted by its own peer key.
    ClientKeyed { key: PeerKey },
    Server { explicit_weight: Option<NonZeroU32> },
    /// A Server admitted with its own peer key; its single account is
    /// matchable by same-key keyed Clients.
    ServerKeyed {
        key: PeerKey,
        explicit_weight: Option<NonZeroU32>,
    },
}
/// Test-visible counters: allocations, registrations, grants, fail-opens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GateCounters {
    pub(crate) allocations: u64,
    pub(crate) registrations: u64,
    pub(crate) grants: u64,
    pub(crate) ungated_fail_open: u64,
}
/// The logical owner a route charges: Client or one Server instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Owner {
    #[default]
    Client,
    Server(u64),
}

/// Adapter task state; the queue/queueing truth itself lives in the core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum State {
    #[default]
    Idle,
    Queued,
    Selected,
    Polling,
    Terminal,
}

/// A role's route into the gate: unroutable routes poll ungated. `client`
/// marks a CLIENT route: its unstage only releases its own stage count
/// (never a Server account), and `key` is the Client's own key, recorded on
/// every task registered through the route so a live route change can
/// migrate the task.
#[derive(Clone)]
pub(crate) struct WorkRoute {
    pub(crate) cell: Arc<ActivationCell>,
    pub(crate) owner: Owner,
    pub(crate) client: bool,
    pub(crate) key: Option<[u8; 32]>,
    /// The shared retirement lease of a KEYED explicit-weight Server route:
    /// `Arc`-shared by every clone of this route, and the FINAL clone's drop
    /// retires the Server's account. Attached ONLY to keyed Server routes —
    /// never to Client or unkeyed routes. `Running`'s stop/drop retirement
    /// construction in `startup::facade::runtime` matches only the unkeyed
    /// `WorkRole::Server` variant, so a keyed Server's account would
    /// otherwise never receive `Running::retire`; the role's composite sink
    /// context (and its wrapped descendants) hold route clones, and the
    /// runtime's post-join `drop(context)` runs only AFTER the per-role
    /// drain has quiesced every wrapped descendant, so the final inner drop
    /// — and with it the retirement — strictly follows the drain. A
    /// duplicate retire (stage failure `unstage` already retires) is
    /// idempotent: a retired account is never resolved by owner again.
    pub(crate) lease: Option<Arc<RouteLease>>,
}

/// The inner retirement lease shared by all clones of ONE keyed Server
/// route (`Arc`); the final drop retires the named Server account. The
/// retire is the ordinary synchronous `ActivationCell::retire`: it takes
/// the gate lock, forwards retained wakers through `with_dispatch` after
/// unlock, and never holds a lock across an await.
pub(crate) struct RouteLease {
    cell: Arc<ActivationCell>,
    owner: Owner,
}

impl RouteLease {
    pub(crate) fn new(cell: Arc<ActivationCell>, owner: Owner) -> Self {
        Self { cell, owner }
    }
}

impl Drop for RouteLease {
    fn drop(&mut self) {
        self.cell.retire(self.owner);
    }
}

/// Redacted `Debug`: the route's identity data is never printed.
impl std::fmt::Debug for WorkRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkRoute").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TaskSlot {
    pub(crate) slot: u32,
    pub(crate) generation: u64,
}

/// Registration handle; its drop cancels under the gate lock.
pub(crate) struct TaskHandle {
    pub(crate) cell: Arc<ActivationCell>,
    pub(crate) id: TaskSlot,
}

impl Drop for TaskHandle {
    fn drop(&mut self) {
        self.cell.cancel(self.id);
    }
}

/// Global task-arena bound (four 4,096-socket spray maxima; planning estimate).
pub(crate) const MAX_WORK_TASKS: usize = 16_384;
/// 64 explicit Server accounts plus the one shared Client account.
pub(crate) const MAX_WORK_ACCOUNTS: usize = 65;

/// The monotonic instant the poll guards measure from: `Instant::now()`,
/// overridden under `#[cfg(test)]` by [`set_test_clock`] so measured poll
/// costs are deterministic in the fairness fixtures (the ONE test seam).
pub(crate) fn now() -> std::time::Instant {
    #[cfg(test)]
    {
        // Thread-local on purpose: the test poll driver and the polled
        // futures run synchronously on the calling test thread, so a
        // shared static mutex would leak pins across parallel tests.
        let at = TEST_CLOCK.with(|clock| *clock.borrow());
        if let Some(at) = at {
            return at;
        }
    }
    std::time::Instant::now()
}

#[cfg(test)]
thread_local! {
    static TEST_CLOCK: std::cell::RefCell<Option<std::time::Instant>> =
        const { std::cell::RefCell::new(None) };
}

/// Pins the test clock: every later `now()` on THIS thread returns `at`
/// until released.
#[cfg(test)]
pub(crate) fn set_test_clock(at: Option<std::time::Instant>) {
    TEST_CLOCK.with(|clock| *clock.borrow_mut() = at);
}

pub(crate) use work::runtime::ActivationCell;

impl Wake for GateWaker {
    fn wake(self: Arc<Self>) {
        // A wake that outlives its cell (a reset generation) is inert.
        if let Some(cell) = self.cell.upgrade() {
            cell.wake_task(self.id);
        }
    }
}

/// The gate waker of one task slot (`Wake` impl above); it holds its cell
/// weakly, so a retained clone never pins an old generation.
pub(crate) struct GateWaker {
    pub(crate) cell: Weak<ActivationCell>,
    pub(crate) id: TaskSlot,
}

/// A role's route into the gate: unroutable routes poll ungated.
impl WorkRoute {
    /// Latest poll routability. A keyed Client route is NOT frozen at stage
    /// time: every check re-resolves its own key under the gate lock (the
    /// committed live same-key Server account when one exists, else the
    /// Client class); Server and unkeyed Client routes resolve their
    /// captured owner exactly as staged.
    pub(crate) fn routable(&self) -> bool {
        let gate = self.cell.lock();
        let owner = gate.route_owner_of(self);
        gate.account_slot_by_owner(owner)
            .is_some_and(|slot| gate.accounts[slot].committed && !gate.accounts[slot].retired)
    }
}

// The stage/commit/retire admission entry points of the cell live in
// `work::runtime::admission` (per-file line cap); they are inherent methods.

impl ActivationCell {
    /// The exact test-visible counters, or zeros while nothing is gated.
    #[cfg(test)]
    pub(crate) fn counters(&self) -> GateCounters {
        self.lock().counters
    }

    /// Test-only: the exact count of LIVE registered task records of the
    /// gate (`generation > 0 && !reclaimed`), so a stop/join/restart fixture
    /// proves no stale registration survives without cumulative deltas.
    #[cfg(test)]
    pub(crate) fn active_roots(&self) -> usize {
        self.lock().active_tasks()
    }

    /// The fixed-point service of the owner's account (test oracle).
    #[cfg(test)]
    pub(crate) fn service_of(self: &Arc<Self>, owner: Owner) -> Option<u128> {
        let gate = self.lock();
        let slot = gate.account_slot_by_owner(owner)?;
        // The core returns `None` for an unregistered account.
        gate.sched.service(gate.accounts[slot].core)
    }

    /// Test-only aggregate: the exact summed service of every LIVE account.
    /// Server instance owners are `next_instance()`-assigned and not
    /// predictable from a fixture, so the whole-cell sum is the usable
    /// production-level oracle; the fold is saturating, never wrapping.
    #[cfg(test)]
    pub(crate) fn service_total(&self) -> u128 {
        let gate = self.lock();
        gate.accounts
            .iter()
            .filter(|account| gate.live(account))
            .fold(0u128, |sum, account| {
                sum.saturating_add(gate.sched.service(account.core).unwrap_or(0))
            })
    }
}

/// One acquired poll turn: owns exactly one grant and one lane slot.
/// Dropping it before `start` refunds the reservation and releases the
/// slot; the caller builds the inner `Context` BEFORE calling `start`.
pub(crate) struct OwnedPollGuard {
    cell: Arc<ActivationCell>,
    id: TaskSlot,
    token: u64,
    armed: bool,
    started: bool,
}

impl OwnedPollGuard {
    /// The gate waker for the inner future's `Context`; never the
    /// executor's waker.
    pub(crate) fn gate_waker(&self) -> Waker {
        self.cell.gate_waker_of(self.id)
    }

    /// Consumes this turn into a [`PollingGuard`]. `start_turn` is the ONE
    /// `Selected -> Polling` transition under the gate lock: if it loses a
    /// race to retirement it returns a guard whose [`PollingGuard::won`]
    /// is `false` (the grant was refunded by the retirement itself, and
    /// neither drop of this turn nor of the guard refunds or settles).
    pub(crate) fn start(mut self) -> PollingGuard {
        let won = self.armed && self.cell.start_turn(self.id, self.token);
        // Consumed: `Drop` refunds only an unconsumed turn, and a lost
        // race was already refunded by the retirement itself.
        self.started = true;
        PollingGuard {
            cell: Arc::clone(&self.cell),
            id: self.id,
            token: self.token,
            settled: !won,
            at: now(),
        }
    }
}

impl Drop for OwnedPollGuard {
    fn drop(&mut self) {
        if !self.started {
            self.cell.refund_turn(self.id, self.token);
        }
    }
}

/// A started grant: settles the measured elapsed poll wall-time exactly
/// once, quantized to at least one nanosecond tick, on `finish_pending`,
/// `finish_ready` or `drop` (unwind included).
pub(crate) struct PollingGuard {
    cell: Arc<ActivationCell>,
    id: TaskSlot,
    token: u64,
    settled: bool,
    at: Instant,
}

impl PollingGuard {
    /// Whether the start won the `Selected -> Polling` transition. A lost
    /// race means the grant was refunded by retirement: never settle, and
    /// never poll under the gate waker.
    pub(crate) fn won(&self) -> bool {
        !self.settled
    }

    /// Settles: requeues iff one wake is pending, otherwise the task goes
    /// idle; the slot releases and eligible work dispatches.
    pub(crate) fn finish_pending(mut self) {
        self.settle(true);
    }

    /// Settles as terminal; any pending wake is cleared before the release
    /// and redispatch, so a self-wake cannot requeue the task.
    pub(crate) fn finish_ready(mut self) {
        self.settle(false);
    }

    fn settle(&mut self, pending_request: bool) {
        if self.settled {
            return;
        }
        self.settled = true;
        let elapsed = (now() - self.at).as_nanos().min(u64::MAX as u128) as u64;
        let cost = elapsed.max(1);
        self.cell
            .settle_turn(self.id, self.token, cost, pending_request);
    }
}
