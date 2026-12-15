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
use std::sync::{Arc, Mutex, OnceLock};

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
}

impl BudgetState {
    const UNINSTALLED: Self = Self {
        budget: None,
        unbudgeted_server: false,
        streams: None,
        threads: None,
        generation_started: false,
    };

    pub(super) fn lock() -> std::sync::MutexGuard<'static, Self> {
        PROGRAM_BUDGET
            .get_or_init(|| Mutex::new(Self::UNINSTALLED))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

static PROGRAM_BUDGET: OnceLock<Mutex<BudgetState>> = OnceLock::new();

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
            transaction::commit_install_and_attach(&mut state, None, None, Some(totals), 1, None)?;
        Ok(handle.expect("an install always resolves the process budget"))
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

pub(crate) use work::runtime::{
    ActivationCell, GateCounters, MAX_WORK_ACCOUNTS, MAX_WORK_TASKS, Owner, TaskHandle, TaskSlot,
    WorkLane, WorkRole, WorkRoute,
};
