//! Test-only seam for deterministic serialization of the singleton critical sections: runs `f`
//! while the singleton budget mutex is held, so a concurrent `ProgramBudget::install`
//! provably cannot complete until `f` returns. The test then observes a mark before
//! releasing the lock, pinning the "mark wins" interleaving that the barrier-based race
//! test cannot. No global hook state is added: the guard never leaves this module.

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
