//! Read-only queries over the synchronous scheduler core, split out of the
//! core module by its per-file line cap. No method mutates any state.
use super::{AccountId, TaskId, TaskState};

impl super::Scheduler {
    /// The queued predicate: the core task is ACTUALLY `TaskState::Queued`.
    /// A granted task is NOT classified as queued here — a selected but
    /// unstarted grant is preserved separately by the adapter (its
    /// outstanding grant is refunded and its selection wake re-issued), and
    /// a granted-and-polling task never migrates.
    pub(crate) fn is_queued(&self, task: TaskId) -> bool {
        let Some(task_slot) = self.task_slot(task) else {
            return false;
        };
        self.tasks[task_slot].state == TaskState::Queued
    }

    /// The registered weight of a live account; `None` when invalid.
    pub(crate) fn account_weight(&self, account: AccountId) -> Option<u32> {
        let slot = self.account_slot(account)?;
        Some(self.accounts[slot].weight)
    }
}
