//! The route-migration critical sections of the work-gate adapter
//! ([`super`]): moving Client-keyed task records between the shared
//! Client-class account and the single account of the same-key Server,
//! under the ONE gate lock. Idle, queued and selected tasks migrate with
//! their queued eligibility preserved; a task already in `Polling` stays
//! on its old account and keeps its grant through settlement. Every waker
//! is handed to the caller for post-unlock delivery; no executor or user
//! waker is invoked, cloned into a wake, or dropped while the lock is held.

use std::sync::Arc;
use std::task::Waker;

use super::super::super::{Owner, State};
use super::{WorkGate, lane_worker};

impl WorkGate {
    pub(in crate::startup::facade::budget) fn account_slot_by_owner(
        &self,
        owner: Owner,
    ) -> Option<usize> {
        #[cfg(test)]
        self.index_reads.set(self.index_reads.get() + 1);
        let slot = *self.owner_index.get(&owner)?;
        let account = self.accounts.get(slot)?;
        (account.owner == owner && self.live(account)).then_some(slot)
    }

    /// The owner of the committed, live, not-retired Server account named
    /// by `key`, if any. A RETIRED same-key Server never resolves here: its
    /// Clients must fall back to the Client class even before the tombstone.
    pub(super) fn committed_server_owner_of_key(&self, key: [u8; 32]) -> Option<Owner> {
        #[cfg(test)]
        self.key_reads.set(self.key_reads.get() + 1);
        let slot = *self.committed_key_index.get(&key)?;
        self.accounts
            .get(slot)
            .filter(|a| a.key == Some(key) && self.live(a) && a.committed && !a.retired)?;
        Some(self.accounts[slot].owner)
    }

    /// The owner a route resolves to RIGHT NOW, under the gate lock. A
    /// keyed Client route is dynamic: the committed live same-key Server
    /// account when one exists, else the shared Client class. Server and
    /// unkeyed Client routes keep their captured owner exactly.
    pub(in crate::startup::facade::budget) fn route_owner_of(
        &self,
        route: &super::super::super::WorkRoute,
    ) -> Owner {
        if route.client
            && let Some(key) = route.key
        {
            return self
                .committed_server_owner_of_key(key)
                .unwrap_or(Owner::Client);
        }
        route.owner
    }

    /// The post-settlement route refresh of ONE keyed-Client task, under
    /// the same gate lock as its settlement: its charge just settled on the
    /// account the record still names (a same-key Server that retired
    /// mid-poll); before its NEXT charged poll it re-resolves its own key
    /// (committed live same-key Server account, else the shared
    /// Client-class account, created on demand) and migrates, preserving
    /// its queued eligibility and its stored wakers (an `Arc` move only).
    /// Never called for a terminal or still-polling task.
    pub(super) fn refresh_keyed_route_locked(
        &mut self,
        task_slot: usize,
        _notify: &mut Vec<Arc<Waker>>,
    ) {
        let Some(key) = self.tasks[task_slot].route_key else {
            return;
        };
        if matches!(
            self.tasks[task_slot].state,
            State::Polling | State::Terminal
        ) {
            return;
        }
        let target = self
            .committed_server_owner_of_key(key)
            .and_then(|owner| self.account_slot_by_owner(owner))
            .or_else(|| self.client_account_slot_or_create());
        let Some(to_slot) = target else {
            return;
        };
        if self.tasks[task_slot].account != to_slot as u32 {
            self.migrate_task_locked(task_slot, to_slot);
        }
    }

    /// Migrates every Client-keyed task named by `key` onto the account at
    /// `to_slot`, then dispatches eligible work. Tasks already in `Polling`
    /// or `Terminal` stay where they are.
    pub(super) fn migrate_clients_locked(
        &mut self,
        key: [u8; 32],
        to_slot: usize,
        notify: &mut Vec<Arc<Waker>>,
    ) {
        for task_slot in 0..self.tasks.len() {
            // Copy before any mutation: the record borrow must not live
            // across the `&mut self` migration calls below.
            let matches = {
                let task = &self.tasks[task_slot];
                task.generation > 0
                    && task.route_key == Some(key)
                    && task.account != to_slot as u32
                    && !matches!(task.state, State::Polling | State::Terminal)
            };
            if matches {
                self.migrate_task_locked(task_slot, to_slot);
            }
        }
        self.dispatch_worker_locked(None, notify);
    }

    /// Migrates matching Client-keyed tasks HOME to the shared
    /// Client-class account before their Server account closes; the shared
    /// account is created (at the installed Client-class weight) when
    /// absent, inheriting the generation's Client boot acceptance.
    pub(super) fn migrate_clients_home_locked(
        &mut self,
        key: [u8; 32],
        notify: &mut Vec<Arc<Waker>>,
    ) {
        // The shared class is created only when a keyed task really moves
        // home; a Polling task re-resolves its route at its own settlement.
        let migrating = self.tasks.iter().any(|task| {
            task.generation > 0
                && task.route_key == Some(key)
                && !matches!(task.state, State::Polling | State::Terminal)
        });
        if !migrating {
            return;
        }
        let Some(to_slot) = self.client_account_slot_or_create() else {
            return;
        };
        self.migrate_clients_locked(key, to_slot, notify);
    }

    /// The shared Client-class account slot, created on demand.
    fn client_account_slot_or_create(&mut self) -> Option<usize> {
        if let Some(slot) = self.account_slot_by_owner(Owner::Client) {
            return Some(slot);
        }
        // Allocate the scheduler world if it never activated: the migrating
        // tasks need a live core account to re-admit onto.
        self.activate_locked();
        if let Some(slot) = self.account_slot_by_owner(Owner::Client) {
            return Some(slot);
        }
        let slot = self.new_account_locked(self.client_weight, Owner::Client);
        self.accounts[slot].committed = self.client_committed;
        Some(slot)
    }

    /// Moves ONE task record onto the account at `to_slot`. The core task
    /// is cancelled on the old account and re-admitted on the new one; a
    /// selected but unstarted grant is refunded at zero first, so exactly
    /// one grant per task is ever outstanding. A queued (or selected)
    /// task is re-woken on the new account, preserving its eligibility; an
    /// idle task stays idle.
    fn migrate_task_locked(&mut self, task_slot: usize, to_slot: usize) {
        let from_slot = self.tasks[task_slot].account as usize;
        // The adapter account HANDLE COUNT moves with the record: the old
        // account must not leak retired holding a phantom handle, and the
        // destination must not unregister while this handle lives. Both
        // happen atomically under this lock, and the old account's
        // unregister check runs only AFTER the moved task/grant state is
        // consistent (at each return path below).
        self.accounts[from_slot].handles = self.accounts[from_slot].handles.saturating_sub(1);
        self.accounts[to_slot].handles += 1;
        if !lane_worker(self.tasks[task_slot].lane) {
            // The Host lane holds no core task; only the routed account moves.
            self.tasks[task_slot].account = to_slot as u32;
            self.maybe_unregister_locked(from_slot);
            return;
        }
        // Queue eligibility is the CORE's truth, snapshotted BEFORE the
        // settle/cancel below mutates it: the replacement re-wakes only a
        // task the core actually holds queued. A selected-but-unstarted
        // adapter task (core `Granted`, never classified as queued) is
        // preserved separately: its outstanding grant refunds at zero and
        // its selection wake is re-issued on the new account. An idle task —
        // or an adapter-queued record whose core eligibility already lapsed
        // with no outstanding grant — stays unwoken. Synchronous reads only
        // — no await and no executor waker runs under this lock; wakers
        // leave via `notify`. Polling/Terminal tasks never reach this point.
        let old_core = self.tasks[task_slot].core;
        let requeue =
            self.sched.is_queued(old_core) || self.tasks[task_slot].state == State::Selected;
        if self.tasks[task_slot].state == State::Selected {
            if let Some(grant) = self.tasks[task_slot].grant.take() {
                // The core replaces the reservation and drops its own
                // outstanding count for this grant.
                self.sched.settle(grant, 0);
            }
            self.worker_free += 1;
        }
        self.sched.cancel(old_core);
        let new_core = self
            .sched
            .admit(self.accounts[to_slot].core)
            .expect("a live account re-admits a migrated task");
        {
            let task = &mut self.tasks[task_slot];
            task.core = new_core;
            task.account = to_slot as u32;
            if task.state == State::Selected {
                task.state = State::Queued;
                task.pending = false;
            }
        }
        // Reindex: only the entries naming THIS record move (Host records
        // never index; they share `TaskId::default()`).
        let old_index = old_core.slot as usize;
        if self.core_index.get(old_index) == Some(&Some(task_slot as u32)) {
            self.core_index[old_index] = None;
        }
        let new_index = new_core.slot as usize;
        if self.core_index.len() <= new_index {
            self.core_index.resize(new_index + 1, None);
        }
        self.core_index[new_index] = Some(task_slot as u32);
        if requeue {
            let _ = self.sched.wake(new_core);
        }
        // The moved task and its grant are consistent now: only here may the
        // old account's unregister check run (its handle count moved above).
        self.maybe_unregister_locked(from_slot);
    }
}
