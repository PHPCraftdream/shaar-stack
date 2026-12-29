//! The `impl WorkGate` methods of the async-poll work-gate adapter
//! ([`super`]): the gate-lock critical sections over the ONE core
//! scheduler, split out of the runtime module by responsibility. Parent
//! items (types, helpers) are reached through `super`.

use std::sync::Arc;
use std::task::Waker;

use super::super::super::GateWaker;
use super::super::super::{MAX_WORK_TASKS, Owner, State, TaskSlot, WorkLane};
use super::super::TaskId;
use super::{TaskRec, WorkGate, lane_worker, next_generation};

/// What one acquire returns: the turn (cost-start flag pair) when granted, the
/// wakers to notify and the stale wakers to drop, both after unlocking.
type Acquired = (Option<(u64, bool)>, Vec<Arc<Waker>>, Option<Arc<Waker>>);

impl WorkGate {
    /// Whether the record's CORE account is still live (not unregistered).
    pub(in crate::startup::facade::budget) fn live(&self, account: &super::AccountRec) -> bool {
        self.sched.accounts[account.core.slot as usize].live
    }

    /// Allocates the scheduler world once, on the FIRST explicit Server:
    /// one Client account, then one per staged explicit Server, in order.
    pub(in crate::startup::facade::budget) fn activate_locked(&mut self) {
        if !self.active {
            self.active = true;
            self.counters.allocations += 1;
            if self.staged_clients > 0 {
                self.ensure_client_locked();
            }
        }
        for (owner, weight, key) in std::mem::take(&mut self.staged_servers) {
            let slot = self.new_account_locked(weight, owner);
            self.accounts[slot].key = key;
        }
    }

    /// Creates the shared Client account (at the installed Client-class
    /// weight, default one) when any Client boot is staged. It is NOT
    /// committed here: only the boot-acceptance commit
    /// (`commit(Owner::Client)`) makes it routable, exactly like a Server.
    pub(in crate::startup::facade::budget) fn ensure_client_locked(&mut self) {
        if self
            .accounts
            .iter()
            .any(|a| a.owner == Owner::Client && self.live(a))
        {
            return;
        }
        let slot = self.new_account_locked(self.client_weight, Owner::Client);
        self.accounts[slot].committed = self.client_committed;
    }

    /// Registers one core account and its adapter record; returns the slot.
    pub(super) fn new_account_locked(&mut self, weight: u32, owner: Owner) -> usize {
        let core = self
            .sched
            .register(weight)
            .expect("a nonzero weight registers");
        let slot = match self.free_accounts.pop() {
            Some(slot) => slot as usize,
            None => {
                self.accounts.push(super::AccountRec::default());
                self.accounts.len() - 1
            }
        };
        self.accounts[slot] = super::AccountRec {
            core,
            owner,
            ..super::AccountRec::default()
        };
        self.owner_index.insert(owner, slot);
        slot
    }

    /// Test-only: the exact count of LIVE registered task records —
    /// `generation > 0 && !reclaimed` — so a restart scenario can prove no
    /// stale registration survives a stop/join without trusting cumulative
    /// counter deltas (the last join of a generation replaces the cell).
    #[cfg(test)]
    pub(in crate::startup::facade::budget) fn active_tasks(&self) -> usize {
        self.tasks
            .iter()
            .filter(|task| task.generation > 0 && !task.reclaimed)
            .count()
    }

    pub(in crate::startup::facade::budget) fn retire_locked(
        &mut self,
        slot: usize,
        notify: &mut Vec<Arc<Waker>>,
        stale: &mut Vec<Arc<Waker>>,
    ) {
        self.accounts[slot].retired = true;
        if let Some(key) = self.accounts[slot].key
            && self.committed_key_index.get(&key) == Some(&slot)
        {
            self.committed_key_index.remove(&key);
        }
        let account_slot = slot as u32;
        for task_slot in 0..self.tasks.len() {
            // Copy before any mutation: the record borrow must not live
            // across the `&mut self` terminal/cancel calls below.
            let (task_account, generation, state, task_core) = {
                let task = &self.tasks[task_slot];
                (task.account, task.generation, task.state, task.core)
            };
            // Match on the RECORD's account slot (set at admission), never
            // on the core task slot: Host records share `TaskId::default()`
            // (core slot 0) and would mis-match otherwise.
            if task_account != account_slot || generation == 0 || state == State::Terminal {
                continue;
            }
            match state {
                // Selected but unstarted: refund, release, repoll ungated.
                State::Selected => {
                    self.terminal_task_locked(task_slot, slot, Some(0), true, notify, stale);
                }
                State::Idle | State::Queued => {
                    // Cancel unlinks queued work in the core in O(1).
                    self.sched.cancel(task_core);
                    self.tasks[task_slot].state = State::Terminal;
                    self.tasks[task_slot].retire_terminal = true;
                }
                // Started polls finish and settle on the old account.
                State::Polling | State::Terminal => {}
            }
            self.forward_outer(task_slot, notify);
        }
        self.dispatch_worker_locked(None, notify);
        self.maybe_unregister_locked(slot);
    }

    /// The exactly-once terminal reclamation; drops the disposed outer and
    /// gate wakers after unlock, and clears this record's O(1) core index.
    fn reclaim_task_locked(&mut self, task_slot: usize, stale: &mut Vec<Arc<Waker>>) {
        if self.tasks[task_slot].reclaimed {
            return;
        }
        let core_slot = self.tasks[task_slot].core.slot as usize;
        {
            let task = &mut self.tasks[task_slot];
            task.reclaimed = true;
            task.state = State::Terminal;
            task.generation = next_generation(task.generation);
            if let Some(waker) = task.outer.take() {
                stale.push(waker);
            }
            if let Some(waker) = task.gate.take() {
                stale.push(waker);
            }
        }
        // Only the entry naming THIS record is cleared: Host records never
        // index (they share `TaskId::default()`).
        if self.core_index.get(core_slot) == Some(&Some(task_slot as u32)) {
            self.core_index[core_slot] = None;
        }
        self.free_tasks.push(task_slot as u32);
    }

    /// The settle-then-cancel terminal tail: refunds the grant at
    /// `Some(cost)` (already settled when `None`), then cancels, releases
    /// the slot and dispatches; `retire_mark` only for retirement kills.
    fn terminal_task_locked(
        &mut self,
        task_slot: usize,
        account_slot: usize,
        cost: Option<u64>,
        retire_mark: bool,
        notify: &mut Vec<Arc<Waker>>,
        stale: &mut Vec<Arc<Waker>>,
    ) {
        if let Some(cost) = cost
            && let Some(grant) = self.tasks[task_slot].grant.take()
        {
            // The core replaces the reservation and drops its own
            // outstanding count for this grant.
            self.sched.settle(grant, cost);
        }
        let core = self.tasks[task_slot].core;
        self.sched.cancel(core);
        self.tasks[task_slot].state = State::Terminal;
        self.tasks[task_slot].retire_terminal = retire_mark;
        self.worker_free += 1;
        if self.tasks[task_slot].handle_gone {
            self.reclaim_task_locked(task_slot, stale);
        }
        self.dispatch_worker_locked(None, notify);
        self.maybe_unregister_locked(account_slot);
    }

    /// Physical unregister waits for the last grant and the last handle.
    pub(super) fn maybe_unregister_locked(&mut self, slot: usize) {
        let core_slot = self.accounts[slot].core.slot as usize;
        let account = &self.accounts[slot];
        if account.owner == Owner::Server(u64::MAX)
            || !account.retired
            || account.handles > 0
            || self.sched.accounts[core_slot].outstanding > 0
        {
            return;
        }
        // The core unregisters with zero outstanding grants here: every
        // live grant was settled (or refunded) before this point.
        if self.owner_index.get(&self.accounts[slot].owner) == Some(&slot) {
            self.owner_index.remove(&self.accounts[slot].owner);
        }
        self.sched.unregister(self.accounts[slot].core);
        self.accounts[slot].owner = Owner::Server(u64::MAX); // tombstone
        self.accounts[slot].key = None;
        self.accounts[slot].committed = false;
        self.free_accounts.push(slot as u32);
    }

    pub(super) fn register_locked(
        &mut self,
        owner: Owner,
        route_key: Option<[u8; 32]>,
        lane: WorkLane,
        cell: &Arc<super::ActivationCell>,
    ) -> Option<TaskSlot> {
        let slot = self.account_slot_by_owner(owner)?;
        if !self.accounts[slot].committed || self.accounts[slot].retired {
            return None;
        }
        if self.tasks.len() - self.free_tasks.len() >= MAX_WORK_TASKS {
            // Arena full: this ONE task runs ungated (fail open, counted).
            self.counters.ungated_fail_open += 1;
            return None;
        }
        // The Host lane holds NO core task (its gate wake and terminal
        // lifecycle never use the core queue), so its adapter record is
        // admitted without `sched.admit`.
        let core = if lane_worker(lane) {
            self.sched.admit(self.accounts[slot].core)?
        } else {
            TaskId::default()
        };
        let task_slot = match self.free_tasks.pop() {
            Some(task_slot) => task_slot as usize,
            None => {
                self.tasks.push(TaskRec::default());
                self.tasks.len() - 1
            }
        };
        let generation = {
            let previous = &self.tasks[task_slot];
            // A reclaimed slot was already bumped at reclaim: one bump per
            // use.
            if previous.reclaimed {
                previous.generation
            } else {
                next_generation(previous.generation)
            }
        };
        let id = TaskSlot {
            slot: task_slot as u32,
            generation,
        };
        // ONE gate waker per task record, stored here; every later poll
        // turn clones the shared `Arc` OUTSIDE the lock instead of
        // allocating a fresh waker per turn.
        // The waker holds the cell WEAKLY: a waker an application retains
        // never pins a reset generation, and the record owns no cycle.
        let gate = Arc::new(Waker::from(Arc::new(GateWaker {
            cell: Arc::downgrade(cell),
            id,
        })));
        self.tasks[task_slot] = TaskRec {
            core,
            account: slot as u32,
            generation,
            lane,
            route_key,
            gate: Some(gate),
            ..TaskRec::default()
        };
        if lane_worker(lane) {
            // O(1) grant lookup: the CORE task slot indexes the record.
            let core_slot = core.slot as usize;
            if self.core_index.len() <= core_slot {
                self.core_index.resize(core_slot + 1, None);
            }
            self.core_index[core_slot] = Some(task_slot as u32);
        }
        self.accounts[slot].handles += 1;
        self.counters.registrations += 1;
        Some(id)
    }

    /// The stored gate waker of one task slot, if its record is live.
    pub(super) fn task_gate_waker(&self, id: TaskSlot) -> Option<Arc<Waker>> {
        let task_slot = self.task_slot(id)?;
        self.tasks[task_slot].gate.clone()
    }

    /// Resolves one adapter record by its external slot handle.
    fn task_slot(&self, id: TaskSlot) -> Option<usize> {
        let task = self.tasks.get(id.slot as usize)?;
        (task.generation == id.generation && task.generation > 0).then_some(id.slot as usize)
    }

    /// Resolves the adapter record that owns ONE core task in O(1) through
    /// the core-slot index; the record equality revalidates the core
    /// generation, so a reused core slot never aliases.
    fn task_slot_by_core(&self, core: TaskId) -> Option<usize> {
        let indexed = *self.core_index.get(core.slot as usize)?;
        let task_slot = indexed? as usize;
        let task = self.tasks.get(task_slot)?;
        (task.core == core && task.generation > 0 && !task.reclaimed).then_some(task_slot)
    }
    /// The account slot a task record routes to; `None` once unregistered.
    fn account_slot_opt_of_task(&self, task_slot: usize) -> Option<usize> {
        let slot = self.tasks[task_slot].account as usize;
        let account = self.accounts.get(slot)?;
        self.live(account).then_some(slot)
    }

    /// Forwards the stored outer executor waker: an `Arc` reference clone
    /// under the lock, the wake itself after unlock.
    fn forward_outer(&self, task_slot: usize, notify: &mut Vec<Arc<Waker>>) {
        if let Some(outer) = self.tasks[task_slot].outer.as_ref() {
            notify.push(Arc::clone(outer));
        }
    }
    /// Acquires one turn; the polled task is never self-notified here. The
    /// caller cloned the executor waker BEFORE the lock; only the `Arc`
    /// moves under it, and a replaced waker is moved out to the stale set.
    pub(super) fn acquire_locked(
        &mut self,
        id: TaskSlot,
        lane: WorkLane,
        outer: Arc<Waker>,
    ) -> Acquired {
        let mut notify = Vec::new();
        let Some(task_slot) = self.task_slot(id) else {
            return (None, notify, Some(outer));
        };
        let stale = if self.tasks[task_slot]
            .outer
            .as_ref()
            .is_none_or(|current| !Arc::ptr_eq(current, &outer) && !current.will_wake(&outer))
        {
            self.tasks[task_slot].outer.replace(outer)
        } else {
            Some(outer)
        };
        if !lane_worker(lane) {
            // The Host lane is metered but never queued or slot-limited;
            // it must still LOSE safely when retirement or a completed
            // Terminal task won before the poll start: the account is
            // checked live and the state not Terminal under the gate
            // lock, and a loss yields an inert (unarmed) guard.
            let won = self
                .account_slot_opt_of_task(task_slot)
                .is_some_and(|account_slot| !self.accounts[account_slot].retired)
                && self.tasks[task_slot].state != State::Terminal;
            return (Some((0, won)), notify, stale);
        }
        let turn = match self.tasks[task_slot].state {
            State::Idle | State::Queued => {
                if self.tasks[task_slot].state == State::Idle {
                    let core = self.tasks[task_slot].core;
                    let _ = self.sched.wake(core);
                }
                self.dispatch_worker_locked(Some(task_slot), &mut notify);
                self.own_turn(task_slot)
            }
            State::Selected => {
                // Consumes the imminent pre-poll wake once, not twice:
                // the selected wake is simply consumed by the already
                // pending executor poll without adding another grant.
                self.own_turn(task_slot)
            }
            State::Polling | State::Terminal => Some((0, false)),
        };
        (turn, notify, stale)
    }

    /// The guard tuple when the polled task itself was selected.
    fn own_turn(&self, task_slot: usize) -> Option<(u64, bool)> {
        if self.tasks[task_slot].state != State::Selected {
            return None;
        }
        let token = self.tasks[task_slot]
            .grant
            .as_ref()
            .expect("selected")
            .token;
        Some((token, true))
    }

    pub(super) fn wake_locked(&mut self, id: TaskSlot, notify: &mut Vec<Arc<Waker>>) {
        let Some(task_slot) = self.task_slot(id) else {
            return;
        };
        if !lane_worker(self.tasks[task_slot].lane) {
            // Host never enqueues onto the Worker core queue and never
            // consumes a W slot: every Host gate wake simply forwards the
            // stored outer executor waker after unlock, EXCEPT an
            // ordinary completed Terminal task, which stays inert.
            if self.tasks[task_slot].state != State::Terminal
                || self.tasks[task_slot].retire_terminal
            {
                self.forward_outer(task_slot, notify);
            }
            return;
        }
        let Some(account_slot) = self.account_slot_opt_of_task(task_slot) else {
            // Unregistered routing: the retained outer waker still fires.
            self.forward_outer(task_slot, notify);
            return;
        };
        match self.tasks[task_slot].state {
            State::Idle if self.accounts[account_slot].retired => {
                // Closed account: forward the retained outer instead.
                self.forward_outer(task_slot, notify);
            }
            State::Idle => {
                let core = self.tasks[task_slot].core;
                let _ = self.sched.wake(core);
                self.dispatch_worker_locked(None, notify);
            }
            State::Queued | State::Terminal => {
                if self.tasks[task_slot].retire_terminal {
                    // Retirement terminalized it: forward the retained
                    // outer waker; a Ready-completed task stays inert.
                    self.forward_outer(task_slot, notify);
                }
            }
            State::Selected => {}
            State::Polling if !self.accounts[account_slot].retired => {
                // The wake enters the CORE (which remembers one wake behind
                // the outstanding grant and coalesces duplicates), and the
                // adapter mirror sets the same pending bit. Without the core
                // wake `settle` would leave the core task Idle while this
                // mirror says Queued, and no dispatch could grant it.
                let core = self.tasks[task_slot].core;
                let _ = self.sched.wake(core);
                self.tasks[task_slot].pending = true;
            }
            // A retiring account never receives a pending bit; every
            // retained gate wake forwards the stored outer waker.
            State::Polling => self.forward_outer(task_slot, notify),
        }
    }

    pub(super) fn cancel_locked(
        &mut self,
        id: TaskSlot,
        notify: &mut Vec<Arc<Waker>>,
        stale: &mut Vec<Arc<Waker>>,
    ) {
        let Some(task_slot) = self.task_slot(id) else {
            return;
        };
        let Some(account_slot) = self.account_slot_opt_of_task(task_slot) else {
            // Unregistered routing: reclaim the record; nothing to refund.
            self.reclaim_task_locked(task_slot, stale);
            return;
        };
        let handles = &mut self.accounts[account_slot].handles;
        *handles = handles.saturating_sub(1);
        match self.tasks[task_slot].state {
            State::Selected => {
                // Refund the unstarted reservation, then cancel atomically
                // BEFORE the slot release and redispatch. The handle is
                // gone (this runs on its drop): reclaim the record too.
                self.tasks[task_slot].handle_gone = true;
                self.terminal_task_locked(task_slot, account_slot, Some(0), false, notify, stale);
            }
            State::Polling => {
                // The guard owns settlement; the record survives until it
                // settles, then reclaims (the handle is already gone).
                self.tasks[task_slot].handle_gone = true;
            }
            State::Idle | State::Queued | State::Terminal => {
                self.sched.cancel(self.tasks[task_slot].core);
                self.reclaim_task_locked(task_slot, stale);
            }
        }
        self.maybe_unregister_locked(account_slot);
    }

    /// Dispatches queued Worker work into free `W` slots through the ONE
    /// core `next_grant` (fairness, remainder carry and the floor are the
    /// CORE's). `skip` is the task polled right now: never self-notified.
    pub(super) fn dispatch_worker_locked(
        &mut self,
        skip: Option<usize>,
        notify: &mut Vec<Arc<Waker>>,
    ) {
        while self.worker_free > 0 {
            let Some(grant) = self.sched.next_grant() else {
                return;
            };
            let picked = self
                .task_slot_by_core(grant.task)
                .and_then(|t| self.account_slot_opt_of_task(t).map(|a| (t, a)));
            let Some((task_slot, account_slot)) = picked else {
                // No live record or unregistered routing: refund at once.
                self.sched.settle(grant, 0);
                continue;
            };
            if self.accounts[account_slot].retired {
                // Retired accounts are never requeued onto: refund.
                self.sched.settle(grant, 0);
                continue;
            }
            self.worker_free -= 1;
            let task = &mut self.tasks[task_slot];
            task.state = State::Selected;
            task.pending = false;
            task.grant = Some(grant);
            self.counters.grants += 1;
            if Some(task_slot) != skip {
                self.forward_outer(task_slot, notify);
            }
        }
    }

    pub(super) fn settle_locked(
        &mut self,
        id: TaskSlot,
        token: u64,
        cost: u64,
        pending_request: bool,
        notify: &mut Vec<Arc<Waker>>,
        stale: &mut Vec<Arc<Waker>>,
    ) {
        let Some(task_slot) = self.task_slot(id) else {
            return;
        };
        let is_host = !lane_worker(self.tasks[task_slot].lane);
        let grant_matches = self.tasks[task_slot]
            .grant
            .as_ref()
            .is_some_and(|grant| grant.token == token && token != 0);
        if !(is_host || grant_matches) || self.tasks[task_slot].state != State::Polling {
            return;
        }
        let Some(account_slot) = self.account_slot_opt_of_task(task_slot) else {
            // The account unregistered while this poll ran: a dropped handle
            // can no longer cancel, so the settlement reclaims the record.
            if self.tasks[task_slot].handle_gone {
                self.reclaim_task_locked(task_slot, stale);
            }
            return;
        };
        let had_pending = self.tasks[task_slot].pending;
        let retired = self.accounts[account_slot].retired;
        // A handle dropped during the poll leaves nobody to poll the task
        // again: its settlement is terminal and frees the slot.
        let handle_gone = self.tasks[task_slot].handle_gone;
        // A KEYED-CLIENT WORKER task whose ORIGINAL account retired mid-poll
        // (the task's route_key names it) is NOT terminalized by that
        // retirement alone: `refresh_keyed_route_locked` runs only on a
        // nonterminal settlement, so terminalizing here would strand the
        // task on a dead route even though a live same-key Server or the
        // Client class remains routable. With a live handle and a pending
        // request, its one grant settles on the original account below, the
        // queued/idle mirror reflects its wake, the route refresh migrates
        // the record to the current route under this same lock, and only
        // then are the worker slot released and the dispatch run (once).
        // `handle_gone`, an inner Ready/unwind (`!pending_request`), and
        // retired Server-owned (unkeyed or route_key-less) work stay
        // terminal exactly as before.
        let keyed_client_migrate = !is_host
            && retired
            && self.tasks[task_slot].route_key.is_some()
            && !handle_gone
            && pending_request;
        if is_host {
            // Host lane: no grant, no slot; charge the measured cost.
            self.sched.charge(self.accounts[account_slot].core, cost);
        } else {
            // The core replaces the reservation with the measured cost and
            // carries its fixed-point remainder.
            let grant = self.tasks[task_slot]
                .grant
                .take()
                .expect("the grant matches");
            self.sched.settle(grant, cost);
        }
        let terminal = (retired && !keyed_client_migrate) || handle_gone || !pending_request;
        if terminal {
            if is_host {
                // Terminal Ready/unwind: the charge settled above; the Host
                // lane holds no core task, so there is nothing to cancel
                // in the core, and a pending wake cannot requeue the task.
                self.tasks[task_slot].state = State::Terminal;
                self.tasks[task_slot].pending = false;
                self.tasks[task_slot].retire_terminal = retired;
                if self.tasks[task_slot].handle_gone {
                    self.reclaim_task_locked(task_slot, stale);
                }
            } else {
                self.terminal_task_locked(task_slot, account_slot, None, retired, notify, stale);
            }
        } else {
            // The core requeued the woken task (or left it idle); mirror
            // it. Host Pending settles Idle: it has no core queue and no
            // pending bit, and the gate wake's outer forwarding resumes it.
            self.tasks[task_slot].state = if !is_host && had_pending {
                State::Queued
            } else {
                State::Idle
            };
        }
        if !terminal {
            // A keyed-Client task whose account retired mid-poll has settled
            // its charge on that original account above; before its NEXT
            // charged poll it re-resolves its own route under this lock
            // (migrating to the committed same-key Server account if live,
            // else the Client class), preserving its wake/eligibility. This
            // is ALSO the migration point for the retired-original-account
            // keyed-Client case above (`keyed_client_migrate`): the old
            // account's handle count moved with the record inside the
            // migration, and the dispatch below reconsiders the task on its
            // current account.
            self.refresh_keyed_route_locked(task_slot, notify);
        }
        if !is_host && !terminal {
            // A terminal Worker already freed exactly one slot inside
            // `terminal_task_locked`: only a nonterminal Worker release
            // increments and dispatches here.
            self.worker_free += 1;
            self.dispatch_worker_locked(None, notify);
        }
        self.maybe_unregister_locked(account_slot);
    }

    pub(super) fn start_locked(&mut self, id: TaskSlot, token: u64) -> bool {
        let Some(task_slot) = self.task_slot(id) else {
            return false;
        };
        if !lane_worker(self.tasks[task_slot].lane) {
            // The Host lane holds no grant, but it must lose safely when
            // retirement or a completed Terminal task won before the
            // poll start: the account is checked not retired and the
            // state not Terminal under the gate lock.
            let won = self
                .account_slot_opt_of_task(task_slot)
                .is_some_and(|account_slot| !self.accounts[account_slot].retired)
                && self.tasks[task_slot].state != State::Terminal;
            if won {
                self.tasks[task_slot].state = State::Polling;
            }
            return won;
        }
        let task = &mut self.tasks[task_slot];
        let won = task.state == State::Selected
            && task
                .grant
                .as_ref()
                .is_some_and(|grant| grant.token == token);
        if won {
            task.state = State::Polling;
        }
        won
    }

    /// Refunds a Selected but unstarted grant: settle at zero, cancel the
    /// core task, release the slot, then dispatch eligible work.
    pub(super) fn refund_selected_locked(
        &mut self,
        id: TaskSlot,
        token: u64,
        notify: &mut Vec<Arc<Waker>>,
        stale: &mut Vec<Arc<Waker>>,
    ) {
        let Some(task_slot) = self.task_slot(id) else {
            return;
        };
        let refundable = self.tasks[task_slot].state == State::Selected
            && self.tasks[task_slot]
                .grant
                .as_ref()
                .is_some_and(|g| g.token == token);
        if !refundable {
            return;
        }
        let account_slot = self
            .account_slot_opt_of_task(task_slot)
            .expect("a refundable task routes to a live account record");
        self.terminal_task_locked(task_slot, account_slot, Some(0), false, notify, stale);
    }
}
