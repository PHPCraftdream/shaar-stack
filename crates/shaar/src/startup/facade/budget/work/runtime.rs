//! The production weighted async-poll work gate (slice B1a): ONE thin
//! adapter over the tested synchronous `Scheduler` core. DECISION A: the
//! gate lock holds that single core instance — one service ledger, exact
//! fixed-point 2^64 service, virtual-time floor, remainder carry, rebase —
//! plus the per-task records, the Worker slot counter and the
//! activation/retirement state; there is no second scheduler. The Host
//! lane is metered but NEVER queued or slot-limited: its measured cost
//! enters the same ledger through `Scheduler::charge` (parent module).
//! Executor wakers run only AFTER unlock; capacity is fail-open; role admission
//! is the only refusal; retirement forwards retained wakers to outer.
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

use super::super::{
    GateCounters, MAX_WORK_TASKS, OwnedPollGuard, Owner, State, TaskHandle, TaskSlot, WorkLane,
    WorkRoute,
};
use super::{AccountId, Grant, Scheduler, TaskId};

/// One locked account record over ONE core account (whose live flag and
/// outstanding count are read from the CORE ledger): owner, committed,
/// retired, and `handles` (physical unregister waits for zero).
#[derive(Default)]
pub(in crate::startup::facade::budget) struct AccountRec {
    pub(in crate::startup::facade::budget) core: AccountId,
    owner: Owner,
    pub(in crate::startup::facade::budget) committed: bool,
    pub(in crate::startup::facade::budget) retired: bool,
    handles: u32,
}

/// One locked task record: `core` is the ONE core task mirrored;
/// `generation` bumps per slot reuse; `pending` is a gate wake during
/// `Polling`; `grant` the
/// outstanding core grant; `outer` the executor waker; `reclaimed` set
/// once when the slot joined `free_tasks`; `handle_gone` when the handle
/// dropped during `Polling`; `retire_terminal` marks retirement-killed
/// tasks (their gate wake forwards).
#[derive(Default)]
struct TaskRec {
    core: TaskId,
    /// The adapter account slot this record was admitted on (the Host lane
    /// has no core task, so routing cannot be derived from `core`).
    account: u32,
    generation: u64,
    lane: WorkLane,
    state: State,
    pending: bool,
    grant: Option<Grant>,
    outer: Option<Waker>,
    reclaimed: bool,
    handle_gone: bool,
    retire_terminal: bool,
}

/// The one locked world: ONE core scheduler, records, slots, staging.
pub(in crate::startup::facade::budget) struct WorkGate {
    pub(in crate::startup::facade::budget) sched: Scheduler,
    pub(in crate::startup::facade::budget) active: bool,
    pub(in crate::startup::facade::budget) accounts: Vec<AccountRec>,
    free_accounts: Vec<u32>,
    tasks: Vec<TaskRec>,
    free_tasks: Vec<u32>,
    /// The ONE shared Worker slot counter `W` (the generation's worker slots).
    worker_free: usize,
    pub(in crate::startup::facade::budget) staged_servers: Vec<(Owner, u32)>,
    /// The generation's Client boot acceptance (see `commit(Client)`):
    /// an account created later inherits it, so an already-accepted Client
    /// boot is routable as soon as the account exists.
    pub(in crate::startup::facade::budget) client_committed: bool,
    pub(in crate::startup::facade::budget) staged_clients: u32,
    pub(in crate::startup::facade::budget) counters: GateCounters,
}

/// Generation-scoped cell; late activation enrolls wrapped descendants.
pub(crate) struct ActivationCell {
    gate: Mutex<WorkGate>,
}

fn next_generation(generation: u64) -> u64 {
    generation.wrapping_add(1).max(1)
}

/// Whether `lane` queues through the Worker slot counter `W`.
fn lane_worker(lane: WorkLane) -> bool {
    lane == WorkLane::Worker
}

impl ActivationCell {
    /// Creates the cell for one layout; unallocated until activation.
    pub(crate) fn new(worker_slots: usize) -> Self {
        Self {
            gate: Mutex::new(WorkGate {
                sched: Scheduler::new(),
                active: false,
                accounts: Vec::new(),
                free_accounts: Vec::new(),
                tasks: Vec::new(),
                free_tasks: Vec::new(),
                worker_free: worker_slots.max(1),
                staged_servers: Vec::new(),
                client_committed: false,
                staged_clients: 0,
                counters: GateCounters::default(),
            }),
        }
    }

    pub(in crate::startup::facade::budget) fn lock(&self) -> std::sync::MutexGuard<'_, WorkGate> {
        self.gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Runs `f` under the lock; invokes the returned NOTIFY wakers after
    /// unlocking and drops the stale (replaced) wakers after it. No waker
    /// is woken or dropped while the gate lock is held.
    pub(in crate::startup::facade::budget) fn with_dispatch<R>(
        &self,
        f: impl FnOnce(&mut WorkGate) -> (R, Vec<Waker>, Vec<Waker>),
    ) -> R {
        let (out, notify, stale) = {
            let mut gate = self.lock();
            f(&mut gate)
        };
        for waker in notify {
            waker.wake();
        }
        drop(stale);
        out
    }

    pub(in crate::startup::facade::budget) fn run<R>(
        &self,
        f: impl FnOnce(&mut WorkGate) -> R,
    ) -> R {
        self.with_dispatch(move |gate| (f(gate), Vec::new(), Vec::new()))
    }

    /// Registers one task; `None` means arena full (fail open, counted).
    pub(crate) fn register(
        self: &Arc<Self>,
        route: &WorkRoute,
        lane: WorkLane,
    ) -> Option<TaskHandle> {
        let id = self.run(|gate| gate.register_locked(route.owner, lane));
        id.map(|id| TaskHandle {
            cell: Arc::clone(self),
            id,
        })
    }

    /// Acquires one poll turn; the polled task is never notified for its
    /// own synchronous selection.
    pub(crate) fn acquire(
        self: &Arc<Self>,
        task: &TaskHandle,
        lane: WorkLane,
        outer: &Waker,
    ) -> Poll<OwnedPollGuard> {
        let turn = self.with_dispatch(|gate| {
            let (turn, notify, stale) = gate.acquire_locked(task.id, lane, outer);
            (turn, notify, stale)
        });
        match turn {
            Some((token, armed)) => Poll::Ready(OwnedPollGuard {
                cell: Arc::clone(self),
                id: task.id,
                token,
                armed,
                started: false,
            }),
            None => Poll::Pending,
        }
    }

    /// A gate wake: queues idle work, dispatches eligible work, and
    /// returns the selected tasks' executor wakers (DECISION B).
    pub(crate) fn wake_task(self: &Arc<Self>, id: TaskSlot) {
        self.with_dispatch(|gate| {
            let mut notify = Vec::new();
            gate.wake_locked(id, &mut notify);
            ((), notify, Vec::new())
        });
    }

    /// Cancels one task registration (the `TaskHandle` drop).
    pub(crate) fn cancel(self: &Arc<Self>, id: TaskSlot) {
        self.with_dispatch(|gate| {
            let (mut notify, mut stale) = (Vec::new(), Vec::new());
            gate.cancel_locked(id, &mut notify, &mut stale);
            ((), notify, stale)
        });
    }

    /// Consumes the Selected grant into `Polling`; `false` when inert.
    pub(crate) fn start_turn(self: &Arc<Self>, id: TaskSlot, token: u64) -> bool {
        self.run(|gate| gate.start_locked(id, token))
    }

    /// Settles one started grant once: `pending` requeues iff woken. A
    /// terminal settlement runs settle THEN cancel atomically before the
    /// slot release and redispatch (DECISION A).
    pub(crate) fn settle_turn(
        self: &Arc<Self>,
        id: TaskSlot,
        token: u64,
        cost: u64,
        pending: bool,
    ) {
        self.with_dispatch(|gate| {
            let (mut notify, mut stale) = (Vec::new(), Vec::new());
            gate.settle_locked(id, token, cost, pending, &mut notify, &mut stale);
            ((), notify, stale)
        });
    }

    pub(crate) fn refund_turn(self: &Arc<Self>, id: TaskSlot, token: u64) {
        self.with_dispatch(|gate| {
            let (mut notify, mut stale) = (Vec::new(), Vec::new());
            gate.refund_selected_locked(id, token, &mut notify, &mut stale);
            ((), notify, stale)
        });
    }

    /// A gate waker for one task slot.
    pub(crate) fn gate_waker_of(self: &Arc<Self>, id: TaskSlot) -> Waker {
        Waker::from(Arc::new(super::GateWaker {
            cell: Arc::clone(self),
            id,
        }))
    }
}

impl WorkGate {
    /// Whether the record's CORE account is still live (not unregistered).
    pub(in crate::startup::facade::budget) fn live(&self, account: &AccountRec) -> bool {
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
        for (owner, weight) in std::mem::take(&mut self.staged_servers) {
            self.new_account_locked(weight, owner);
        }
    }

    /// Creates the shared Client account (weight 1) when any Client boot is
    /// staged. It is NOT committed here: only the boot-acceptance commit
    /// (`commit(Owner::Client)`) makes it routable, exactly like a Server.
    pub(in crate::startup::facade::budget) fn ensure_client_locked(&mut self) {
        if self
            .accounts
            .iter()
            .any(|a| a.owner == Owner::Client && self.live(a))
        {
            return;
        }
        let slot = self.new_account_locked(1, Owner::Client);
        self.accounts[slot].committed = self.client_committed;
    }

    /// Registers one core account and its adapter record; returns the slot.
    fn new_account_locked(&mut self, weight: u32, owner: Owner) -> usize {
        let core = self
            .sched
            .register(weight)
            .expect("a nonzero weight registers");
        let slot = match self.free_accounts.pop() {
            Some(slot) => slot as usize,
            None => {
                self.accounts.push(AccountRec::default());
                self.accounts.len() - 1
            }
        };
        self.accounts[slot] = AccountRec {
            core,
            owner,
            ..AccountRec::default()
        };
        slot
    }

    pub(in crate::startup::facade::budget) fn account_slot_by_owner(
        &self,
        owner: Owner,
    ) -> Option<usize> {
        self.accounts
            .iter()
            .position(|a| a.owner == owner && self.live(a))
    }

    pub(in crate::startup::facade::budget) fn retire_locked(
        &mut self,
        slot: usize,
        notify: &mut Vec<Waker>,
        stale: &mut Vec<Waker>,
    ) {
        self.accounts[slot].retired = true;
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

    /// The exactly-once terminal reclamation; drops the disposed outer.
    fn reclaim_task_locked(&mut self, task_slot: usize, stale: &mut Vec<Waker>) {
        if self.tasks[task_slot].reclaimed {
            return;
        }
        let task = &mut self.tasks[task_slot];
        task.reclaimed = true;
        task.state = State::Terminal;
        task.generation = next_generation(task.generation);
        if let Some(waker) = task.outer.take() {
            stale.push(waker);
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
        notify: &mut Vec<Waker>,
        stale: &mut Vec<Waker>,
    ) {
        if let Some(cost) = cost {
            if let Some(grant) = self.tasks[task_slot].grant.take() {
                // The core replaces the reservation and drops its own
                // outstanding count for this grant.
                self.sched.settle(grant, cost);
            }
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
    fn maybe_unregister_locked(&mut self, slot: usize) {
        let core_slot = self.accounts[slot].core.slot as usize;
        let account = &self.accounts[slot];
        if !account.retired || account.handles > 0 || self.sched.accounts[core_slot].outstanding > 0
        {
            return;
        }
        // The core unregisters with zero outstanding grants here: every
        // live grant was settled (or refunded) before this point.
        self.sched.unregister(self.accounts[slot].core);
        self.accounts[slot].owner = Owner::Server(u64::MAX); // tombstone
        self.accounts[slot].committed = false;
        self.free_accounts.push(slot as u32);
    }

    fn register_locked(&mut self, owner: Owner, lane: WorkLane) -> Option<TaskSlot> {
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
        let previous = &mut self.tasks[task_slot];
        // A reclaimed slot was already bumped at reclaim: one bump per use.
        let generation = if previous.reclaimed {
            previous.generation
        } else {
            next_generation(previous.generation)
        };
        *previous = TaskRec {
            core,
            account: slot as u32,
            generation,
            lane,
            ..TaskRec::default()
        };
        self.accounts[slot].handles += 1;
        self.counters.registrations += 1;
        Some(TaskSlot {
            slot: task_slot as u32,
            generation,
        })
    }

    /// Resolves one adapter record by its external slot handle.
    fn task_slot(&self, id: TaskSlot) -> Option<usize> {
        let task = self.tasks.get(id.slot as usize)?;
        (task.generation == id.generation && task.generation > 0).then_some(id.slot as usize)
    }

    /// Resolves the adapter record that owns ONE core task.
    fn task_slot_by_core(&self, core: TaskId) -> Option<usize> {
        self.tasks
            .iter()
            .position(|task| task.core == core && task.generation > 0 && !task.reclaimed)
    }
    /// The account slot a task record routes to; `None` once unregistered.
    fn account_slot_opt_of_task(&self, task_slot: usize) -> Option<usize> {
        let slot = self.tasks[task_slot].account as usize;
        let account = self.accounts.get(slot)?;
        self.live(account).then_some(slot)
    }

    fn forward_outer(&self, task_slot: usize, notify: &mut Vec<Waker>) {
        if let Some(outer) = self.tasks[task_slot].outer.as_ref() {
            notify.push(outer.clone());
        }
    }
    /// Acquires one turn; the polled task is never self-notified here.
    fn acquire_locked(
        &mut self,
        id: TaskSlot,
        lane: WorkLane,
        outer: &Waker,
    ) -> (Option<(u64, bool)>, Vec<Waker>, Vec<Waker>) {
        let mut notify = Vec::new();
        let mut stale = Vec::new();
        let Some(task_slot) = self.task_slot(id) else {
            return (None, notify, stale);
        };
        if let Some(replaced) = self.tasks[task_slot].outer.replace(outer.clone()) {
            stale.push(replaced);
        }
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

    fn wake_locked(&mut self, id: TaskSlot, notify: &mut Vec<Waker>) {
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

    fn cancel_locked(&mut self, id: TaskSlot, notify: &mut Vec<Waker>, stale: &mut Vec<Waker>) {
        let Some(task_slot) = self.task_slot(id) else {
            return;
        };
        let Some(account_slot) = self.account_slot_opt_of_task(task_slot) else {
            // Unregistered routing: reclaim the record; nothing to refund.
            self.reclaim_task_locked(task_slot, stale);
            return;
        };
        self.accounts[account_slot].handles = self.accounts[account_slot].handles.saturating_sub(1);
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
    fn dispatch_worker_locked(&mut self, skip: Option<usize>, notify: &mut Vec<Waker>) {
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

    fn settle_locked(
        &mut self,
        id: TaskSlot,
        token: u64,
        cost: u64,
        pending_request: bool,
        notify: &mut Vec<Waker>,
        stale: &mut Vec<Waker>,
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
            return;
        };
        let had_pending = self.tasks[task_slot].pending;
        let retired = self.accounts[account_slot].retired;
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
        let terminal = retired || !pending_request;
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
        if !is_host && !terminal {
            // A terminal Worker already freed exactly one slot inside
            // `terminal_task_locked`: only a nonterminal Worker release
            // increments and dispatches here.
            self.worker_free += 1;
            self.dispatch_worker_locked(None, notify);
        }
        self.maybe_unregister_locked(account_slot);
    }

    fn start_locked(&mut self, id: TaskSlot, token: u64) -> bool {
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
    fn refund_selected_locked(
        &mut self,
        id: TaskSlot,
        token: u64,
        notify: &mut Vec<Waker>,
        stale: &mut Vec<Waker>,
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

/// DECISION A (continued): the Host lane is metered but never queued; its
/// measured cost enters the shared ledger here, inside the core.
impl Scheduler {
    /// Charges `cost` ticks of `account`'s weight WITHOUT a grant.
    pub(crate) fn charge(&mut self, account: AccountId, cost: u64) {
        let Some(slot) = self.account_slot(account) else {
            return;
        };
        self.advance_account(slot, cost);
        // A Host poll cannot accumulate service without the floor/index
        // reflecting it: synchronize the account (ready-index key or virtual
        // floor) after the advance. One ledger, kept exactly.
        self.sync_account(slot);
    }
}
