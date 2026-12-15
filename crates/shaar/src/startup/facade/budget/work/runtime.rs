//! The production weighted async-poll work gate (slice B1a). One gate lock
//! guards task status, the ONE service ledger, grants, lane slots and queue
//! transitions; settlement replaces a grant's one-tick reservation with the
//! measured poll wall-time under one lock, and executor wakers run only
//! AFTER unlock. Task capacity is fail-open (a full arena runs that ONE new
//! task ungated, counted once); role admission is the only refusal
//! (`MAX_WORK_ACCOUNTS`). Retirement forwards a CLONE of every retained
//! executor waker after unlock and keeps the stored waker, so a later gate
//! wake on a retired account forwards it; terminal slots recycle exactly
//! once at handle drop with a generation bump; service is fixed-point 2^64.
use std::{collections::VecDeque, num::NonZeroU32};
use std::sync::{Arc, Mutex, Waker, atomic::{AtomicU64, Ordering}};
use std::task::{Poll, Wake};

use super::super::BudgetError;

/// Fixed-point scale: one tick is `2^64` units.
const UNIT: u128 = 1u128 << 64;
/// Global task-arena bound (four 4,096-socket spray maxima; planning estimate).
pub(crate) const MAX_WORK_TASKS: usize = 16_384;
/// 64 explicit Server accounts plus the one shared Client account.
pub(crate) const MAX_WORK_ACCOUNTS: usize = 65;

/// The lane of one wrapped task: `Host` is the role root, `Worker` a descendant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkLane {
    Host,
    Worker,
}

impl Default for WorkLane { fn default() -> Self { Self::Host } }
impl WorkLane {
    fn index(self) -> usize { usize::from(matches!(self, Self::Worker)) }
}
/// The admitted role of a spawned root: an explicit weight activates.
#[derive(Clone, Copy, Debug)]
pub(crate) enum WorkRole {
    Client,
    Server {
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

/// A role's route into the gate: unroutable routes poll ungated.
#[derive(Clone, Debug)]
pub(crate) struct WorkRoute {
    pub(crate) cell: Arc<ActivationCell>,
    pub(crate) owner: Owner,
}

impl WorkRoute {
    pub(crate) fn routable(&self) -> bool {
        self.cell.lock().routable(self.owner)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Idle,
    Queued,
    Selected,
    Polling,
    Terminal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TaskSlot { slot: u32, generation: u64 }

/// Registration handle; its drop cancels under the gate lock.
pub(crate) struct TaskHandle {
    cell: Arc<ActivationCell>,
    id: TaskSlot,
}

impl Drop for TaskHandle {
    fn drop(&mut self) {
        self.cell.cancel(self.id);
    }
}
/// One locked account: owner, weight, service, boot state, grants, queues.
#[derive(Default)]
struct AccountRec {
    generation: u64,
    weight: u32,
    owner: Owner,
    service: u128,
    committed: bool,
    retired: bool,
    outstanding: u32,
    handles: u32,
    queued: [VecDeque<u32>; 2],
}

/// One locked task: routing, lane, state, wake bits, token, outer waker.
#[derive(Default)]
struct TaskRec {
    generation: u64,
    account: usize,
    lane: WorkLane,
    state: State,
    pending: bool,
    pre_poll: bool,
    token: u64,
    outer: Option<Waker>,
    /// Set exactly once, when the slot joined `free_tasks` for reuse.
    reclaimed: bool,
    /// Set when the registration handle was dropped during `Polling`.
    handle_gone: bool,
    /// Set on retirement-terminalized tasks: their gate wake forwards.
    retire_terminal: bool,
}

/// The one locked world: slots, allocation state, accounts, tasks, counters.
struct WorkGate {
    free_slots: [usize; 2],
    active: bool,
    accounts: Vec<AccountRec>,
    free_accounts: Vec<u32>,
    tasks: Vec<TaskRec>,
    free_tasks: Vec<u32>,
    staged_servers: Vec<(Owner, u32)>,
    staged_client: bool,
    counters: GateCounters,
}

/// Generation-scoped cell; late activation enrolls wrapped descendants.
pub(crate) struct ActivationCell {
    gate: Mutex<WorkGate>,
}

fn next_generation(generation: u64) -> u64 { generation.wrapping_add(1).max(1) }

/// Monotonic allocator of Server owner instances.
static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);
pub(crate) fn next_instance() -> u64 { NEXT_INSTANCE.fetch_add(1, Ordering::SeqCst) }
impl ActivationCell {
    /// Creates the cell for one layout; unallocated until activation.
    pub(crate) fn new(worker_slots: usize) -> Self {
        Self {
            gate: Mutex::new(WorkGate {
                free_slots: [1, worker_slots.max(1)],
                active: false,
                accounts: Vec::new(),
                free_accounts: Vec::new(),
                tasks: Vec::new(),
                free_tasks: Vec::new(),
                staged_servers: Vec::new(),
                staged_client: false,
                counters: GateCounters::default(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WorkGate> {
        self.gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Wakes returned executor wakers and drops stale ones AFTER the lock.
    fn with_dispatch<R>(
        &self, f: impl FnOnce(&mut WorkGate) -> (R, Vec<Waker>, Vec<Waker>),
    ) -> R {
        let (out, wake, stale) = {
            let mut gate = self.lock();
            f(&mut gate)
        };
        for waker in wake { waker.wake(); }
        drop(stale);
        out
    }

    fn run<R>(&self, f: impl FnOnce(&mut WorkGate) -> R) -> R {
        self.with_dispatch(move |gate| (f(gate), Vec::new(), Vec::new()))
    }

    pub(crate) fn counters(&self) -> GateCounters {
        self.lock().counters
    }

    /// Stages one Client route onto the shared Client account (weight 1).
    pub(crate) fn stage_client(self: &Arc<Self>) -> WorkRoute {
        self.run(|gate| {
            gate.staged_client = true;
            if gate.active { gate.ensure_client_locked(); }
        });
        WorkRoute { cell: Arc::clone(self), owner: Owner::Client }
    }
    /// Stages one explicit-weight Server route; activates the gate.
    pub(crate) fn stage_server(
        self: &Arc<Self>, instance: u64, weight: NonZeroU32,
    ) -> Result<WorkRoute, BudgetError> {
        let owner = Owner::Server(instance);
        let staged = self.run(|gate| {
            // Capacity: registered Server records (odd gen; tombstones even) + staged.
            let servers = gate.accounts.iter()
                .filter(|a| matches!(a.owner, Owner::Server(_)) && a.generation % 2 == 1)
                .count()
                + gate.staged_servers.len();
            if servers >= MAX_WORK_ACCOUNTS - 1 {
                return Err(BudgetError::WorkAccountCapacity);
            }
            // A Server instance is unique: never stage a duplicate route.
            if gate.staged_servers.iter().any(|(o, _)| *o == owner)
                || gate.accounts.iter().any(|a| a.owner == owner && a.generation % 2 == 1)
            {
                return Err(BudgetError::WorkAccountCapacity);
            }
            gate.staged_servers.push((owner, weight.get()));
            gate.activate_locked();
            Ok(())
        });
        staged.map(|()| WorkRoute { cell: Arc::clone(self), owner })
    }

    pub(crate) fn unstage(self: &Arc<Self>, owner: Owner) {
        // A boot that never committed must not sit staged for re-activation.
        self.run(|gate| {
            if let Some(at) = gate.staged_servers.iter().position(|(o, _)| *o == owner) {
                gate.staged_servers.swap_remove(at);
            }
        });
        self.retire(owner);
    }

    /// The single boot commit point: the caller accepted the boot message.
    pub(crate) fn commit(self: &Arc<Self>, owner: Owner) {
        self.run(|gate| {
            if let Some(slot) = gate.account_slot_by_owner(owner) {
                gate.accounts[slot].committed = true;
            }
        });
    }

    /// Retires an account: closes routing, forwards retained wakers.
    pub(crate) fn retire(self: &Arc<Self>, owner: Owner) {
        self.with_dispatch(|gate| match gate.account_slot_by_owner(owner) {
            Some(slot) => gate.retire_locked(slot),
            None => ((), Vec::new(), Vec::new()),
        });
    }

    /// Registers one task; `None` means arena full (fail open, counted).
    pub(crate) fn register(
        self: &Arc<Self>, route: &WorkRoute, lane: WorkLane,
    ) -> Option<TaskHandle> {
        let id = self.run(|gate| gate.register_locked(route.owner, lane));
        id.map(|id| TaskHandle { cell: Arc::clone(self), id })
    }

    /// Acquires one poll turn (dispatch, a pending waiter, or a grant).
    pub(crate) fn acquire(
        self: &Arc<Self>, task: &TaskHandle, lane: WorkLane, outer: &Waker,
    ) -> Poll<OwnedPollGuard> {
        let turn = self.with_dispatch(|gate| {
            let (turn, wake, stale) = gate.acquire_locked(task.id, lane, outer);
            (turn, wake, stale.into_iter().collect())
        });
        match turn {
            Some((_, token, armed)) => Poll::Ready(OwnedPollGuard {
                cell: Arc::clone(self), id: task.id, token, armed, started: false,
            }),
            None => Poll::Pending,
        }
    }

    pub(crate) fn wake_task(self: &Arc<Self>, id: TaskSlot) {
        self.with_dispatch(|gate| (gate.wake_locked(id), Vec::new(), Vec::new()))
    }

    /// Cancels one task registration (the `TaskHandle` drop).
    pub(crate) fn cancel(self: &Arc<Self>, id: TaskSlot) {
        self.with_dispatch(|gate| gate.cancel_locked(id));
    }

    /// Consumes the Selected grant into `Polling`; `false` when inert.
    pub(crate) fn start_turn(self: &Arc<Self>, id: TaskSlot, token: u64) -> bool {
        self.run(|gate| gate.start_locked(id, token))
    }

    /// Settles one started grant once: `pending` requeues iff woken.
    pub(crate) fn settle_turn(
        self: &Arc<Self>, id: TaskSlot, token: u64, cost: u64, pending: bool,
    ) {
        self.with_dispatch(|gate| gate.settle_locked(id, token, cost, pending));
    }
    pub(crate) fn refund_turn(self: &Arc<Self>, id: TaskSlot, token: u64) {
        self.with_dispatch(|gate| (gate.refund_selected_locked(id, token), Vec::new(), Vec::new()))
    }

    /// A gate waker for one task slot.
    pub(crate) fn gate_waker_of(self: &Arc<Self>, id: TaskSlot) -> Waker {
        Waker::from(Arc::new(GateWaker { cell: Arc::clone(self), id }))
    }

    /// The fixed-point service of the owner's account (test oracle).
    #[cfg(test)]
    pub(crate) fn service_of(self: &Arc<Self>, owner: Owner) -> Option<u128> {
        let gate = self.lock();
        let slot = gate.account_slot_by_owner(owner)?;
        Some(gate.accounts[slot].service)
    }
}

struct GateWaker {
    cell: Arc<ActivationCell>,
    id: TaskSlot,
}

impl Wake for GateWaker {
    fn wake(self: Arc<Self>) { self.cell.wake_task(self.id) }
}

impl WorkGate {
    /// Allocates the scheduler world once, on the FIRST explicit Server:
    /// one Client account, then one per staged explicit Server, in order.
    fn activate_locked(&mut self) {
        if !self.active {
            self.active = true;
            self.counters.allocations += 1;
            if self.staged_client {
                self.ensure_client_locked();
            }
        }
        for (owner, weight) in std::mem::take(&mut self.staged_servers) {
            let slot = self.new_account_slot(weight, owner);
            self.accounts[slot].owner = owner;
        }
    }

    fn ensure_client_locked(&mut self) {
        let live = |a: &AccountRec| a.owner == Owner::Client && a.generation > 0 && !a.retired;
        if self.accounts.iter().any(live) { return; }
        let slot = self.new_account_slot(1, Owner::Client);
        self.accounts[slot].committed = true;
    }

    fn new_account_slot(&mut self, weight: u32, owner: Owner) -> usize {
        let slot = match self.free_accounts.pop() {
            Some(slot) => slot as usize,
            None => {
                self.accounts.push(AccountRec::default());
                self.accounts.len() - 1
            }
        };
        self.accounts[slot] = AccountRec {
            generation: next_generation(self.accounts[slot].generation),
            weight,
            owner,
            queued: [VecDeque::new(), VecDeque::new()],
            ..AccountRec::default()
        };
        slot
    }

    fn account_slot_by_owner(&self, owner: Owner) -> Option<usize> {
        self.accounts.iter().position(|a| a.owner == owner && a.generation > 0)
    }

    fn routable(&self, owner: Owner) -> bool {
        self.account_slot_by_owner(owner)
            .is_some_and(|slot| self.accounts[slot].committed && !self.accounts[slot].retired)
    }

    /// Adds `units` ticks of this account's weight in fixed point (floor).
    fn advance(&mut self, slot: usize, units: u64) {
        let weight = self.accounts[slot].weight as u128;
        let service = &mut self.accounts[slot].service;
        *service = service.saturating_add(units as u128 * UNIT / weight);
    }

    fn rewind_unit(&mut self, slot: usize) {
        let weight = self.accounts[slot].weight as u128;
        self.accounts[slot].service = self.accounts[slot].service.saturating_sub(UNIT / weight);
    }

    fn retire_locked(&mut self, slot: usize) -> ((), Vec<Waker>, Vec<Waker>) {
        let mut wakers = Vec::new();
        self.accounts[slot].retired = true;
        for lane in 0..2 {
            while let Some(task_slot) = self.accounts[slot].queued[lane].pop_front() {
                let task = &mut self.tasks[task_slot as usize];
                if task.state == State::Terminal {
                    continue;
                }
                task.state = State::Terminal;
                task.retire_terminal = true;
                if let Some(outer) = task.outer.as_ref() {
                    wakers.push(outer.clone());
                }
            }
        }
        for task_slot in 0..self.tasks.len() {
            let task = &mut self.tasks[task_slot];
            if task.account != slot || task.generation == 0 || task.state != State::Selected {
                continue;
            }
            // Selected but unstarted: refund and release; repoll ungated.
            self.rewind_unit(slot);
            self.accounts[slot].outstanding -= 1;
            self.tasks[task_slot].state = State::Terminal;
            self.tasks[task_slot].retire_terminal = true;
            self.free_slots[self.tasks[task_slot].lane.index()] += 1;
            if let Some(outer) = self.tasks[task_slot].outer.as_ref() {
                wakers.push(outer.clone());
            }
        }
        // Idle descendants: forward a CLONE, retaining the stored waker.
        for task_slot in 0..self.tasks.len() {
            let task = &mut self.tasks[task_slot];
            if task.account == slot && task.generation > 0 && task.state != State::Terminal {
                if let Some(outer) = task.outer.as_ref() {
                    wakers.push(outer.clone());
                }
            }
        }
        for lane in 0..2 {
            self.dispatch_lane_locked(lane, &mut wakers);
        }
        self.maybe_unregister_locked(slot);
        ((), wakers, Vec::new())
    }

    /// The exactly-once terminal reclamation; drops the disposed outer
    fn reclaim_task_locked(&mut self, task_slot: usize) -> Option<Waker> {
        if self.tasks[task_slot].reclaimed {
            return None;
        }
        let task = &mut self.tasks[task_slot];
        task.reclaimed = true;
        task.state = State::Terminal;
        task.generation = next_generation(task.generation);
        let stale = task.outer.take();
        self.free_tasks.push(task_slot as u32);
        stale
    }

    /// Physical unregister waits for the last grant and the last handle.
    fn maybe_unregister_locked(&mut self, slot: usize) {
        let account = &self.accounts[slot];
        if !account.retired || account.outstanding > 0 || account.handles > 0 {
            return;
        }
        self.accounts[slot].generation = next_generation(self.accounts[slot].generation);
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
        let task_slot = if let Some(task_slot) = self.free_tasks.pop() {
            task_slot as usize
        } else {
            self.tasks.push(TaskRec::default());
            self.tasks.len() - 1
        };
        let task = &mut self.tasks[task_slot];
        // A reclaimed slot was already bumped at reclaim: one bump per use.
        let generation = if task.reclaimed {
            task.generation
        } else {
            next_generation(task.generation)
        };
        *task = TaskRec {
            generation,
            account: slot,
            lane,
            ..TaskRec::default()
        };
        self.accounts[slot].handles += 1;
        self.counters.registrations += 1;
        Some(TaskSlot {
            slot: task_slot as u32,
            generation: task.generation,
        })
    }
    fn acquire_locked(
        &mut self, id: TaskSlot, lane: WorkLane, outer: &Waker,
    ) -> (Option<(u64, u64, bool)>, Vec<Waker>, Option<Waker>) {
        let mut wakers = Vec::new();
        let Some(task_slot) = self.task_slot(id) else { return (None, wakers, None) };
        let lane_index = lane.index();
        let account_slot = self.tasks[task_slot].account;
        let stale = self.tasks[task_slot].outer.replace(outer.clone());
        let turn = match self.tasks[task_slot].state {
            State::Idle => {
                self.tasks[task_slot].state = State::Queued;
                self.accounts[account_slot].queued[lane_index].push_back(task_slot as u32);
                self.dispatch_lane_locked(lane_index, &mut wakers);
                if self.tasks[task_slot].state == State::Selected {
                    Some((id.generation, self.tasks[task_slot].token, true))
                } else {
                    None
                }
            }
            State::Queued => None,
            State::Selected => {
                // Consumes the imminent pre-poll wake once, not twice.
                self.tasks[task_slot].pre_poll = false;
                Some((id.generation, self.tasks[task_slot].token, true))
            }
            State::Polling | State::Terminal => Some((id.generation, 0, false)),
        };
        (turn, wakers, stale)
    }
    fn wake_locked(&mut self, id: TaskSlot) -> ((), Vec<Waker>) {
        let mut wakers = Vec::new();
        let Some(task_slot) = self.task_slot(id) else { return ((), wakers) };
        let lane = self.tasks[task_slot].lane.index();
        let account = self.tasks[task_slot].account;
        match self.tasks[task_slot].state {
            State::Idle => {
                if self.accounts[account].retired {
                    // Closed account: forward the retained outer instead.
                    if let Some(outer) = self.tasks[task_slot].outer.as_ref() {
                        wakers.push(outer.clone());
                    }
                } else {
                    self.tasks[task_slot].state = State::Queued;
                    self.accounts[account].queued[lane].push_back(task_slot as u32);
                    self.dispatch_lane_locked(lane, &mut wakers);
                }
            }
            State::Queued | State::Terminal => {
                if self.tasks[task_slot].retire_terminal {
                    // Terminalized by retirement: forward the retained
                    // outer waker; a completed (Ready) task stays inert.
                    if let Some(outer) = self.tasks[task_slot].outer.as_ref() {
                        wakers.push(outer.clone());
                    }
                }
            }
            State::Selected => self.tasks[task_slot].pre_poll = true,
            State::Polling => {
                // A retiring account never receives a pending bit; every
                // retained gate wake forwards the stored outer waker.
                if !self.accounts[account].retired {
                    self.tasks[task_slot].pending = true;
                } else if let Some(outer) = self.tasks[task_slot].outer.as_ref() {
                    wakers.push(outer.clone());
                }
            }
        }
        ((), wakers)
    }
    fn cancel_locked(&mut self, id: TaskSlot) -> ((), Vec<Waker>, Vec<Waker>) {
        let mut wakers = Vec::new();
        let mut stale = Vec::new();
        let Some(task_slot) = self.task_slot(id) else { return ((), wakers, stale) };
        let account_slot = self.tasks[task_slot].account;
        let lane = self.tasks[task_slot].lane.index();
        self.accounts[account_slot].handles =
            self.accounts[account_slot].handles.saturating_sub(1);
        match self.tasks[task_slot].state {
            State::Selected => {
                self.rewind_unit(account_slot);
                self.accounts[account_slot].outstanding -= 1;
                self.tasks[task_slot].state = State::Terminal;
                self.free_slots[lane] += 1;
                self.dispatch_lane_locked(lane, &mut wakers);
                if let Some(w) = self.reclaim_task_locked(task_slot) { stale.push(w); }
            }
            State::Polling => {
                // The guard owns settlement; the record survives until it
                // settles, then reclaims (the handle is already gone).
                self.tasks[task_slot].handle_gone = true;
            }
            State::Idle | State::Queued | State::Terminal => {
                if let Some(w) = self.reclaim_task_locked(task_slot) { stale.push(w); }
            }
        }
        self.accounts[account_slot].queued[lane].retain(|t| *t != task_slot as u32);
        if let Some(w) = self.tasks[task_slot].outer.take() { stale.push(w); }
        self.maybe_unregister_locked(account_slot);
        ((), wakers, stale)
    }
    /// Dispatches queued `lane` work into free slots; one tick per grant.
    fn dispatch_lane_locked(&mut self, lane: usize, wakers: &mut Vec<Waker>) {
        while self.free_slots[lane] > 0 {
            let best = self.accounts.iter().enumerate()
                .filter(|(_, a)| a.generation > 0 && !a.retired && !a.queued[lane].is_empty())
                .min_by_key(|(_, a)| a.service).map(|(slot, _)| slot);
            let Some(account_slot) = best else { return };
            let mut picked = None;
            while let Some(task_slot) = self.accounts[account_slot].queued[lane].pop_front() {
                if self.tasks[task_slot as usize].state == State::Queued {
                    picked = Some(task_slot as usize);
                    break;
                }
            }
            let Some(task_slot) = picked else { continue };
            self.advance(account_slot, 1);
            self.accounts[account_slot].outstanding += 1;
            let token = self.tasks[task_slot].token.wrapping_add(1).max(1);
            let task = &mut self.tasks[task_slot];
            task.state = State::Selected;
            task.pending = false;
            task.token = token;
            self.free_slots[lane] -= 1;
            self.counters.grants += 1;
            if let Some(outer) = task.outer.as_ref() {
                wakers.push(outer.clone());
            }
        }
    }
    fn settle_locked(
        &mut self, id: TaskSlot, token: u64, cost: u64, pending_request: bool,
    ) -> ((), Vec<Waker>, Vec<Waker>) {
        let mut wakers = Vec::new();
        let mut stale = Vec::new();
        let Some(task_slot) = self.task_slot(id) else { return ((), wakers, stale) };
        let valid = self.tasks[task_slot].token == token && token != 0;
        if !valid || self.tasks[task_slot].state != State::Polling { return ((), wakers, stale); }
        let account_slot = self.tasks[task_slot].account;
        self.tasks[task_slot].token = 0;
        if cost == 0 {
            self.rewind_unit(account_slot);
        } else {
            self.advance(account_slot, cost - 1);
        }
        self.accounts[account_slot].outstanding -= 1;
        let lane = self.tasks[task_slot].lane.index();
        let had_pending = self.tasks[task_slot].pending;
        self.tasks[task_slot].pending = false;
        let retired = self.accounts[account_slot].retired;
        if !retired && pending_request && had_pending {
            self.tasks[task_slot].state = State::Queued;
            self.accounts[account_slot].queued[lane].push_back(task_slot as u32);
        } else if !retired && pending_request {
            self.tasks[task_slot].state = State::Idle;
        } else {
            // Retired accounts are never requeued onto; next poll ungated.
            self.tasks[task_slot].state = State::Terminal;
            self.tasks[task_slot].retire_terminal = true;
            if self.tasks[task_slot].handle_gone {
                if let Some(w) = self.reclaim_task_locked(task_slot) { stale.push(w); }
            }
        }
        self.free_slots[lane] += 1;
        self.dispatch_lane_locked(lane, &mut wakers);
        self.maybe_unregister_locked(account_slot);
        ((), wakers, stale)
    }
    fn start_locked(&mut self, id: TaskSlot, token: u64) -> bool {
        self.task_slot(id).is_some_and(|task_slot| {
            let task = &mut self.tasks[task_slot];
            let won = task.state == State::Selected && task.token == token;
            if won {
                task.state = State::Polling;
                task.pre_poll = false;
            }
            won
        })
    }
    fn refund_selected_locked(&mut self, id: TaskSlot, token: u64) -> ((), Vec<Waker>) {
        let mut wakers = Vec::new();
        let Some(task_slot) = self.task_slot(id) else { return ((), wakers) };
        if self.tasks[task_slot].state != State::Selected || self.tasks[task_slot].token != token {
            return ((), wakers);
        }
        let account_slot = self.tasks[task_slot].account;
        let lane = self.tasks[task_slot].lane.index();
        self.rewind_unit(account_slot);
        self.accounts[account_slot].outstanding -= 1;
        self.tasks[task_slot].state = State::Terminal;
        self.tasks[task_slot].token = 0;
        self.free_slots[lane] += 1;
        self.dispatch_lane_locked(lane, &mut wakers);
        self.maybe_unregister_locked(account_slot);
        ((), wakers)
    }
    fn task_slot(&self, id: TaskSlot) -> Option<usize> {
        let task = self.tasks.get(id.slot as usize)?;
        (task.generation == id.generation && task.generation > 0).then_some(id.slot as usize)
    }
}
