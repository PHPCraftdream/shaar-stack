//! The production weighted async-poll work gate (slice B1a): ONE thin
//! adapter over the tested synchronous `Scheduler` core. DECISION A: the
//! gate lock holds that single core instance — one service ledger, exact
//! fixed-point 2^64 service, virtual-time floor, remainder carry, rebase —
//! plus the per-task records, the Worker slot counter and the
//! activation/retirement state; there is no second scheduler. The Host
//! lane is metered but NEVER queued or slot-limited: its measured cost
//! enters the same ledger through `Scheduler::charge` (below, in this
//! module, a descendant of the core Scheduler's module). The `impl
//! WorkGate` methods live in the child module `gate`. Executor wakers
//! run only AFTER unlock; only `Arc<Waker>` references are cloned, moved
//! or dropped under the lock, and the executor waker is cloned BEFORE it;
//! capacity is fail-open; role admission is the only refusal; retirement
//! forwards retained wakers to outer.
mod gate;

use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

use super::super::{
    GateCounters, OwnedPollGuard, Owner, State, TaskHandle, TaskSlot, WorkLane, WorkRoute,
};
use super::{AccountId, Grant, Scheduler, TaskId};

/// One locked account record over ONE core account (whose live flag and
/// outstanding count are read from the CORE ledger): owner, committed,
/// retired, and `handles` (physical unregister waits for zero).
#[derive(Default)]
pub(in crate::startup::facade::budget) struct AccountRec {
    pub(in crate::startup::facade::budget) core: AccountId,
    pub(in crate::startup::facade::budget) owner: Owner,
    pub(in crate::startup::facade::budget) committed: bool,
    pub(in crate::startup::facade::budget) retired: bool,
    handles: u32,
}

/// One locked task record: `core` is the ONE core task mirrored;
/// `generation` bumps per slot reuse; `pending` is a gate wake during
/// `Polling`; `grant` the
/// outstanding core grant; `outer` the executor waker (shared by `Arc`, so
/// no `Waker` is cloned under the lock); `gate` the ONE gate waker stored
/// at registration; `reclaimed` set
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
    outer: Option<Arc<Waker>>,
    gate: Option<Arc<Waker>>,
    reclaimed: bool,
    handle_gone: bool,
    retire_terminal: bool,
}

/// The one locked world: ONE core scheduler, records, slots, staging.
/// `core_index` maps a CORE task slot to its adapter record slot in O(1)
/// (Worker records only; Host records share `TaskId::default()`), with the
/// record equality revalidating the core generation on lookup.
pub(in crate::startup::facade::budget) struct WorkGate {
    pub(in crate::startup::facade::budget) sched: Scheduler,
    pub(in crate::startup::facade::budget) active: bool,
    pub(in crate::startup::facade::budget) accounts: Vec<AccountRec>,
    free_accounts: Vec<u32>,
    tasks: Vec<TaskRec>,
    free_tasks: Vec<u32>,
    core_index: Vec<Option<u32>>,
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
                core_index: Vec::new(),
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
    /// is woken, cloned or dropped while the gate lock is held: the lists
    /// hold `Arc<Waker>` references only.
    pub(in crate::startup::facade::budget) fn with_dispatch<R>(
        &self,
        f: impl FnOnce(&mut WorkGate) -> (R, Vec<Arc<Waker>>, Vec<Arc<Waker>>),
    ) -> R {
        let (out, notify, stale) = {
            let mut gate = self.lock();
            f(&mut gate)
        };
        for waker in notify {
            Waker::wake(Arc::unwrap_or_clone(waker));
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
        let id = self.run(|gate| gate.register_locked(route.owner, lane, self));
        id.map(|id| TaskHandle {
            cell: Arc::clone(self),
            id,
        })
    }

    /// Acquires one poll turn; the polled task is never notified for its
    /// own synchronous selection. The executor waker is cloned BEFORE the
    /// gate lock; only the `Arc` moves under it.
    pub(crate) fn acquire(
        self: &Arc<Self>,
        task: &TaskHandle,
        lane: WorkLane,
        outer: &Waker,
    ) -> Poll<OwnedPollGuard> {
        let outer = Arc::new(outer.clone());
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

    /// The stored gate waker of one task slot, created ONCE at
    /// registration; the `Waker` clone itself happens here, outside the
    /// lock, from the shared `Arc`.
    pub(crate) fn gate_waker_of(self: &Arc<Self>, id: TaskSlot) -> Waker {
        let stored = self.run(|gate| gate.task_gate_waker(id));
        let stored = stored.expect("an acquired turn has a live task record");
        (*stored).clone()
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
