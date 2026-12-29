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
mod admission;
mod gate;
mod migrate;
mod polling_drop;

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

use super::super::{
    BudgetError, GateCounters, OwnedPollGuard, Owner, State, TaskHandle, TaskSlot, WorkLane,
    WorkRoute,
};
use super::{AccountId, Grant, Scheduler, TaskId};

/// One locked account record over ONE core account (whose live flag and
/// outstanding count are read from the CORE ledger): owner, committed,
/// retired, and `handles` (physical unregister waits for zero).
#[derive(Default)]
pub(in crate::startup::facade::budget) struct AccountRec {
    pub(in crate::startup::facade::budget) core: AccountId,
    pub(in crate::startup::facade::budget) owner: Owner,
    /// The Server account's own peer key, for same-key Client matching;
    /// cleared at the tombstone.
    pub(in crate::startup::facade::budget) key: Option<[u8; 32]>,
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
    /// The Client route's OWN key, recorded at admission so a live route
    /// change can migrate the task between the Client-class account and the
    /// matching same-key Server account.
    route_key: Option<[u8; 32]>,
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
    #[cfg(test)]
    index_reads: std::cell::Cell<usize>,
    #[cfg(test)]
    key_reads: std::cell::Cell<usize>,
    owner_index: HashMap<Owner, usize>,
    committed_key_index: HashMap<[u8; 32], usize>,
    /// The ONE shared Worker slot counter `W` (the generation's worker slots).
    worker_free: usize,
    pub(in crate::startup::facade::budget) staged_servers: Vec<(Owner, u32, Option<[u8; 32]>)>,
    /// The generation's Client boot acceptance (see `commit(Client)`):
    /// an account created later inherits it, so an already-accepted Client
    /// boot is routable as soon as the account exists.
    pub(in crate::startup::facade::budget) client_committed: bool,
    pub(in crate::startup::facade::budget) staged_clients: u32,
    /// The weight of the shared Client-class account WHEN CREATED; one is
    /// the normal default, an installed Client-class weight overrides it.
    client_weight: u32,
    pub(in crate::startup::facade::budget) counters: GateCounters,
}

/// Generation-scoped cell; late activation enrolls wrapped descendants.
pub(crate) struct ActivationCell {
    gate: Mutex<WorkGate>,
}

fn next_generation(generation: u64) -> u64 {
    generation.wrapping_add(1).max(1)
}

/// Test-only hold used by the reset/install interleaving fixture: armed
/// with an (entered, release) channel pair, [`Self::with_client_weight`]
/// — the ONE runtime seam the generation reset's cell rebuild calls inside
/// its `CONFIGURED_TOTAL`+`WORK` critical section — signals the receipt
/// and parks until released. Never armed in production: the arm/disarm is
/// itself test-only.
#[cfg(test)]
static CELL_REBUILD_HOLD: Mutex<
    Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
> = Mutex::new(None);

/// Arms (or disarms with `None`) the test-only cell-rebuild hold.
#[cfg(test)]
pub(crate) fn arm_cell_rebuild_hold(
    hold: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
) {
    *CELL_REBUILD_HOLD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = hold;
}

/// Runs the armed hold, if any (test-only, see [`CELL_REBUILD_HOLD`]).
#[cfg(test)]
fn run_cell_rebuild_hold() {
    if let Some((entered, release)) = CELL_REBUILD_HOLD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
    {
        let _ = entered.send(());
        let _ = release.recv();
    }
}

/// Whether `lane` queues through the Worker slot counter `W`.
fn lane_worker(lane: WorkLane) -> bool {
    lane == WorkLane::Worker
}

impl ActivationCell {
    #[cfg(test)]
    pub(super) fn reads(&self) -> (usize, usize) {
        let gate = self.lock();
        (gate.index_reads.get(), gate.key_reads.get())
    }

    #[cfg(test)]
    pub(super) fn key_slot(&self, key: [u8; 32]) -> Option<usize> {
        self.lock().committed_key_index.get(&key).copied()
    }

    #[cfg(test)]
    pub(super) fn indexed_slot(&self, owner: Owner) -> Option<usize> {
        self.lock().owner_index.get(&owner).copied()
    }

    #[cfg(test)]
    pub(super) fn task_snapshot(&self, handle: &TaskHandle) -> (Owner, Arc<Waker>) {
        let gate = self.lock();
        let task = &gate.tasks[handle.id.slot as usize];
        assert_eq!(task.generation, handle.id.generation);
        (
            gate.accounts[task.account as usize].owner,
            task.outer.clone().expect("stored outer"),
        )
    }

    /// Creates the cell for one layout; unallocated until activation.
    /// Test-only: production builds the cell with the installed Client-class
    /// weight through [`Self::with_client_weight`].
    #[cfg(test)]
    pub(crate) fn new(worker_slots: usize) -> Self {
        Self::with_client_weight(worker_slots, None)
    }

    /// Creates the cell with an installed Client-class weight for the
    /// shared Client-class account; nothing else changes.
    pub(crate) fn with_client_weight(
        worker_slots: usize,
        client_weight: Option<NonZeroU32>,
    ) -> Self {
        #[cfg(test)]
        run_cell_rebuild_hold();
        Self {
            gate: Mutex::new(WorkGate {
                sched: Scheduler::new(),
                active: false,
                accounts: Vec::new(),
                free_accounts: Vec::new(),
                tasks: Vec::new(),
                free_tasks: Vec::new(),
                core_index: Vec::new(),
                #[cfg(test)]
                index_reads: Default::default(),
                #[cfg(test)]
                key_reads: Default::default(),
                owner_index: HashMap::new(),
                committed_key_index: HashMap::new(),
                worker_free: worker_slots.max(1),
                staged_servers: Vec::new(),
                client_committed: false,
                staged_clients: 0,
                client_weight: client_weight.map(NonZeroU32::get).unwrap_or(1),
                counters: GateCounters::default(),
            }),
        }
    }

    /// Applies a newly installed Client-class weight to accounts created
    /// LATER. Fallible and all-or-nothing: a live Client-class account with
    /// a DIFFERENT core weight refuses typed, and neither the stored weight
    /// nor anything else moves (the core scheduler has no reweight, so a
    /// conflicting already-created Client account is a hard conflict).
    pub(crate) fn set_client_weight(&self, client_weight: NonZeroU32) -> Result<(), BudgetError> {
        let mut gate = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let conflicting = gate.accounts.iter().any(|account| {
            account.owner == Owner::Client
                && gate.live(account)
                && gate
                    .sched
                    .account_weight(account.core)
                    .is_some_and(|weight| weight != client_weight.get())
        });
        if conflicting {
            return Err(BudgetError::ConflictingClientWeight);
        }
        gate.client_weight = client_weight.get();
        Ok(())
    }

    /// Publishes the installed Client-class static weight; the caller holds
    /// the generation `WORK` lock (lock order `WORK` -> this static, never
    /// inverted), so a reset that re-reads the weight under `WORK` cannot
    /// observe a half install. Called only AFTER every validation succeeded.
    pub(crate) fn publish_installed_client_weight(client_weight: NonZeroU32) {
        *super::super::INSTALLED_CLIENT_WEIGHT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(client_weight);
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

    /// Test-only: enqueues the task's Worker core into the core ready queue
    /// WITHOUT dispatching — no grant, no Worker slot and no counter moves
    /// (the adapter record stays idle; its next `acquire` dispatches it).
    /// Used to pre-queue tasks before the FIRST grant so no task wakes at a
    /// virtual-time floor another task's grant advanced.
    #[cfg(test)]
    pub(crate) fn enqueue_worker_without_dispatch(self: &Arc<Self>, task: &TaskHandle) {
        self.run(|gate| {
            let record = gate.tasks.get(task.id.slot as usize)?;
            let core = (record.generation == task.id.generation
                && record.generation > 0
                && lane_worker(record.lane))
            .then_some(record.core)?;
            let _ = gate.sched.wake(core);
            Some(())
        });
    }

    /// Registers one task; `None` means arena full (fail open, counted).
    pub(crate) fn register(
        self: &Arc<Self>,
        route: &WorkRoute,
        lane: WorkLane,
    ) -> Option<TaskHandle> {
        let id = self.run(|gate| {
            // Registration resolves the route's owner NOW, under the lock:
            // a keyed Client never trusts its stage-time owner (a same-key
            // Server may have activated or retired since), it re-resolves
            // its own key; Server and unkeyed Client routes are unchanged.
            let owner = gate.route_owner_of(route);
            gate.register_locked(owner, route.key, lane, self)
        });
        id.map(|id| TaskHandle {
            cell: Arc::clone(self),
            id,
        })
    }

    /// Acquires one poll turn; the polled task is never notified for its
    /// own synchronous selection. The executor waker is cloned BEFORE the
    /// gate lock; only the `Arc` moves under it.
    #[cfg(test)]
    pub(crate) fn acquire(
        self: &Arc<Self>,
        task: &TaskHandle,
        lane: WorkLane,
        outer: &Waker,
    ) -> Poll<OwnedPollGuard> {
        self.acquire_cached(task, lane, Arc::new(outer.clone()))
    }

    pub(crate) fn acquire_cached(
        self: &Arc<Self>,
        task: &TaskHandle,
        lane: WorkLane,
        outer: Arc<Waker>,
    ) -> Poll<OwnedPollGuard> {
        let (turn, notify, stale) = {
            let mut gate = self.lock();
            gate.acquire_locked(task.id, lane, outer)
        };
        for waker in notify {
            Waker::wake(Arc::unwrap_or_clone(waker));
        }
        drop(stale);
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

    /// Test-only exact count of LIVE account records — cores still
    /// registered (`gate.live`) — so a retire fixture proves the account
    /// was UNREGISTERED, not merely left zero-service behind a tombstone
    /// (`service_total` alone cannot tell the two apart).
    #[cfg(test)]
    pub(crate) fn live_accounts(&self) -> usize {
        let gate = self.lock();
        gate.accounts
            .iter()
            .filter(|account| gate.live(account))
            .count()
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
