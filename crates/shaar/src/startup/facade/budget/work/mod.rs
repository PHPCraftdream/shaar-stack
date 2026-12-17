//! Synchronous weighted virtual-service core for runnable SDK tasks.
//!
//! Compiled in production: the async-poll work-gate adapter in [`runtime`]
//! holds ONE instance of this core under its gate lock. The core is pure,
//! deterministic and synchronous: costs are caller-supplied `u64` ticks, and
//! there is no clock, async or runtime dependency.
//!
//! Each account has a nonzero weight and an exact fixed-point virtual service
//! at scale `2^64`. A grant reserves one tick and carries a token; the caller
//! polls the inner future once, and settlement replaces the reservation with
//! the measured poll wall-time (at least one nanosecond tick, charged also
//! on cancellation and unwind) only if the token is
//! still the task's outstanding grant, so a stale or duplicated grant is
//! inert. Ready tasks live in per-account FIFO queues with intrusive links,
//! so a wake is `O(1)` and a queued cancellation unlinks without scanning.
//! The ready accounts live in an indexed min-heap, so a grant or settlement
//! is `O(log K)` for `K` ready accounts. Task entries are admitted once and
//! reused for every later wake, and account registration reserves that
//! account's heap entry and position cell, so no wake allocates.
//!
//! Idle accounts leave the heap. On re-entry an account starts at
//! `max(saved service, virtual-time floor)`, so idle time neither banks
//! credit nor erases debt. Unregistering settles every outstanding grant as
//! zero and invalidates its handles. A rare common-offset rebase takes the
//! least contending service, which preserves strict ordering of every ready
//! or outstanding account; when that least service is zero no positive
//! order-preserving offset exists, so the advancing account saturates instead
//! of merging keys. A rebase never removes a live account from contention.

mod query;
mod ready;

pub(crate) mod runtime;

/// Fixed-point scale for virtual service: one tick is `2^64` units.
const UNIT: u128 = 1u128 << 64;

/// Stable account handle; the generation invalidates handles after unregister.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct AccountId {
    slot: u32,
    generation: u32,
}

/// Stable admitted-task handle; the generation invalidates reused slots.
/// `Default` is a placeholder only: the derived `generation` of zero is
/// never a valid handle (account/task validators require generation > 0),
/// and every live record replaces it at admit time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct TaskId {
    slot: u32,
    generation: u32,
}

/// Authority to poll one inner future once. The token names the one grant it
/// was issued for: a copy kept across settlement no longer matches the task's
/// outstanding grant and settles nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Grant {
    account: AccountId,
    task: TaskId,
    token: u64,
}

/// Outcome of a wake event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wake {
    /// The task moved from idle to the FIFO tail.
    Queued,
    /// The task was already queued; this wake coalesced.
    AlreadyQueued,
    /// The task is granted; one wake is remembered for after settlement.
    Deferred,
    /// A wake during the grant was already remembered; this one coalesced.
    Coalesced,
    /// The handle is cancelled, retired or otherwise invalid.
    Inert,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum TaskState {
    #[default]
    Idle,
    Queued,
    Granted,
    Closed,
}

#[derive(Default)]
struct Account {
    generation: u32,
    weight: u32,
    service: u128,
    carry: u128,
    outstanding: u32,
    live: bool,
    in_heap: bool,
    ready_head: Option<u32>,
    ready_tail: Option<u32>,
    tasks_head: Option<u32>,
    tasks_tail: Option<u32>,
}

impl Account {
    /// Adds `units` ticks of this account's weight; `false` means overflow.
    /// Both the `units * UNIT` product and the fractional carry are added
    /// with checked arithmetic, so any overflow reports `false` instead of
    /// wrapping.
    fn advance(&mut self, units: u64) -> bool {
        let weight = self.weight as u128;
        let Some(numerator) = (units as u128)
            .checked_mul(UNIT)
            .and_then(|product| product.checked_add(self.carry))
        else {
            return false;
        };
        let delta = numerator / weight;
        let Some(service) = self.service.checked_add(delta) else {
            return false;
        };
        self.service = service;
        self.carry = numerator % weight;
        true
    }

    /// Removes exactly the one-tick reservation added at grant time.
    fn rewind_unit(&mut self) -> bool {
        let weight = self.weight as u128;
        let remainder = UNIT % weight;
        let extra = (self.carry < remainder) as u128;
        let delta = UNIT / weight + extra;
        let Some(service) = self.service.checked_sub(delta) else {
            return false;
        };
        self.service = service;
        self.carry = (self.carry + weight - remainder) % weight;
        true
    }

    /// Last-resort overflow state: the live account stays in contention.
    fn saturate(&mut self) {
        self.service = u128::MAX;
        self.carry = 0;
    }
}

#[derive(Default)]
struct Task {
    generation: u32,
    account: AccountId,
    state: TaskState,
    wake_pending: bool,
    /// Token of the grant this task is carrying, or zero when none.
    grant_token: u64,
    live: bool,
    ready_next: Option<u32>,
    ready_prev: Option<u32>,
    all_next: Option<u32>,
    all_prev: Option<u32>,
}

fn next_generation(generation: u32) -> u32 {
    generation.wrapping_add(1).max(1)
}

/// Advances a grant token, skipping zero (which means "no grant"). A stale
/// copy would only alias a later grant after `2^64` grants to the same task
/// slot in one generation.
fn next_grant_token(token: u64) -> u64 {
    token.wrapping_add(1).max(1)
}

/// The synchronous scheduler core.
pub(crate) struct Scheduler {
    accounts: Vec<Account>,
    free_accounts: Vec<u32>,
    tasks: Vec<Task>,
    free_tasks: Vec<u32>,
    heap: ready::ServiceHeap,
    vtime: u128,
    /// Last issued grant token; monotone, so no two grants share one.
    grant_token: u64,
}

impl Scheduler {
    pub(crate) const fn new() -> Self {
        Self {
            accounts: Vec::new(),
            free_accounts: Vec::new(),
            tasks: Vec::new(),
            free_tasks: Vec::new(),
            heap: ready::ServiceHeap::new(),
            vtime: 0,
            grant_token: 0,
        }
    }

    /// Registers one live account with a nonzero weight.
    pub(crate) fn register(&mut self, weight: u32) -> Option<AccountId> {
        if weight == 0 {
            return None;
        }
        let slot = if let Some(slot) = self.free_accounts.pop() {
            slot as usize
        } else {
            self.accounts.push(Account::default());
            self.accounts.len() - 1
        };
        // Registration, not wake, pays for the heap slot: one position cell
        // and one entry of capacity per account, retained across reuse.
        self.heap.reserve_accounts(self.accounts.len());
        let generation = {
            let account = &mut self.accounts[slot];
            account.generation = next_generation(account.generation);
            account.weight = weight;
            account.service = 0;
            account.carry = 0;
            account.outstanding = 0;
            account.live = true;
            account.in_heap = false;
            account.ready_head = None;
            account.ready_tail = None;
            account.tasks_head = None;
            account.tasks_tail = None;
            account.generation
        };
        Some(AccountId {
            slot: slot as u32,
            generation,
        })
    }

    /// Retires an account: outstanding grants settle as zero, tasks and
    /// handles are invalidated, and the slot may be reused.
    pub(crate) fn unregister(&mut self, account: AccountId) -> bool {
        let Some(account_slot) = self.account_slot(account) else {
            return false;
        };
        if self.accounts[account_slot].in_heap {
            self.heap.remove(account);
            self.accounts[account_slot].in_heap = false;
        }
        let outstanding = self.accounts[account_slot].outstanding;
        for _ in 0..outstanding {
            if !self.accounts[account_slot].rewind_unit() {
                self.accounts[account_slot].service = 0;
                break;
            }
        }
        self.accounts[account_slot].outstanding = 0;
        let mut cursor = self.accounts[account_slot].tasks_head;
        while let Some(task) = cursor {
            let next = self.tasks[task as usize].all_next;
            self.free_task(task as usize);
            cursor = next;
        }
        let account = &mut self.accounts[account_slot];
        account.tasks_head = None;
        account.tasks_tail = None;
        account.ready_head = None;
        account.ready_tail = None;
        account.live = false;
        account.weight = 0;
        account.generation = next_generation(account.generation);
        self.free_accounts.push(account_slot as u32);
        true
    }

    /// Admits one task entry to an account; it stays idle until first woken.
    pub(crate) fn admit(&mut self, account: AccountId) -> Option<TaskId> {
        let account_slot = self.account_slot(account)?;
        let slot = if let Some(slot) = self.free_tasks.pop() {
            slot as usize
        } else {
            self.tasks.push(Task::default());
            self.tasks.len() - 1
        };
        let generation = {
            let task = &mut self.tasks[slot];
            task.generation = next_generation(task.generation);
            task.account = account;
            task.state = TaskState::Idle;
            task.wake_pending = false;
            task.grant_token = 0;
            task.live = true;
            task.ready_next = None;
            task.ready_prev = None;
            task.all_next = None;
            task.all_prev = None;
            task.generation
        };
        self.link_all(account_slot, slot);
        Some(TaskId {
            slot: slot as u32,
            generation,
        })
    }

    /// Marks a task eligible, or remembers one wake behind an outstanding grant.
    pub(crate) fn wake(&mut self, task: TaskId) -> Wake {
        let Some(task_slot) = self.task_slot(task) else {
            return Wake::Inert;
        };
        match self.tasks[task_slot].state {
            TaskState::Closed => Wake::Inert,
            TaskState::Queued => Wake::AlreadyQueued,
            TaskState::Granted => {
                if self.tasks[task_slot].wake_pending {
                    Wake::Coalesced
                } else {
                    self.tasks[task_slot].wake_pending = true;
                    Wake::Deferred
                }
            }
            TaskState::Idle => {
                let Some(account_slot) = self.account_slot(self.tasks[task_slot].account) else {
                    return Wake::Inert;
                };
                let was_empty = self.accounts[account_slot].ready_head.is_none();
                self.tasks[task_slot].state = TaskState::Queued;
                self.push_ready(account_slot, task_slot);
                if was_empty {
                    let floor = self.accounts[account_slot].service.max(self.vtime);
                    self.accounts[account_slot].service = floor;
                    self.sync_account(account_slot);
                }
                Wake::Queued
            }
        }
    }

    /// Cancels one task. A queued waiter unlinks in `O(1)`; a granted winner
    /// keeps its slot until settlement, which the caller performs with zero.
    pub(crate) fn cancel(&mut self, task: TaskId) -> bool {
        let Some(task_slot) = self.task_slot(task) else {
            return false;
        };
        let account = self.tasks[task_slot].account;
        let Some(account_slot) = self.account_slot(account) else {
            return false;
        };
        match self.tasks[task_slot].state {
            TaskState::Closed => false,
            TaskState::Queued => {
                self.unlink_ready(task_slot);
                self.free_task(task_slot);
                self.sync_account(account_slot);
                true
            }
            TaskState::Idle => {
                self.free_task(task_slot);
                true
            }
            TaskState::Granted => {
                self.tasks[task_slot].state = TaskState::Closed;
                self.tasks[task_slot].wake_pending = false;
                true
            }
        }
    }

    // Rotation bound for unit-cost complete rotations. With total cost `C`
    // the exact state is `service = floor(C * 2^64 / w)` and
    // `carry = (C * 2^64) mod w`, so after `n` unit-cost grants an account's
    // service is `n / w`. Selection always takes the least service, ties by
    // account id. Starting from equal service, the grant sequence is periodic
    // with period `S = sum w`: in one period account `i` is granted exactly
    // `w_i` times, because then `n_i` grew by `w_i` and every service grew by
    // exactly one, restoring the tie and its id order; the least-service rule
    // forces those counts. For weights `(1024, 1, 1)`, `S = 1026`, so after
    // the warm-up each light account is granted exactly once in every 1026
    // consecutive grants and the heavy account exactly 1024 times. Plain
    // round robin (342 each) and a per-wake counter (1:1:1) both fail that
    // oracle. This poll-count bound assumes every rotation grant costs one
    // tick. With variable costs one grant adds `cost / weight`, which is
    // unbounded because the inner poll has no hard upper bound, so no
    // poll-count bound exists; the invariant is on service, and a zero-cost
    // grant adds no service at all.
    /// Selects the least-service ready account and its oldest ready task.
    pub(crate) fn next_grant(&mut self) -> Option<Grant> {
        loop {
            let account = self.heap.pop_min()?;
            let account_slot = account.slot as usize;
            self.accounts[account_slot].in_heap = false;
            let service = self.accounts[account_slot].service;
            self.vtime = self.vtime.max(service);
            let Some(task_slot) = self.pop_ready(account_slot) else {
                self.sync_account(account_slot);
                continue;
            };
            let task = self.task_id(task_slot);
            let token = next_grant_token(self.grant_token);
            self.grant_token = token;
            self.tasks[task_slot].state = TaskState::Granted;
            self.tasks[task_slot].wake_pending = false;
            self.tasks[task_slot].grant_token = token;
            let outstanding = self.accounts[account_slot].outstanding;
            self.accounts[account_slot].outstanding = outstanding.saturating_add(1);
            self.advance_account(account_slot, 1);
            self.sync_account(account_slot);
            return Some(Grant {
                account,
                task,
                token,
            });
        }
    }

    /// Replaces one grant's reservation with its actual `cost` ticks. The
    /// grant must be exactly the task's outstanding one (its token, account
    /// and generation must all still match) before any state moves; a stale
    /// copy, a duplicate, or a grant whose account or task was retired or
    /// reused changes nothing. A task cancelled in flight keeps its token in
    /// the `Closed` state, so it still settles exactly once.
    pub(crate) fn settle(&mut self, grant: Grant, cost: u64) {
        let Some(account_slot) = self.account_slot(grant.account) else {
            return;
        };
        let Some(task_slot) = self.outstanding_grant(grant) else {
            return;
        };
        self.tasks[task_slot].grant_token = 0;
        if cost == 0 {
            if !self.accounts[account_slot].rewind_unit() {
                self.accounts[account_slot].service = 0;
            }
        } else {
            self.advance_account(account_slot, cost - 1);
        }
        let outstanding = self.accounts[account_slot].outstanding;
        self.accounts[account_slot].outstanding = outstanding.saturating_sub(1);
        self.release_granted_task(grant, account_slot);
        self.sync_account(account_slot);
    }

    /// Subtracts one common offset from every account: the least service
    /// among contending accounts, meaning ready or outstanding ones. Every
    /// contending account is at or above the offset, so the subtraction is
    /// exact and their strict order, account-id tie-break included, is
    /// unchanged. Idle saved counters and the virtual-time floor move by the
    /// same offset (clamping at zero), so an idle account still rejoins at
    /// its translated floor; a saved counter below the offset already sat
    /// below that floor and carried no ordering information. When the least
    /// contending service is zero no positive offset can keep the order, so
    /// this returns `false` and the caller saturates instead of merging
    /// distinct keys. A live account is never removed from the ready index.
    pub(crate) fn rebase(&mut self) -> bool {
        let mut offset = u128::MAX;
        let mut contending = false;
        for account in &self.accounts {
            if account.live && (account.in_heap || account.outstanding > 0) {
                contending = true;
                offset = offset.min(account.service);
            }
        }
        if !contending || offset == 0 {
            return false;
        }
        for account in &mut self.accounts {
            if account.live {
                account.service = account.service.saturating_sub(offset);
            }
        }
        self.vtime = self.vtime.saturating_sub(offset);
        self.heap.offset_all(offset);
        true
    }

    /// The current fixed-point virtual service of a live account.
    #[cfg(test)]
    pub(crate) fn service(&self, account: AccountId) -> Option<u128> {
        let slot = self.account_slot(account)?;
        Some(self.accounts[slot].service)
    }

    fn account_slot(&self, id: AccountId) -> Option<usize> {
        let account = self.accounts.get(id.slot as usize)?;
        (account.live && account.generation == id.generation).then_some(id.slot as usize)
    }

    fn task_slot(&self, id: TaskId) -> Option<usize> {
        let task = self.tasks.get(id.slot as usize)?;
        (task.live && task.generation == id.generation).then_some(id.slot as usize)
    }

    /// The slot of the task carrying exactly this grant, iff it is still
    /// outstanding: a live task of the named generation and account whose
    /// token matches and which is either granted or cancelled in flight.
    /// Every other grant — a stale copy, an already-settled one, or one whose
    /// slot was reused — is not outstanding.
    fn outstanding_grant(&self, grant: Grant) -> Option<usize> {
        let task = self.tasks.get(grant.task.slot as usize)?;
        if !task.live
            || task.generation != grant.task.generation
            || task.account != grant.account
            || task.grant_token != grant.token
        {
            return None;
        }
        matches!(task.state, TaskState::Granted | TaskState::Closed)
            .then_some(grant.task.slot as usize)
    }

    fn account_id(&self, slot: usize) -> AccountId {
        AccountId {
            slot: slot as u32,
            generation: self.accounts[slot].generation,
        }
    }

    fn task_id(&self, slot: usize) -> TaskId {
        TaskId {
            slot: slot as u32,
            generation: self.tasks[slot].generation,
        }
    }

    /// Adds to an account, rebasing once per failed checked addition and
    /// saturating only if no positive common offset remains. After one rebase
    /// the least contending service is zero, so the loop runs at most twice.
    fn advance_account(&mut self, account_slot: usize, units: u64) {
        if units == 0 {
            return;
        }
        loop {
            if self.accounts[account_slot].advance(units) {
                return;
            }
            if !self.rebase() {
                self.accounts[account_slot].saturate();
                return;
            }
        }
    }

    fn release_granted_task(&mut self, grant: Grant, account_slot: usize) {
        let Some(task_slot) = self.task_slot(grant.task) else {
            return;
        };
        if self.tasks[task_slot].account != grant.account {
            return;
        }
        match self.tasks[task_slot].state {
            TaskState::Granted => {
                if self.tasks[task_slot].wake_pending {
                    self.tasks[task_slot].wake_pending = false;
                    self.tasks[task_slot].state = TaskState::Queued;
                    let was_empty = self.accounts[account_slot].ready_head.is_none();
                    self.push_ready(account_slot, task_slot);
                    if was_empty {
                        let floor = self.accounts[account_slot].service.max(self.vtime);
                        self.accounts[account_slot].service = floor;
                    }
                } else {
                    self.tasks[task_slot].state = TaskState::Idle;
                }
            }
            TaskState::Closed => self.free_task(task_slot),
            _ => {}
        }
    }

    fn sync_account(&mut self, account_slot: usize) {
        let ready = self.accounts[account_slot].ready_head.is_some();
        let id = self.account_id(account_slot);
        let service = self.accounts[account_slot].service;
        if ready {
            if self.accounts[account_slot].in_heap {
                self.heap.update(id, service);
            } else {
                self.accounts[account_slot].in_heap = true;
                self.heap.push(id, service);
            }
            return;
        }
        if self.accounts[account_slot].in_heap {
            self.heap.remove(id);
            self.accounts[account_slot].in_heap = false;
        }
        if self.accounts[account_slot].outstanding == 0 {
            self.note_vtime(account_slot);
        }
    }

    fn note_vtime(&mut self, account_slot: usize) {
        let floor = self
            .heap
            .min_service()
            .unwrap_or(self.accounts[account_slot].service);
        self.vtime = self.vtime.max(floor);
    }

    fn push_ready(&mut self, account_slot: usize, task_slot: usize) {
        let tail = self.accounts[account_slot].ready_tail;
        self.tasks[task_slot].ready_prev = tail;
        self.tasks[task_slot].ready_next = None;
        if let Some(tail_slot) = tail {
            self.tasks[tail_slot as usize].ready_next = Some(task_slot as u32);
        } else {
            self.accounts[account_slot].ready_head = Some(task_slot as u32);
        }
        self.accounts[account_slot].ready_tail = Some(task_slot as u32);
    }

    fn pop_ready(&mut self, account_slot: usize) -> Option<usize> {
        let head = self.accounts[account_slot].ready_head?;
        let task_slot = head as usize;
        let next = self.tasks[task_slot].ready_next;
        self.accounts[account_slot].ready_head = next;
        if let Some(next_slot) = next {
            self.tasks[next_slot as usize].ready_prev = None;
        } else {
            self.accounts[account_slot].ready_tail = None;
        }
        self.tasks[task_slot].ready_next = None;
        self.tasks[task_slot].ready_prev = None;
        Some(task_slot)
    }

    fn unlink_ready(&mut self, task_slot: usize) {
        let prev = self.tasks[task_slot].ready_prev;
        let next = self.tasks[task_slot].ready_next;
        let account_slot = self.tasks[task_slot].account.slot as usize;
        if let Some(prev_slot) = prev {
            self.tasks[prev_slot as usize].ready_next = next;
        } else {
            self.accounts[account_slot].ready_head = next;
        }
        if let Some(next_slot) = next {
            self.tasks[next_slot as usize].ready_prev = prev;
        } else {
            self.accounts[account_slot].ready_tail = prev;
        }
        self.tasks[task_slot].ready_next = None;
        self.tasks[task_slot].ready_prev = None;
    }

    fn link_all(&mut self, account_slot: usize, task_slot: usize) {
        let tail = self.accounts[account_slot].tasks_tail;
        self.tasks[task_slot].all_prev = tail;
        self.tasks[task_slot].all_next = None;
        if let Some(tail_slot) = tail {
            self.tasks[tail_slot as usize].all_next = Some(task_slot as u32);
        } else {
            self.accounts[account_slot].tasks_head = Some(task_slot as u32);
        }
        self.accounts[account_slot].tasks_tail = Some(task_slot as u32);
    }

    fn unlink_all(&mut self, task_slot: usize) {
        let prev = self.tasks[task_slot].all_prev;
        let next = self.tasks[task_slot].all_next;
        let account_slot = self.tasks[task_slot].account.slot as usize;
        if let Some(prev_slot) = prev {
            self.tasks[prev_slot as usize].all_next = next;
        } else {
            self.accounts[account_slot].tasks_head = next;
        }
        if let Some(next_slot) = next {
            self.tasks[next_slot as usize].all_prev = prev;
        } else {
            self.accounts[account_slot].tasks_tail = prev;
        }
        self.tasks[task_slot].all_next = None;
        self.tasks[task_slot].all_prev = None;
    }

    fn free_task(&mut self, task_slot: usize) {
        if !self.tasks[task_slot].live {
            return;
        }
        self.unlink_all(task_slot);
        let task = &mut self.tasks[task_slot];
        task.live = false;
        task.state = TaskState::Closed;
        task.wake_pending = false;
        task.grant_token = 0;
        task.ready_next = None;
        task.ready_prev = None;
        task.all_next = None;
        task.all_prev = None;
        self.free_tasks.push(task_slot as u32);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod adapter_tests;
