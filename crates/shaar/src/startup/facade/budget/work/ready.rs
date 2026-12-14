//! Indexed min-heap of ready accounts keyed by exact virtual service.
//!
//! `positions` maps an account slot to its heap index, so insertion, removal
//! and a changed service key cost `O(log K)` for `K` ready accounts. A common
//! offset subtracted from every key preserves the heap order and therefore
//! needs no sifting; the caller derives that offset from the least service
//! among contending accounts, so every key is at or above it and the
//! subtraction is exact — no two distinct keys can merge.
//!
//! [`ServiceHeap::reserve_accounts`] gives every registered account slot one
//! position cell and one entry of reserved capacity; the scheduler calls it
//! from account registration, never from a wake. So a wake on any registered
//! account inserts or updates without allocating: `entries` cannot grow past
//! the registered account count, `positions` already covers every slot, and
//! both keep their allocation when an account slot is reused.

use super::AccountId;

#[derive(Clone, Copy, Debug)]
struct Entry {
    service: u128,
    account: AccountId,
}

pub(super) struct ServiceHeap {
    entries: Vec<Entry>,
    positions: Vec<Option<usize>>,
}

impl ServiceHeap {
    pub(super) const fn new() -> Self {
        Self {
            entries: Vec::new(),
            positions: Vec::new(),
        }
    }

    pub(super) fn min_service(&self) -> Option<u128> {
        self.entries.first().map(|entry| entry.service)
    }

    /// Sizes the heap for `accounts` registered slots: a position cell per
    /// slot and entry capacity for one key per slot. Registration calls this,
    /// so a later [`Self::push`] on any registered account never allocates.
    /// Reusing a slot needs nothing: both allocations are retained.
    pub(super) fn reserve_accounts(&mut self, accounts: usize) {
        if self.positions.len() < accounts {
            self.positions.resize(accounts, None);
        }
        self.entries
            .reserve(accounts.saturating_sub(self.entries.len()));
    }

    pub(super) fn push(&mut self, account: AccountId, service: u128) {
        debug_assert!(
            (account.slot as usize) < self.positions.len(),
            "every slot gains a position cell at registration"
        );
        debug_assert!(
            self.entries.len() < self.entries.capacity(),
            "entry capacity is reserved per registered account"
        );
        let index = self.entries.len();
        self.entries.push(Entry { service, account });
        self.positions[account.slot as usize] = Some(index);
        self.sift_up(index);
    }

    pub(super) fn pop_min(&mut self) -> Option<AccountId> {
        if self.entries.is_empty() {
            return None;
        }
        let last = self.entries.len() - 1;
        self.swap(0, last);
        let entry = self.entries.pop().expect("nonempty heap");
        self.positions[entry.account.slot as usize] = None;
        if !self.entries.is_empty() {
            self.sift_down(0);
        }
        Some(entry.account)
    }

    pub(super) fn remove(&mut self, account: AccountId) {
        let Some(index) = self.position(account) else {
            return;
        };
        let last = self.entries.len() - 1;
        self.swap(index, last);
        let entry = self.entries.pop().expect("nonempty heap");
        self.positions[entry.account.slot as usize] = None;
        if index < self.entries.len() {
            let index = self.sift_up(index);
            self.sift_down(index);
        }
    }

    pub(super) fn update(&mut self, account: AccountId, service: u128) {
        let Some(index) = self.position(account) else {
            return;
        };
        self.entries[index].service = service;
        let index = self.sift_up(index);
        self.sift_down(index);
    }

    /// Subtracts one common offset from every key. The caller passes the
    /// least service among contending accounts, and every key belongs to a
    /// contending account, so the subtraction is exact and the strict order
    /// between distinct keys survives.
    pub(super) fn offset_all(&mut self, offset: u128) {
        for entry in &mut self.entries {
            debug_assert!(
                entry.service >= offset,
                "the offset is the least contending service"
            );
            entry.service = entry.service.saturating_sub(offset);
        }
    }

    fn position(&self, account: AccountId) -> Option<usize> {
        let stored = (*self.positions.get(account.slot as usize)?)?;
        (self.entries[stored].account == account).then_some(stored)
    }

    fn swap(&mut self, left: usize, right: usize) {
        self.entries.swap(left, right);
        let left_slot = self.entries[left].account.slot as usize;
        self.positions[left_slot] = Some(left);
        let right_slot = self.entries[right].account.slot as usize;
        self.positions[right_slot] = Some(right);
    }

    fn sift_up(&mut self, mut index: usize) -> usize {
        while index > 0 {
            let parent = (index - 1) / 2;
            if !Self::less(&self.entries[index], &self.entries[parent]) {
                break;
            }
            self.swap(index, parent);
            index = parent;
        }
        index
    }

    fn sift_down(&mut self, mut index: usize) -> usize {
        loop {
            let left = index * 2 + 1;
            if left >= self.entries.len() {
                break;
            }
            let right = left + 1;
            let mut least = left;
            if right < self.entries.len() && Self::less(&self.entries[right], &self.entries[left]) {
                least = right;
            }
            if !Self::less(&self.entries[least], &self.entries[index]) {
                break;
            }
            self.swap(index, least);
            index = least;
        }
        index
    }

    fn less(left: &Entry, right: &Entry) -> bool {
        let left_key = (left.service, left.account.slot, left.account.generation);
        let right_key = (right.service, right.account.slot, right.account.generation);
        left_key < right_key
    }
}
