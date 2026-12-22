//! The live-session registry of one allowlist table and the lease that keeps
//! one admitted session registered.
//!
//! Registration takes the SAME write lock as the live key table, so a removal
//! and a registration are ordered by that lock: whoever takes it second
//! decides, and no session of a removed key survives a `CloseLive`. Every
//! registered session already holds one admission permit from the Server's
//! pool, so the registry is bounded by the admission permits; session ids are
//! monotonic and never reused.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use iroh::endpoint::Connection;

use crate::identity::PeerKey;
use crate::network::admission::policy::Table;

/// Defensive cap on registered live sessions: the largest admission pool
/// (`Limits` accepts 1..=32), so a registered session never lacks a permit.
const MAX_LIVE_SESSIONS: usize = 32;

/// The most live data sessions of one Server that one client key holds, so that one
/// contact cannot take the whole admission pool from the others.
pub(crate) const MAX_SESSIONS_PER_KEY: usize = 4;

/// One registered live session: its monotonic id, its peer key and a clone of
/// the connection handle used to close it on a `CloseLive` removal.
struct LiveSession {
    id: u64,
    key: PeerKey,
    handle: Connection,
}

/// The live sessions of one allowlist table: monotonic ids, one close handle
/// per session and a per-key index for draining one contact's sessions.
#[derive(Default)]
pub(in crate::network) struct Registry {
    sessions: Vec<LiveSession>,
    by_key: BTreeMap<PeerKey, Vec<u64>>,
    next_id: u64,
}

impl Registry {
    /// Registers one live session of `key`; `None` at the defensive cap.
    /// The caller holds the table's write lock, so the registration is
    /// ordered with every live-table mutation.
    pub(in crate::network) fn insert(&mut self, key: PeerKey, handle: Connection) -> Option<u64> {
        if self.sessions.len() >= MAX_LIVE_SESSIONS {
            return None;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.sessions.push(LiveSession { id, key, handle });
        self.by_key.entry(key).or_default().push(id);
        Some(id)
    }

    /// [`Self::insert`] for a data session: `None` also while `key` holds
    /// [`MAX_SESSIONS_PER_KEY`] entries. A closed connection counts until its lease
    /// drops, because its admission permit is held until then.
    pub(in crate::network) fn insert_session(
        &mut self,
        key: PeerKey,
        handle: Connection,
    ) -> Option<u64> {
        let held = self.by_key.get(&key).map_or(0, Vec::len);
        if held >= MAX_SESSIONS_PER_KEY {
            return None;
        }
        self.insert(key, handle)
    }

    /// Unregisters `id`, idempotently: an id already drained by a removal is
    /// a no-op, and dropping the handle clone never closes the session.
    pub(in crate::network) fn remove(&mut self, id: u64) {
        let Ok(at) = self.sessions.binary_search_by_key(&id, |live| live.id) else {
            return;
        };
        let live = self.sessions.remove(at);
        let empty = match self.by_key.get_mut(&live.key) {
            Some(ids) => {
                ids.retain(|listed| *listed != id);
                ids.is_empty()
            }
            None => false,
        };
        if empty {
            self.by_key.remove(&live.key);
        }
    }

    /// Drains every session of `key` and returns its close handles, leaving
    /// the sessions of every other key registered.
    pub(in crate::network) fn take_of(&mut self, key: &PeerKey) -> Vec<Connection> {
        let Some(ids) = self.by_key.remove(key) else {
            return Vec::new();
        };
        let mut handles = Vec::with_capacity(ids.len());
        for id in ids {
            if let Ok(at) = self.sessions.binary_search_by_key(&id, |live| live.id) {
                handles.push(self.sessions.remove(at).handle);
            }
        }
        handles
    }

    /// Whether `id` is still registered.
    pub(in crate::network) fn contains(&self, id: u64) -> bool {
        self.sessions
            .binary_search_by_key(&id, |live| live.id)
            .is_ok()
    }

    /// Whether `key` has an entry whose connection is still open. An entry of a closed
    /// connection only waits for its lease to drop: a peer that has its answer may come
    /// back before that.
    pub(in crate::network) fn has_open(&self, key: &PeerKey) -> bool {
        self.sessions
            .iter()
            .any(|live| live.key == *key && live.handle.close_reason().is_none())
    }

    /// The number of registered live sessions.
    #[cfg(test)]
    pub(in crate::network) fn len(&self) -> usize {
        self.sessions.len()
    }

    /// The number of registered live sessions of `key`.
    #[cfg(test)]
    pub(in crate::network) fn of_key(&self, key: &PeerKey) -> usize {
        self.by_key.get(key).map_or(0, Vec::len)
    }
}

/// The registration of one admitted session in the live allowlist table. The
/// lease lives in the [`Session`](crate::network::Session) and unregisters
/// the session when it drops, idempotently; a session already drained by a
/// removal is a no-op.
pub(crate) struct SessionLease {
    table: Arc<RwLock<Table>>,
    id: u64,
}

impl SessionLease {
    /// The lease of the session `id` registered in `table`.
    pub(in crate::network) fn new(table: Arc<RwLock<Table>>, id: u64) -> Self {
        Self { table, id }
    }

    /// Whether a removal closed this session: only a removal unregisters a
    /// session whose lease is still alive.
    pub(crate) fn is_revoked(&self) -> bool {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        !table.is_registered(self.id)
    }

    /// The monotonic, never-reused id of the registered session.
    #[cfg(test)]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
        table.unregister_session(self.id);
    }
}

/// The registration of one admitted control connection in the live allowlist
/// table. The lease lives with its control connection and unregisters the
/// connection when it drops, idempotently.
pub(crate) struct ControlLease {
    table: Arc<RwLock<Table>>,
    id: u64,
}

impl ControlLease {
    /// The lease of the control connection `id` registered in `table`.
    pub(in crate::network) fn new(table: Arc<RwLock<Table>>, id: u64) -> Self {
        Self { table, id }
    }
}

impl Drop for ControlLease {
    fn drop(&mut self) {
        let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
        table.unregister_control(self.id);
    }
}
