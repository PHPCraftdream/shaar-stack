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
use crate::network::session::observe::{ConnectionObserver, Histories, History};

/// Defensive cap on registered live sessions: the largest admission pool
/// (`Limits` accepts 1..=32), so a registered session never lacks a permit.
const MAX_LIVE_SESSIONS: usize = 32;

/// The most live data sessions that one client key holds on one Server, over every path, so
/// that one contact cannot take the whole session pool from the others. An [`Endpoint`]
/// that the application serves itself does not apply it.
///
/// [`Endpoint`]: crate::network::Endpoint
pub const MAX_SESSIONS_PER_KEY: usize = 8;

/// One registered session: its monotonic id, its peer key and a clone of the
/// connection handle used to close it on a `CloseLive` removal.
struct LiveSession {
    id: u64,
    key: PeerKey,
    /// `None` once a removal revoked the session. It is not live then, but it keeps its
    /// place until its lease drops, which is when its admission permit is free.
    handle: Option<Connection>,
    observer: Option<ConnectionObserver>,
    path: crate::path::StreamPath,
}

/// The live sessions of one allowlist table: monotonic ids, one close handle
/// per session and a per-key index for draining one contact's sessions.
#[derive(Default)]
pub(in crate::network) struct Registry {
    sessions: Vec<LiveSession>,
    by_key: BTreeMap<PeerKey, Vec<u64>>,
    next_id: u64,
    history: BTreeMap<PeerKey, History>,
    /// The histories that a session or a view holds, also of a key that is not allowed now.
    watched: Histories,
}

impl Registry {
    pub(in crate::network) fn history(&mut self, key: PeerKey) -> History {
        let history = self.watched(key);
        self.history.insert(key, history.clone());
        history
    }

    /// The history of `key` for a view that may come before the key is allowed; the view keeps it.
    pub(in crate::network) fn watched(&self, key: PeerKey) -> History {
        self.watched.history(key)
    }

    pub(in crate::network) fn forget(&mut self, key: &PeerKey) {
        self.history.remove(key);
    }

    /// Registers one live session of `key`; `None` at the defensive cap.
    /// The caller holds the table's write lock, so the registration is
    /// ordered with every live-table mutation.
    pub(in crate::network) fn insert(&mut self, key: PeerKey, handle: Connection) -> Option<u64> {
        self.insert_with(key, handle, None, crate::path::StreamPath::Native)
    }

    /// [`Self::insert`] for a data session: `None` also while `key` holds
    /// [`MAX_SESSIONS_PER_KEY`] entries. A closed or revoked session counts until its
    /// lease drops, because its admission permit is held until then.
    pub(in crate::network) fn insert_session_path(
        &mut self,
        key: PeerKey,
        handle: Connection,
        observer: ConnectionObserver,
        path: crate::path::StreamPath,
    ) -> Option<u64> {
        let held = self.by_key.get(&key).map_or(0, Vec::len);
        if held >= MAX_SESSIONS_PER_KEY {
            return None;
        }
        let history = self.history(key);
        let observer = observer.with_history(history);
        self.insert_with(key, handle, Some(observer), path)
    }

    fn insert_with(
        &mut self,
        key: PeerKey,
        handle: Connection,
        observer: Option<ConnectionObserver>,
        path: crate::path::StreamPath,
    ) -> Option<u64> {
        if self.sessions.len() >= MAX_LIVE_SESSIONS {
            return None;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.sessions.push(LiveSession {
            id,
            key,
            handle: Some(handle),
            observer,
            path,
        });
        self.by_key.entry(key).or_default().push(id);
        Some(id)
    }

    /// Unregisters `id`, idempotently: this frees its place, revoked or not, and
    /// dropping the handle clone never closes the session. Its key, if it was registered.
    pub(in crate::network) fn remove(&mut self, id: u64) -> Option<PeerKey> {
        let at = self
            .sessions
            .binary_search_by_key(&id, |live| live.id)
            .ok()?;
        let live = self.sessions.remove(at);
        if let Some(observer) = &live.observer
            && let Some(error) = live.handle.as_ref().and_then(Connection::close_reason)
        {
            observer.remember_close(&error);
        }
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
        Some(live.key)
    }

    /// Whether `key` has an entry, revoked ones included.
    pub(in crate::network) fn holds(&self, key: &PeerKey) -> bool {
        self.by_key.contains_key(key)
    }

    /// Returns open handles for `key` without changing registration or revocation state.
    pub(in crate::network) fn close_of(&self, key: &PeerKey) -> Vec<Connection> {
        let Some(ids) = self.by_key.get(key) else {
            return Vec::new();
        };
        let mut handles = Vec::with_capacity(ids.len());
        for id in ids {
            if let Ok(at) = self.sessions.binary_search_by_key(id, |live| live.id)
                && let Some(handle) = self.sessions[at].handle.as_ref()
                && handle.close_reason().is_none()
            {
                handles.push(handle.clone());
            }
        }
        handles
    }

    /// Revokes every session of `key` and returns the close handles, leaving the sessions
    /// of every other key live. The revoked entries stay until their leases drop.
    pub(in crate::network) fn take_of(&mut self, key: &PeerKey) -> Vec<Connection> {
        let Some(ids) = self.by_key.get(key) else {
            return Vec::new();
        };
        let mut handles = Vec::with_capacity(ids.len());
        for id in ids {
            if let Ok(at) = self.sessions.binary_search_by_key(id, |live| live.id)
                && let Some(handle) = self.sessions[at].handle.take()
            {
                if let Some(observer) = &self.sessions[at].observer
                    && let Some(error) = handle.close_reason()
                {
                    observer.remember_close(&error);
                }
                handles.push(handle);
            }
        }
        handles
    }

    /// Whether `id` is registered and not revoked.
    pub(in crate::network) fn contains(&self, id: u64) -> bool {
        self.sessions
            .binary_search_by_key(&id, |live| live.id)
            .is_ok_and(|at| self.sessions[at].handle.is_some())
    }

    /// Open observers for `key`, newest first.
    pub(in crate::network) fn observers_of(
        &self,
        key: &PeerKey,
    ) -> Vec<(crate::path::StreamPath, ConnectionObserver)> {
        self.sessions
            .iter()
            .rev()
            .filter_map(|live| {
                let handle = live.handle.as_ref()?;
                let observer = live.observer.as_ref()?;
                if live.key != *key {
                    return None;
                }
                if let Some(error) = handle.close_reason() {
                    observer.remember_close(&error);
                    return None;
                }
                Some((live.path, observer.clone()))
            })
            .collect()
    }

    /// Whether `key` has an entry whose connection is still open. An entry of a closed
    /// connection only waits for its lease to drop: a peer that has its answer may come
    /// back before that.
    pub(in crate::network) fn has_open(&self, key: &[u8; 32]) -> bool {
        self.sessions.iter().any(|live| {
            let open = |handle: &Connection| handle.close_reason().is_none();
            live.key.as_bytes() == key && live.handle.as_ref().is_some_and(open)
        })
    }

    /// The number of registered live sessions.
    #[cfg(test)]
    pub(in crate::network) fn len(&self) -> usize {
        self.sessions.iter().filter(|s| s.handle.is_some()).count()
    }

    /// The number of registered live sessions of `key`.
    #[cfg(test)]
    pub(in crate::network) fn of_key(&self, key: &PeerKey) -> usize {
        let live = |s: &&LiveSession| s.key == *key && s.handle.is_some();
        self.sessions.iter().filter(live).count()
    }
}

/// The registration of one admitted session in the live allowlist table. The
/// lease lives in the [`Session`](crate::network::Session) and unregisters
/// the session when it drops, idempotently; for a session that a removal
/// revoked this only frees its place.
pub(crate) struct SessionLease {
    table: Arc<RwLock<Table>>,
    id: u64,
    /// The session is one that this side dialed.
    dialed: bool,
}

impl SessionLease {
    /// The lease of the session `id` registered in `table`.
    pub(in crate::network) fn new(table: Arc<RwLock<Table>>, id: u64) -> Self {
        Self {
            table,
            id,
            dialed: false,
        }
    }

    /// The lease of the dialed session `id` registered in `table`.
    pub(in crate::network) fn dialed(table: Arc<RwLock<Table>>, id: u64) -> Self {
        Self {
            table,
            id,
            dialed: true,
        }
    }

    /// Whether a removal closed this session: only a removal revokes a
    /// session whose lease is still alive.
    pub(crate) fn is_revoked(&self) -> bool {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        if self.dialed {
            !table.is_dialed(self.id)
        } else {
            !table.is_registered(self.id)
        }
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
        if self.dialed {
            table.unregister_dialed(self.id);
        } else {
            table.unregister_session(self.id);
        }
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
