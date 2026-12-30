//! The live allowlist table and its mutations: the ONE sorted table of
//! allowed keys every admission path reads, plus the shared refusal
//! observer of #963.2. The Endpoint accept side lives in [`super::accept`].

use std::{
    fmt,
    sync::{Arc, RwLock, atomic::Ordering},
};

use iroh::endpoint::{Connection, VarInt};
use libp2p_identity::PeerId;
use tokio::sync::watch;

use crate::identity::PeerKey;
use crate::network::NetworkError;
use crate::network::session::ACCESS_DENIED;
use crate::network::session::control::Rotations;
use crate::network::session::{ControlLease, Registry, SessionLease, observe::ConnectionObserver};

use super::{
    AccessError, Entry, KeyAccess, KeyLookup, MAX_KEYS, REMOVALS, Refusal, RefusalLog,
    RefusalReceiver, Table, guard,
};

/// The allowed keys of one endpoint or Server: sorted entries `{ key, state }`
/// in ONE live table. At most 256 input entries (duplicates included), with a
/// construction-time capacity. Lookup is one binary search with no allocation;
/// every clone shares this table.
// One shared live table per allowlist: clones share this `Arc`. Checks take
// the lock for one binary search and never hold it across `.await` (a
// per-handshake read), writes are rare operator actions, and L3b needs a
// removal and its session registration to be atomic under this same lock.
#[derive(Clone)]
pub struct Allowlist {
    pub(in crate::network) table: Arc<RwLock<Table>>,
}

/// A weak way to the live sessions of the table, for the views of its contacts.
#[derive(Clone, Debug)]
pub(crate) struct AllowlistObserver {
    table: std::sync::Weak<RwLock<Table>>,
}

impl AllowlistObserver {
    /// The last close reason of `key`, kept while anybody holds it; an allowed key keeps its own.
    pub(crate) fn close_history(&self, key: PeerKey) -> crate::network::History {
        let Some(table) = self.table.upgrade() else {
            return Default::default();
        };
        let mut table = table
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if table.access_of(&key).is_some() {
            table.sessions.history(key)
        } else {
            table.sessions.watched(key)
        }
    }

    /// The view of `key`: it waits while the key has no open session and ends with the table or
    /// once `ended` says so.
    pub(crate) fn watch_connection(
        &self,
        key: PeerKey,
        ended: impl Fn() -> bool + Send + Sync + 'static,
    ) -> ConnectionObserver {
        let history = self.close_history(key);
        let table = self.table.clone();
        ConnectionObserver::dynamic(move || {
            let table = table.upgrade().filter(|_| !ended())?;
            let table = table
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let observers = table.sessions.observers_of(&key);
            let native = observers
                .iter()
                .find(|(path, _)| *path == crate::path::StreamPath::Native);
            let selected = native.or(observers.first()).map(|(path, _)| *path);
            Some((selected, observers))
        })
        .with_history(history)
    }
}

impl fmt::Debug for Allowlist {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Allowlist(..)")
    }
}

impl Default for Allowlist {
    fn default() -> Self {
        Self {
            table: Arc::new(RwLock::new(Table {
                entries: Vec::new(),
                next_rank: 0,
                capacity: MAX_KEYS,
                removed: Vec::new(),
                own: None,
                reserved: None,
                rotations: Rotations::default(),
                sessions: Registry::default(),
                controls: Registry::default(),
                dialed: Registry::default(),
                generation: watch::Sender::new(0),
                observer: None,
            })),
        }
    }
}

impl Allowlist {
    pub(crate) fn observer_view(&self) -> AllowlistObserver {
        AllowlistObserver {
            table: Arc::downgrade(&self.table),
        }
    }

    /// Sorted distinct keys from at most 256 input entries, duplicates
    /// included. Construction costs O(n log n); each lookup costs O(log n).
    /// Clones share this one live table.
    pub fn new(keys: &[PeerKey]) -> Result<Self, NetworkError> {
        Self::bounded(keys, MAX_KEYS, None, None)
    }

    /// The live table of one Server: at most `capacity` entries, with the
    /// Server's `own` key and the pinned relay's peer identity `reserved`
    /// refused by later mutations. Construction costs O(n log n).
    pub(crate) fn live(
        keys: &[PeerKey],
        capacity: usize,
        own: PeerKey,
        reserved: Option<PeerId>,
    ) -> Result<Self, NetworkError> {
        Self::bounded(keys, capacity, Some(own), reserved)
    }

    fn bounded(
        keys: &[PeerKey],
        capacity: usize,
        own: Option<PeerKey>,
        reserved: Option<PeerId>,
    ) -> Result<Self, NetworkError> {
        if keys.len() > capacity || capacity > MAX_KEYS {
            return Err(NetworkError::AllowlistTooLarge);
        }
        let mut sorted = keys.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let entries: Vec<Entry> = (0..)
            .zip(sorted)
            .map(|(rank, key)| Entry {
                key,
                access: KeyAccess::Active,
                paused: false,
                rank,
            })
            .collect();
        Ok(Self {
            table: Arc::new(RwLock::new(Table {
                next_rank: entries.len() as u64,
                entries,
                capacity,
                removed: Vec::new(),
                own,
                reserved,
                rotations: Rotations::default(),
                sessions: Registry::default(),
                controls: Registry::default(),
                dialed: Registry::default(),
                generation: watch::Sender::new(0),
                observer: None,
            })),
        })
    }

    /// Whether `key` is paused: present, and refused until the resume.
    pub(crate) fn is_paused(&self, key: PeerKey) -> bool {
        self.table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_paused(&key)
    }

    /// Pauses a present key; its access, place and rotation stay.
    pub(crate) fn pause(&self, key: PeerKey) -> Result<(), AccessError> {
        self.set_paused(key, true)
    }

    /// Ends the pause of a present key.
    pub(crate) fn resume(&self, key: PeerKey) -> Result<(), AccessError> {
        self.set_paused(key, false)
    }

    fn set_paused(&self, key: PeerKey, paused: bool) -> Result<(), AccessError> {
        let mut table = self
            .table
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = table
            .entries
            .binary_search_by(|entry| entry.key.cmp(&key))
            .map_err(|_| AccessError::Absent)?;
        if std::mem::replace(&mut table.entries[at].paused, paused) != paused {
            table.changed();
        }
        Ok(())
    }

    /// Whether `key` is in state [`KeyAccess::Active`]: one binary search
    /// under the short read lock, no allocation.
    pub(crate) fn contains(&self, key: &PeerKey) -> bool {
        let table = self
            .table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        table.access_of(key) == Some(KeyAccess::Active)
    }

    /// [`Self::contains`] for a key held as bytes: no point decompression.
    pub(crate) fn contains_bytes(&self, key: &[u8; 32]) -> bool {
        let table = self
            .table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = table
            .entries
            .binary_search_by(|entry| entry.key.as_bytes().cmp(key));
        at.is_ok_and(|at| table.entries[at].access == KeyAccess::Active)
    }

    /// Whether a link of the key held as bytes to the node of this Server may stay: the key is
    /// Active, or a session that outlived its removal can still run over that link.
    pub(crate) fn keeps_link(&self, key: &[u8; 32]) -> bool {
        self.contains_bytes(key) || {
            let table = self
                .table
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            table.sessions.has_open(key) || table.dialed.has_open(key)
        }
    }

    /// Whether the key held as bytes is present and [`KeyAccess::Refused`].
    pub(crate) fn refuses(&self, key: &[u8; 32]) -> bool {
        let table = self
            .table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let at = table
            .entries
            .binary_search_by(|entry| entry.key.as_bytes().cmp(key));
        at.is_ok_and(|at| table.entries[at].access == KeyAccess::Refused)
    }

    /// The ONE admission lookup (#963.2): a single binary search that tells
    /// [`KeyLookup::Active`], an explicit [`KeyAccess::Refused`] and an
    /// absent key apart, so the accept side can close first and still know
    /// which denial it observed.
    pub(crate) fn lookup(&self, key: &PeerKey) -> KeyLookup {
        let table = self
            .table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match table.entries.binary_search_by(|entry| entry.key.cmp(key)) {
            Ok(at) if table.entries[at].paused => KeyLookup::Paused,
            Ok(at) => match table.entries[at].access {
                KeyAccess::Active => KeyLookup::Active,
                KeyAccess::Refused => KeyLookup::Refused,
            },
            Err(_) => KeyLookup::Absent,
        }
    }

    /// Installs the shared refusal observer of #963.2 and hands back its
    /// receiver. Idempotent: a repeated call returns a receiver over the
    /// same log, never a second one. Works while `Paused`.
    pub(crate) fn install_refusal_observer(&self) -> RefusalReceiver {
        let mut table = self
            .table
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let log = table
            .observer
            .get_or_insert_with(|| Arc::new(RefusalLog::new()));
        RefusalReceiver {
            log: Arc::clone(log),
        }
    }

    /// Observation follows the denial close request; the extra work for absent keys may affect timing.
    pub(crate) fn record_unlisted(&self, key: PeerKey) {
        let log = self
            .table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .observer
            .clone();
        if let Some(log) = log {
            log.record(key);
        }
    }

    /// Owned snapshot of the [`KeyAccess::Active`] keys in ascending order,
    /// for the start-time identity checks and Ping replies of every listed key.
    pub(crate) fn keys(&self) -> std::vec::IntoIter<PeerKey> {
        let table = self
            .table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active: Vec<PeerKey> = table
            .entries
            .iter()
            .filter(|entry| entry.access == KeyAccess::Active)
            .map(|entry| entry.key)
            .collect();
        active.into_iter()
    }

    /// Crate-private live mutation: inserts `key` as Active. A key already
    /// present (Active or Refused) succeeds without changing its state, so a
    /// refused key reopens only by an explicit `set_access`. The Server's own
    /// key and the pinned relay peer are refused; a full table is
    /// [`AccessError::Full`] with the limit.
    pub(crate) fn allow(&self, key: PeerKey) -> Result<(), AccessError> {
        self.insert(key, None).map(|_| ())
    }

    /// The number of the latest removal of any table, to read before the facts that
    /// [`Self::allow_unless_removed`] acts on.
    pub(crate) fn removal_mark() -> u64 {
        REMOVALS.load(Ordering::SeqCst)
    }

    /// [`Self::allow`] for a step that acts on facts read at `since`: a key that
    /// [`Self::remove`] took out after that, and no `allow` brought back, stays out, and is
    /// `false`.
    pub(crate) fn allow_unless_removed(
        &self,
        key: PeerKey,
        since: u64,
    ) -> Result<bool, AccessError> {
        self.insert(key, Some(since))
    }

    fn insert(&self, key: PeerKey, since: Option<u64>) -> Result<bool, AccessError> {
        let mut table = self
            .table
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard(&table, &key)?;
        let removed_since = |at: u64| {
            let mut removed = table.removed.iter();
            removed.any(|&(number, gone)| gone == key && number > at)
        };
        if since.is_some_and(removed_since) {
            return Ok(false);
        }
        if let Err(at) = table.entries.binary_search_by(|entry| entry.key.cmp(&key)) {
            if table.entries.len() >= table.capacity {
                return Err(AccessError::Full {
                    limit: table.capacity,
                });
            }
            let rank = table.next_rank;
            table.next_rank += 1;
            let access = KeyAccess::Active;
            table.entries.insert(
                at,
                Entry {
                    key,
                    access,
                    paused: false,
                    rank,
                },
            );
            table.changed();
        }
        table.removed.retain(|&(_, removed)| removed != key);
        Ok(true)
    }

    /// Closes registered inbound sessions only, leaving admission and their leases unchanged.
    /// Returns false if no close handles remain for this key.
    pub(crate) fn close_sessions(&self, key: PeerKey, reason: &[u8]) -> bool {
        let handles = {
            let table = self
                .table
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            table.sessions.close_of(&key)
        };
        if handles.is_empty() {
            return false;
        }
        for handle in handles {
            handle.close(VarInt::from_u32(0), reason);
        }
        true
    }

    /// Crate-private live mutation: removes `key` (Active or Refused) and its rotation state,
    /// idempotent when absent.
    /// With `close_live` it drains every live session and control connection of `key` in the SAME
    /// write lock and closes them with the access-denied code and an empty reason AFTER the lock
    /// is released, so a removed contact observes what an unknown key observes; without it they
    /// stay registered, so a later call can still close them. Own and reserved keys are refused.
    pub(crate) fn remove(&self, key: PeerKey, close_live: bool) -> Result<(), AccessError> {
        let (drained, controls) = {
            let mut table = self
                .table
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard(&table, &key)?;
            if let Ok(at) = table.entries.binary_search_by(|entry| entry.key.cmp(&key)) {
                table.entries.remove(at);
                table.changed();
            }
            table.sessions.forget(&key);
            table.rotations.remove(&key);
            table.removed.retain(|&(_, removed)| removed != key);
            if table.removed.len() >= table.capacity.max(1) {
                table.removed.remove(0);
            }
            let number = REMOVALS.fetch_add(1, Ordering::SeqCst) + 1;
            table.removed.push((number, key));
            if close_live {
                let mut live = table.sessions.take_of(&key);
                live.extend(table.dialed.take_of(&key));
                (live, table.controls.take_of(&key))
            } else {
                (Vec::new(), Vec::new())
            }
        };
        for handle in drained.into_iter().chain(controls) {
            handle.close(VarInt::from_u32(ACCESS_DENIED), b"");
        }
        Ok(())
    }

    /// Crate-private live mutation: sets the access state of a present key (absent is
    /// [`AccessError::Absent`]; own and reserved refused as in [`Self::allow`]).
    /// A change to [`KeyAccess::Refused`] closes the key's control connection;
    /// [`KeyAccess::Active`] leaves it open.
    pub(crate) fn set_access(&self, key: PeerKey, access: KeyAccess) -> Result<(), AccessError> {
        let closed = {
            let mut table = self
                .table
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard(&table, &key)?;
            match table.entries.binary_search_by(|entry| entry.key.cmp(&key)) {
                Ok(at) => {
                    if table.entries[at].access != access {
                        table.entries[at].access = access;
                        table.changed();
                    }
                    if access == KeyAccess::Refused {
                        table.controls.take_of(&key)
                    } else {
                        Vec::new()
                    }
                }
                Err(_) => return Err(AccessError::Absent),
            }
        };
        for handle in closed {
            handle.close(VarInt::from_u32(ACCESS_DENIED), b"");
        }
        Ok(())
    }

    /// Test-only registration helper for an accepted Native connection.
    #[cfg(test)]
    pub(crate) fn register(
        &self,
        key: PeerKey,
        handle: Connection,
    ) -> Result<SessionLease, Refusal> {
        let observer = ConnectionObserver::attach(&handle);
        self.register_observed(key, handle, observer, crate::path::StreamPath::Native)
    }

    /// Registers one admitted live session of `key` under the SAME write lock
    /// that orders live-table mutations: succeeds only while `key` is
    /// [`KeyAccess::Active`] in the table at that moment, so a registration
    /// and a removal are decided by whoever takes the lock second. Ids are
    /// never reused and the registry is bounded by the admission permits
    /// (defensive cap 32); one key holds at most `MAX_SESSIONS_PER_KEY` of them.
    pub(crate) fn register_observed(
        &self,
        key: PeerKey,
        handle: Connection,
        observer: ConnectionObserver,
        path: crate::path::StreamPath,
    ) -> Result<SessionLease, Refusal> {
        let mut table = self
            .table
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A moved contact keeps its control channel and gets no new data session.
        if table.access_of(&key) != Some(KeyAccess::Active)
            || table.is_paused(&key)
            || table.rotations.is_moved(&key)
        {
            return Err(Refusal::Inactive);
        }
        let id = table
            .sessions
            .insert_session_path(key, handle, observer, path)
            .ok_or(Refusal::Full)?;
        Ok(SessionLease::new(Arc::clone(&self.table), id))
    }

    /// Registers one session that this side dialed to `key`, only while `key` is Active, so that
    /// a `CloseLive` removal closes it too. It counts toward no limit of the key.
    pub(crate) fn register_dialed(
        &self,
        key: PeerKey,
        handle: Connection,
    ) -> Result<SessionLease, Refusal> {
        let mut table = self
            .table
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if table.access_of(&key) != Some(KeyAccess::Active) {
            return Err(Refusal::Inactive);
        }
        let id = table.dialed.insert(key, handle).ok_or(Refusal::Full)?;
        Ok(SessionLease::dialed(Arc::clone(&self.table), id))
    }

    /// Registers one control connection of `key`: only while `key` is Active and holds none yet.
    pub(crate) fn register_control(
        &self,
        key: PeerKey,
        handle: Connection,
    ) -> Result<ControlLease, Refusal> {
        let mut table = self
            .table
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if table.access_of(&key) != Some(KeyAccess::Active) || table.is_paused(&key) {
            return Err(Refusal::Inactive);
        }
        if table.controls.has_open(key.as_bytes()) {
            return Err(Refusal::Full);
        }
        let id = table.controls.insert(key, handle).ok_or(Refusal::Full)?;
        Ok(ControlLease::new(Arc::clone(&self.table), id))
    }

    /// Test-only: the number of live sessions registered in this table.
    #[cfg(test)]
    pub(crate) fn live_session_count(&self) -> usize {
        let table = self
            .table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        table.sessions.len()
    }

    /// Test-only: the number of live control connections registered in this table.
    #[cfg(test)]
    pub(crate) fn live_control_count(&self) -> usize {
        let table = self
            .table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        table.controls.len()
    }

    /// Test-only: the number of live sessions registered for `key`.
    #[cfg(test)]
    pub(crate) fn live_sessions_of(&self, key: &PeerKey) -> usize {
        let table = self
            .table
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        table.sessions.of_key(key)
    }
}
