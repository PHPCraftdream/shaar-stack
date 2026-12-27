use std::{
    fmt,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use iroh::endpoint::{Connection, IncomingAddr, VarInt};
use iroh_base::PublicKey;
use libp2p_identity::PeerId;
use tokio::sync::watch;

use crate::identity::PeerKey;
use crate::network::session::ACCESS_DENIED;
use crate::network::session::control::Rotations;
use crate::network::session::{ControlLease, Registry, SessionLease};
use crate::network::{ALPN, Accepted, CONTROL_ALPN, ControlPort, classify_control};

#[cfg(test)]
use super::preflight_oracle::signal_preflight_probe_for_tests;
use super::{Endpoint, HandshakeOutcome, NetworkError, Session, source_matches_custom};

pub(super) mod pending;
mod places;
use pending::Verdict;
pub(crate) use places::FALLBACK_PLACES;

/// The most keys one table holds.
const MAX_KEYS: usize = 256;

/// Numbers the removals of every table of the process, so that a step that read its facts
/// earlier can tell whether a key was removed since.
static REMOVALS: AtomicU64 = AtomicU64::new(0);

/// The access state of one key in a live allowlist table.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAccess {
    /// The key may authenticate and open a session.
    Active,
    /// The key is present in the table but refused like an unknown key.
    Refused,
}

/// Why a live allowlist mutation was refused; names no key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccessError {
    /// The table already holds its construction-time limit of entries.
    Full { limit: usize },
    /// The Server's own identity key is never a client.
    OwnKey,
    /// The pinned relay's peer identity of a composed Server is reserved.
    Reserved,
    /// `set_access` named a key the table does not hold.
    Absent,
}

/// Why a session could not be registered in the live allowlist table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The key is absent or [`KeyAccess::Refused`] at registration.
    Inactive,
    /// The key's live-session cap or the table's defensive cap is reached.
    Full,
}

#[derive(Clone, Copy)]
struct Entry {
    key: PeerKey,
    access: KeyAccess,
    /// Place order: start keys in key order, then run-time additions.
    rank: u64,
}

pub(in crate::network) struct Table {
    entries: Vec<Entry>,
    /// The rank of the next added entry.
    next_rank: u64,
    capacity: usize,
    /// The latest removals that no `allow` undid, numbered by [`REMOVALS`], oldest first
    /// and at most `capacity`.
    removed: Vec<(u64, PeerKey)>,
    pub(in crate::network) own: Option<PeerKey>,
    reserved: Option<PeerId>,
    pub(in crate::network) rotations: Rotations,
    /// Admitted live session ids (never reused) and control connections (one per contact).
    sessions: Registry,
    controls: Registry,
    /// The sessions that this side dialed, which a `CloseLive` removal closes with the rest.
    dialed: Registry,
    /// Rises once per effective change of the keys, their access or their moves.
    generation: watch::Sender<u64>,
}

impl Table {
    /// Unregisters one session id, idempotently; for an id that a removal
    /// revoked this frees its place.
    pub(in crate::network) fn unregister_session(&mut self, id: u64) {
        self.sessions.remove(id);
    }

    /// Unregisters one control-connection id, idempotently.
    pub(in crate::network) fn unregister_control(&mut self, id: u64) {
        self.controls.remove(id);
    }

    /// Whether the live session `id` is still registered.
    pub(in crate::network) fn is_registered(&self, id: u64) -> bool {
        self.sessions.contains(id)
    }

    /// Unregisters one dialed session id, idempotently.
    pub(in crate::network) fn unregister_dialed(&mut self, id: u64) {
        self.dialed.remove(id);
    }

    /// Whether the dialed session `id` is still registered.
    pub(in crate::network) fn is_dialed(&self, id: u64) -> bool {
        self.dialed.contains(id)
    }

    /// Raises the generation; called under the write lock for each effective change.
    pub(in crate::network) fn changed(&self) {
        self.generation
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// The access state of `key`; `None` when the table does not hold it.
    pub(in crate::network) fn access_of(&self, key: &PeerKey) -> Option<KeyAccess> {
        let at = self.entries.binary_search_by(|entry| entry.key.cmp(key));
        at.ok().map(|at| self.entries[at].access)
    }
}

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
            })),
        }
    }
}

impl Allowlist {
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
            })),
        })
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
            table.entries.insert(at, Entry { key, access, rank });
            table.changed();
        }
        table.removed.retain(|&(_, removed)| removed != key);
        Ok(true)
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

    /// Registers one admitted live session of `key` under the SAME write lock
    /// that orders live-table mutations: succeeds only while `key` is
    /// [`KeyAccess::Active`] in the table at that moment, so a registration
    /// and a removal are decided by whoever takes the lock second. Ids are
    /// never reused and the registry is bounded by the admission permits
    /// (defensive cap 32); one key holds at most `MAX_SESSIONS_PER_KEY` of them.
    pub(crate) fn register(
        &self,
        key: PeerKey,
        handle: Connection,
    ) -> Result<SessionLease, Refusal> {
        let mut table = self
            .table
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A moved contact keeps its control channel and gets no new data session.
        if table.access_of(&key) != Some(KeyAccess::Active) || table.rotations.is_moved(&key) {
            return Err(Refusal::Inactive);
        }
        let id = table
            .sessions
            .insert_session(key, handle)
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
        if table.access_of(&key) != Some(KeyAccess::Active) {
            return Err(Refusal::Inactive);
        }
        if table.controls.has_open(&key) {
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

/// Refuses the Server's own key and the pinned relay peer identity in
/// mutations, the same identity rule as the composed start-up preflight.
fn guard(table: &Table, key: &PeerKey) -> Result<(), AccessError> {
    if table.own == Some(*key) {
        return Err(AccessError::OwnKey);
    }
    if let Some(reserved) = table.reserved
        && crate::network::signaling::peer_id(&key.to_iroh()).is_ok_and(|peer| peer == reserved)
    {
        return Err(AccessError::Reserved);
    }
    Ok(())
}

/// Cap shared by pending outbound handshakes, accepted handshakes and live handles.
/// Closed handles retain their slot until dropped; protocol drain has a separate cap.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub(crate) sessions: usize,
}

impl Limits {
    pub fn new(sessions: usize) -> Result<Self, NetworkError> {
        if !(1..=32).contains(&sessions) {
            return Err(NetworkError::InvalidLimits);
        }
        Ok(Self { sessions })
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self { sessions: 32 }
    }
}

pub(crate) use crate::config::address_scope::{
    is_dialable as dial_address, is_native_ip as native_ip,
};

impl Endpoint {
    /// Accepts one fully handshaken, allowlisted peer.
    ///
    /// Inbound handshakes are driven concurrently and bounded by their own cap
    /// (`pending_cap`, the session limit but at least 8, kept separate from the slot
    /// pool): a silent or unauthenticated Initial parks without a session slot,
    /// so it never delays or displaces another peer's admission and cannot
    /// exhaust the authenticated session pool. From half of the cap upward an
    /// unproven IP source gets a QUIC Retry instead of a place, and one proven
    /// IP source holds a few places at most. An attempt beyond the cap is
    /// refused immediately, and so is one that arrives while the session pool is
    /// saturated ([`NetworkError::Capacity`], before any handshake work); a peer
    /// that authenticates after the pool filled up meanwhile is closed with the
    /// same error. Initials that arrive while no accept poll is pending
    /// queue inside the transport under its own limits.
    /// Parked handshakes progress only while this future is polled; the
    /// endpoint retains them across calls, and `pending + live` stays within
    /// the transport's `connection_limit` headroom.
    ///
    /// cancel-safe: YES — dropping or losing the select race on this future
    /// parks the polled attempt in the pending set (or leaves it queued in the
    /// transport), and a later call completes the same handshake; an attempt is
    /// always either parked or refused, never silently consumed. Each failed
    /// handshake is returned as its own error as soon as it completes
    /// ([`NetworkError::Deadline`] for the 10 s handshake deadline) while the
    /// other parked handshakes stay in place; after [`Self::close`] the call
    /// answers [`NetworkError::Closed`].
    pub async fn accept(&mut self) -> Result<Session, NetworkError> {
        self.accept_any().await?.into_data_or_refuse()
    }

    /// The raw accept behind [`Self::accept`]: data sessions and control connections, typed;
    /// same loop and cancel-safety as [`Self::accept`].
    pub(crate) async fn accept_any(&mut self) -> Result<Accepted, NetworkError> {
        loop {
            if self.inner.is_closed() {
                return Err(NetworkError::Closed);
            }
            tokio::select! {
                biased;
                completed = self.pending.next(), if !self.pending.none_running() => {
                    // The arm is disabled while the set is empty, so `None` cannot occur.
                    let Some(outcome) = completed else { continue };
                    // Task 959 diagnostics: this handshake completed; the
                    // pending set is NOT read here (`len` mutates via reap).
                    #[cfg(test)]
                    super::preflight_oracle::note_completed_for_tests(
                        self.address,
                        outcome.connection.is_ok(),
                    );
                    return self.finish_inbound(outcome);
                }
                incoming = self.inner.accept() => match incoming {
                    Some(incoming) => {
                        let Some(incoming) = self.pending.fresh(incoming) else {
                            continue;
                        };
                        // Task 959 diagnostics: one attempt reached the loop.
                        #[cfg(test)]
                        super::preflight_oracle::note_incoming_for_tests(self.address);
                        // A saturated pool refuses before any handshake work, as before;
                        // the check is read-only, so it takes and drops no permit and
                        // parked handshakes still hold none.
                        let Some(offer) = self.offer() else {
                            #[cfg(test)]
                            super::preflight_oracle::note_no_offer_for_tests(self.address);
                            self.pending.refuse(incoming);
                            return Err(NetworkError::Capacity);
                        };
                        #[cfg(test)]
                        signal_preflight_probe_for_tests(self.address);
                        match self.pending.verdict(self.pending_cap, &incoming) {
                            Verdict::Park => {
                                #[cfg(test)]
                                super::preflight_oracle::note_park_for_tests(self.address);
                                self.pending.park(incoming, offer)
                            }
                            // A Retry is refused only for a source that one has proven.
                            Verdict::Retry => {
                                #[cfg(test)]
                                super::preflight_oracle::note_retry_for_tests(self.address);
                                self.pending.retry(incoming)
                            }
                            Verdict::Refuse => {
                                #[cfg(test)]
                                super::preflight_oracle::note_refuse_for_tests(self.address);
                                self.pending.refuse(incoming)
                            }
                        }
                    }
                    None => return Err(NetworkError::Closed),
                },
            }
        }
    }

    /// Authenticates one completed handshake, routing by ALPN: control through the control channel, data through the session path.
    fn finish_inbound(&self, outcome: HandshakeOutcome) -> Result<Accepted, NetworkError> {
        let connection = outcome.connection?;
        let peer = PeerKey::from_iroh(connection.remote_id());
        if !self.allowlist.contains(&peer) {
            // Probe: the incoming Ip port only; no raw source, no keys.
            #[cfg(feature = "peer-probe")]
            if let IncomingAddr::Ip(address) = outcome.source {
                crate::network::refusal_probe::record(
                    peer,
                    self.id(),
                    format_args!("allowlist close: incoming port={}", address.port()),
                );
            }
            connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
            return Err(NetworkError::AccessDenied);
        }
        if !self.source_matches(&outcome.source, &connection.remote_id()) {
            connection.close(VarInt::from_u32(2), b"");
            return Err(NetworkError::PeerMismatch);
        }
        if connection.alpn() == CONTROL_ALPN {
            return classify_control(
                connection,
                peer,
                self.id(),
                &self.allowlist,
                self.control.as_ref().map(ControlPort::context),
            )
            .map(Accepted::Control);
        }
        if connection.alpn() != ALPN {
            connection.close(VarInt::from_u32(2), b"");
            return Err(NetworkError::Protocol);
        }
        let admission = match self.admit() {
            Ok(admission) => admission,
            Err(error) => {
                connection.close(VarInt::from_u32(2), b"");
                return Err(error);
            }
        };
        Self::session(self.origin(), connection, admission).map(Accepted::Data)
    }

    fn source_matches(&self, source: &IncomingAddr, peer: &PublicKey) -> bool {
        source_matches_custom(self.custom.as_ref(), source, peer)
    }
}

#[cfg(test)]
mod tests;
