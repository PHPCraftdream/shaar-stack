use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
};

use iroh::endpoint::{Connection, IncomingAddr, VarInt};
use iroh_base::PublicKey;
use libp2p_identity::PeerId;

use crate::identity::PeerKey;
use crate::network::session::ACCESS_DENIED;
use crate::network::session::control::Rotations;
use crate::network::session::{ControlLease, Registry, SessionLease};
use crate::network::{ALPN, Accepted, CONTROL_ALPN, ControlPort, classify_control};

#[cfg(test)]
use super::preflight_oracle::signal_preflight_probe_for_tests;
use super::{
    Endpoint, HandshakeOutcome, NetworkError, Session, park_handshake, source_matches_custom,
};

/// The most keys one table holds.
const MAX_KEYS: usize = 256;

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
}

pub(in crate::network) struct Table {
    entries: Vec<Entry>,
    capacity: usize,
    pub(in crate::network) own: Option<PeerKey>,
    reserved: Option<PeerId>,
    pub(in crate::network) rotations: Rotations,
    /// Admitted live session ids (never reused) and control connections (one per contact).
    sessions: Registry,
    controls: Registry,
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
                capacity: MAX_KEYS,
                own: None,
                reserved: None,
                rotations: Rotations::default(),
                sessions: Registry::default(),
                controls: Registry::default(),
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
        let entries = sorted
            .into_iter()
            .map(|key| Entry {
                key,
                access: KeyAccess::Active,
            })
            .collect();
        Ok(Self {
            table: Arc::new(RwLock::new(Table {
                entries,
                capacity,
                own,
                reserved,
                rotations: Rotations::default(),
                sessions: Registry::default(),
                controls: Registry::default(),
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

    /// Owned snapshot of the [`KeyAccess::Active`] keys in ascending order,
    /// for the start-time carriers and channels built once from the list.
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
        let mut table = self
            .table
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard(&table, &key)?;
        match table.entries.binary_search_by(|entry| entry.key.cmp(&key)) {
            Ok(_) => Ok(()),
            Err(at) => {
                if table.entries.len() >= table.capacity {
                    return Err(AccessError::Full {
                        limit: table.capacity,
                    });
                }
                table.entries.insert(
                    at,
                    Entry {
                        key,
                        access: KeyAccess::Active,
                    },
                );
                Ok(())
            }
        }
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
            }
            table.rotations.remove(&key);
            if close_live {
                (table.sessions.take_of(&key), table.controls.take_of(&key))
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
                    table.entries[at].access = access;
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

pub(crate) fn native_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(_) => true,
        // Conservative denial only, never custom-transport authorization.
        IpAddr::V6(ip) => ip.octets()[..6] != [0xfd, 0x15, 0x07, 0x0a, 0x51, 0x0b],
    }
}

pub(crate) fn dial_address(address: SocketAddr) -> bool {
    let ip = address.ip().to_canonical();
    address.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
        && native_ip(ip)
}

impl Endpoint {
    /// Accepts one fully handshaken, allowlisted peer.
    ///
    /// Inbound handshakes are driven concurrently and bounded by their own cap
    /// (`pending_cap`, the configured session limit kept separate from the slot
    /// pool): a silent or unauthenticated Initial parks without a session slot,
    /// so it never delays or displaces another peer's admission and cannot
    /// exhaust the authenticated session pool. An attempt beyond the cap is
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
                completed = self.pending.next(), if !self.pending.is_empty() => {
                    // The arm is disabled while the set is empty, so `None` cannot occur.
                    let Some(outcome) = completed else { continue };
                    return self.finish_inbound(outcome);
                }
                incoming = self.inner.accept() => match incoming {
                    Some(incoming) => {
                        // A saturated pool refuses before any handshake work, as before;
                        // the check is read-only, so it takes and drops no permit and
                        // parked handshakes still hold none.
                        let Some(offer) = self.offer() else {
                            incoming.refuse();
                            return Err(NetworkError::Capacity);
                        };
                        #[cfg(test)]
                        signal_preflight_probe_for_tests(self.address);
                        if self.pending.len() >= self.pending_cap {
                            incoming.refuse();
                            continue;
                        }
                        self.pending.push(park_handshake(incoming, offer));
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
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::network::signaling::peer_id;

    fn identity(tag: u8) -> Identity {
        let mut seed = [tag; 32];
        seed[..4].copy_from_slice(b"l3aT");
        seed[4] = tag;
        Identity::from_seed(seed)
    }

    fn key(tag: u8) -> PeerKey {
        PeerKey::of(&identity(tag))
    }

    #[test]
    fn new_and_default_start_lists_snapshot_in_order_and_clones_share_one_table() {
        let (a, b, c) = (key(1), key(2), key(3));
        let list = Allowlist::new(&[c, a, b, c]).expect("in-limit list builds");
        let mut expected = vec![c, a, b];
        expected.sort_unstable();
        assert_eq!(list.keys().collect::<Vec<_>>(), expected);
        assert!(list.contains(&a) && list.contains(&b) && list.contains(&c));
        assert!(!list.contains(&key(4)));
        let empty = Allowlist::default();
        assert_eq!(empty.keys().count(), 0);
        assert!(!empty.contains(&a));
        let clone = list.clone();
        clone
            .remove(b, false)
            .expect("removing a listed key succeeds");
        assert!(!list.contains(&b), "a clone is the same live table");
        assert!(list.contains(&a));
        assert_eq!(format!("{list:?}"), "Allowlist(..)");
        assert!(
            !format!("{list:?}").contains(&a.to_string()),
            "Debug reveals no key"
        );
    }

    #[test]
    fn allow_is_idempotent_and_never_reopens_a_refused_key() {
        let (a, b) = (key(1), key(2));
        let table = Allowlist::new(&[a]).expect("list builds");
        assert_eq!(table.allow(a), Ok(()), "a present key is idempotent");
        assert_eq!(table.allow(b), Ok(()));
        assert!(table.contains(&b));
        assert_eq!(
            table.set_access(b, KeyAccess::Refused),
            Ok(()),
            "a present key changes access"
        );
        assert!(!table.contains(&b), "a refused key is not contained");
        assert!(!table.keys().any(|listed| listed == b));
        assert_eq!(table.allow(b), Ok(()), "allow on a present key succeeds");
        assert!(!table.contains(&b), "allow does not reopen a refused key");
        assert_eq!(table.set_access(b, KeyAccess::Active), Ok(()));
        assert!(table.contains(&b), "explicit set_access reopens it");
        assert_eq!(table.keys().filter(|listed| *listed == b).count(), 1);
    }

    #[test]
    fn remove_is_idempotent_and_capacity_refuses_a_new_key() {
        let (a, b, c) = (key(1), key(2), key(3));
        let table = Allowlist::live(&[a, b], 2, key(9), None).expect("limit-2 table builds");
        assert_eq!(table.allow(c), Err(AccessError::Full { limit: 2 }));
        assert_eq!(
            table.keys().count(),
            2,
            "the refused add keeps the list at its limit"
        );
        assert!(!table.contains(&c));
        assert_eq!(
            table.remove(a, false),
            Ok(()),
            "a removal of a listed key succeeds"
        );
        assert_eq!(
            table.remove(a, true),
            Ok(()),
            "a repeated removal is idempotent"
        );
        assert!(!table.contains(&a));
        assert_eq!(table.allow(c), Ok(()), "a removed entry frees its slot");
        assert_eq!(table.keys().count(), 2);
        assert_eq!(
            Allowlist::live(&[a, b, c], 2, key(9), None).unwrap_err(),
            NetworkError::AllowlistTooLarge,
            "a start list over capacity is refused"
        );
    }

    #[test]
    fn set_access_on_an_absent_key_is_typed() {
        let table = Allowlist::new(&[key(1)]).expect("list builds");
        assert_eq!(
            table.set_access(key(2), KeyAccess::Active),
            Err(AccessError::Absent)
        );
        assert_eq!(
            table.set_access(key(2), KeyAccess::Refused),
            Err(AccessError::Absent)
        );
    }

    #[test]
    fn own_and_reserved_keys_are_refused_mutations() {
        let own = key(1);
        let relay = key(2);
        let relay_peer = peer_id(&relay.to_iroh()).expect("an ed25519 key derives a peer id");
        let table =
            Allowlist::live(&[key(3)], 4, own, Some(relay_peer)).expect("live table builds");
        assert_eq!(table.allow(own), Err(AccessError::OwnKey));
        assert_eq!(
            table.set_access(own, KeyAccess::Refused),
            Err(AccessError::OwnKey)
        );
        assert_eq!(table.allow(relay), Err(AccessError::Reserved));
        assert_eq!(
            table.set_access(relay, KeyAccess::Active),
            Err(AccessError::Reserved)
        );
        assert_eq!(table.remove(own, false), Err(AccessError::OwnKey));
        assert_eq!(table.remove(relay, true), Err(AccessError::Reserved));
        assert!(!table.contains(&own) && !table.contains(&relay));
        let direct = Allowlist::live(&[], 4, own, None).expect("direct table builds");
        assert_eq!(direct.allow(relay), Ok(()), "a direct Server pins no relay");
        assert!(direct.contains(&relay));
        assert_eq!(direct.allow(own), Err(AccessError::OwnKey));
    }
}
