use std::sync::{Arc, atomic::AtomicU64};

use libp2p_identity::PeerId;
use tokio::sync::watch;

use crate::identity::PeerKey;
use crate::network::NetworkError;
use crate::network::session::Registry;
use crate::network::session::control::Rotations;

mod accept;
mod access;
mod observer;
pub(super) mod pending;
mod places;
pub use access::Allowlist;
pub(crate) use access::AllowlistObserver;
use observer::RefusalLog;
pub use observer::{RefusalReceiver, UnlistedRefusal};
pub(super) use pending::Verdict;
pub(crate) use places::{FALLBACK_PLACES, KeyPause};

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

/// The result of the ONE admission table lookup per authenticated handshake:
/// the tri-state the refusal observer needs to tell an explicit refusal from
/// an unknown key (#963.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyLookup {
    /// The key is [`KeyAccess::Active`].
    Active,
    /// The key is present but [`KeyAccess::Refused`]: close as unknown, record nothing.
    Refused,
    /// The key is present but temporarily paused: refuse admission without changing access.
    Paused,
    /// The table does not hold the key: close as unknown, and on the data
    /// path the call site may hand it to the refusal observer.
    Absent,
}

#[derive(Clone, Copy)]
struct Entry {
    key: PeerKey,
    access: KeyAccess,
    /// Transient live admission pause; independent of access and rotation state.
    paused: bool,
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
    /// Rises once per effective change of the keys, their access or their moves, and when the
    /// last session of a key that is not allowed ends.
    generation: watch::Sender<u64>,
    /// The optional shared refusal observer (#963.2): installed once, read
    /// through [`observer::RefusalReceiver`].
    observer: Option<Arc<RefusalLog>>,
}

impl Table {
    /// Unregisters one session id, idempotently; for an id that a removal
    /// revoked this frees its place.
    pub(in crate::network) fn unregister_session(&mut self, id: u64) {
        if let Some(key) = self.sessions.remove(id) {
            self.session_ended(&key);
        }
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
        if let Some(key) = self.dialed.remove(id) {
            self.session_ended(&key);
        }
    }

    /// The last session of a key that is no longer allowed was all that kept its link to the
    /// node of this Server, so its end is told as a change.
    fn session_ended(&self, key: &PeerKey) {
        if self.access_of(key) != Some(KeyAccess::Active)
            && !self.sessions.holds(key)
            && !self.dialed.holds(key)
        {
            self.changed();
        }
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

    /// Whether a present key is transiently paused for inbound admission.
    pub(in crate::network) fn is_paused(&self, key: &PeerKey) -> bool {
        let at = self.entries.binary_search_by(|entry| entry.key.cmp(key));
        at.ok().is_some_and(|at| self.entries[at].paused)
    }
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

#[cfg(test)]
mod tests;
