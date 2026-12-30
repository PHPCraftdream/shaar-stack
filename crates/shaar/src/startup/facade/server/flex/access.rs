//! The public live access control of a running Server: admit, refuse, reopen
//! and remove contacts of the live allowed-key table, and close the live
//! sessions of a removed contact at once.
//!
//! Every call is synchronous and works while the Server is `Paused`: the
//! state commits before the call returns (`cancel-safe: N/A`). After
//! `Stopping` or `Stopped` every call is refused with [`AccessError::Closed`].
//! The live table is the ONE table every inbound check reads (the native
//! endpoint, the Yggdrasil endpoint, the hit endpoint and the Server ingress
//! share its handle), so a change applies to every path at the next check.
//!
//! A restart starts from the builder's list, so the application stores its
//! contact list itself.

use std::fmt;

use crate::identity::PeerKey;
use crate::network::{AccessError as TableError, KeyAccess, KeyPause};
use crate::startup::facade::server::valid_close_reason;

use super::super::RunningServer;
use super::control::ServerControl;

/// Whether the live sessions of a removed key are closed.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionClose {
    /// Only new sessions are refused; the live sessions of the key keep
    /// running (the same soft cut as [`KeyAccess::Refused`]).
    KeepLive,
    /// Every live session of the key is closed at once with the same
    /// access-denied close code and empty reason an unknown key gets.
    CloseLive,
}

/// Why a live access change was refused; names no key material.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessError {
    /// The Server is stopping or has stopped; access changes are refused.
    Closed,
    /// The live table already holds its construction-time limit of keys.
    KeyLimit { limit: usize },
    /// The Server's own identity key is never a client.
    OwnKey,
    /// The pinned relay's peer identity of a composed Server is reserved.
    Reserved,
    /// `set_access` named a key the live table does not hold.
    UnknownKey,
}

impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("the Server is stopping or has stopped"),
            Self::KeyLimit { limit } => write!(f, "the allowed-key table is full (limit {limit})"),
            Self::OwnKey => f.write_str("the Server's own key is never a client"),
            Self::Reserved => f.write_str("the pinned relay's peer identity is reserved"),
            Self::UnknownKey => f.write_str("the key is not in the allowed-key table"),
        }
    }
}

impl std::error::Error for AccessError {}

impl From<TableError> for AccessError {
    fn from(error: TableError) -> Self {
        match error {
            TableError::Full { limit } => Self::KeyLimit { limit },
            TableError::OwnKey => Self::OwnKey,
            TableError::Reserved => Self::Reserved,
            TableError::Absent => Self::UnknownKey,
        }
    }
}

impl RunningServer {
    /// [`ServerControl::pause_contact`] on this Server.
    pub fn pause_contact(&self, key: PeerKey) -> Result<(), AccessError> {
        self.control().pause_contact(key)
    }

    /// [`ServerControl::resume_contact`] on this Server.
    pub fn resume_contact(&self, key: PeerKey) -> Result<(), AccessError> {
        self.control().resume_contact(key)
    }

    /// [`ServerControl::is_contact_paused`] on this Server.
    pub fn is_contact_paused(&self, key: PeerKey) -> bool {
        self.control().is_contact_paused(key)
    }
}

impl ServerControl {
    /// Admits `key` as an Active client of the running Server within the live
    /// table's capacity. A key already present (Active or Refused) returns
    /// `Ok` and does NOT reopen a Refused key: only
    /// `set_access(key, KeyAccess::Active)` does. The Server's own key is
    /// `OwnKey`; the pinned relay's peer identity of a composed Server is
    /// `Reserved`; a full table is `KeyLimit { limit }`; after `Stopping` or
    /// `Stopped` the call is `Closed`. Works while `Paused`.
    ///
    /// On a relay-less Server with Yggdrasil, the punch and trial channels
    /// follow the table, and so do the Yggdrasil payload bindings in `standby`:
    /// at most 16 keys hold a place, a key added at run time ranks last and takes
    /// a free place only, and is served at once. With a pinned relay the
    /// signaling carrier, relay-punch router and its punch channels are built
    /// once, for the start keys that hold a place; a start key that held one and
    /// is removed and allowed again keeps them. A dial over what a key has none
    /// of gets no typed refusal, only a timeout; native QUIC and the control
    /// channel serve every key. The own node and the own relay of the Server admit the
    /// key at once, unless they were given keys of their own.
    /// cancel-safe: N/A — the change commits before the call returns.
    pub fn allow_key(&self, key: PeerKey) -> Result<(), AccessError> {
        self.open_table()?;
        self.cell.allowlist().allow(key).map_err(AccessError::from)
    }

    /// [`Self::allow_key`] for the rotation driver, which admits from a journal that it read
    /// at the removal mark `since`: a key that [`Self::remove_key`] took out after that stays
    /// out, and is `false`.
    pub(crate) fn allow_key_unless_removed(
        &self,
        key: PeerKey,
        since: u64,
    ) -> Result<bool, AccessError> {
        self.open_table()?;
        let table = self.cell.allowlist();
        table
            .allow_unless_removed(key, since)
            .map_err(AccessError::from)
    }

    /// Removes `key` from the live table (Active or Refused), idempotently:
    /// removing an absent key returns `Ok`. Every path refuses the key for
    /// new sessions afterwards. [`SessionClose::CloseLive`] closes every live
    /// session of the key at once with the access-denied close code and an
    /// empty reason, so the removed contact observes what an unknown key
    /// observes; [`SessionClose::KeepLive`] leaves the live sessions running,
    /// and a later call with `CloseLive` still closes them. The Server's own key is `OwnKey`, the pinned relay's peer
    /// identity `Reserved`, and after `Stopping` or `Stopped` the call is
    /// `Closed`. Works while `Paused`.
    ///
    /// `CloseLive` ends the transport: a handler that is still running sees its
    /// streams fail, but code of the application that touches no stream is not
    /// interrupted. A later [`Self::allow_key`] admits the key again, also for
    /// a handshake that began before the removal. A rotation advance that runs
    /// while the key is removed from a running target does not bring it back:
    /// its group fails with `GroupFailure::Refused`. A later advance, or a new
    /// Server built from the start list, admits it again while the journal still
    /// offers it: to keep a contact out of a rotation, cancel or cut it there. A relay-less Server drops the
    /// key's punch worker, and with it a running trial, shortly after the call.
    /// A session kept with `KeepLive` goes on over Yggdrasil too: the key's
    /// payload binding stays until its last connection has closed, then goes
    /// after a second in which the close frames leave.
    /// What was built for the key at the start with a pinned relay (signaling
    /// peer, carrier punch workers) lives until the Server stops. Its relay
    /// carrier link still comes up (the carrier admits the peers it was built
    /// with), but every handshake on it is refused, and nothing else serves the
    /// key: once the call has returned there is no punch or trial Answer, no new
    /// burst or trial and no Yggdrasil probe reply. A burst already running is
    /// not aborted, and a datagram whose send was under way may still leave.
    ///
    /// The own node and the own relay of the Server, unless they were given keys of
    /// their own, refuse the key from this call on. The relay cuts its connection at
    /// once. The node ends its link after a second in which the close frames leave,
    /// and with `KeepLive` only once the last session of the key has ended, because
    /// that session can run over this link.
    /// cancel-safe: N/A — the removal and the close commit before the call
    /// returns.
    pub fn remove_key(&self, key: PeerKey, close: SessionClose) -> Result<(), AccessError> {
        self.open_table()?;
        self.cell
            .allowlist()
            .remove(key, close == SessionClose::CloseLive)
            .map_err(AccessError::from)
    }

    /// Sets the access state of a key the live table holds. An absent key is
    /// `UnknownKey`; a repeated call with the same state is `Ok`.
    /// [`KeyAccess::Refused`] leaves the live sessions running: the hard cut
    /// is `remove_key(key, SessionClose::CloseLive)`. A Refused key gets no
    /// punch Answer, burst or probe reply, as after a removal. Only an explicit
    /// [`KeyAccess::Active`] reopens a Refused key (`allow_key` does not).
    /// The Server's own key is `OwnKey`, the pinned relay's peer identity
    /// `Reserved`, and after `Stopping` or `Stopped` the call is `Closed`.
    /// Works while `Paused`.
    /// cancel-safe: N/A — the change commits before the call returns.
    pub fn set_access(&self, key: PeerKey, access: KeyAccess) -> Result<(), AccessError> {
        self.open_table()?;
        self.cell
            .allowlist()
            .set_access(key, access)
            .map_err(AccessError::from)
    }

    /// Pauses one contact: its new sessions and control connections are refused as those of an
    /// unknown key. A session that is up and its streams go on until they end or are closed.
    /// The key keeps its access, its place and its rotation, and its links to the own node and
    /// the own relay of the Server, which carry its traffic to others; other keys see nothing. The pause
    /// is not saved and ends with the Server or with the removal of the key.
    /// Pausing twice is a success; a key that is not in the allowlist is
    /// [`AccessError::UnknownKey`].
    pub fn pause_contact(&self, key: PeerKey) -> Result<(), AccessError> {
        self.open_table()?;
        self.cell.allowlist().pause(key).map_err(AccessError::from)
    }

    /// Ends the pause of one contact; the errors are those of [`Self::pause_contact`].
    pub fn resume_contact(&self, key: PeerKey) -> Result<(), AccessError> {
        self.open_table()?;
        self.cell.allowlist().resume(key).map_err(AccessError::from)
    }

    /// Whether the contact is paused; `false` for a key that is not in the allowlist.
    pub fn is_contact_paused(&self, key: PeerKey) -> bool {
        self.cell.allowlist().is_paused(key)
    }

    /// The live pause of `key`, for whoever dials it.
    pub(in crate::startup::facade) fn pause_of(&self, key: PeerKey) -> KeyPause {
        KeyPause::new(self.cell.allowlist().clone(), key)
    }

    fn open_table(&self) -> Result<(), AccessError> {
        if self.is_stopping() {
            return Err(AccessError::Closed);
        }
        Ok(())
    }
}

impl RunningServer {
    /// Closes every live inbound link for one contact without changing admission. Reasons are
    /// limited to 64 printable ASCII bytes and are sent as the QUIC application close reason.
    /// Without a live link the answer is `NotConnected`.
    pub async fn close(
        &self,
        key: PeerKey,
        reason: &str,
    ) -> Result<(), crate::ConnectionActionError> {
        if !valid_close_reason(reason) {
            return Err(crate::ConnectionActionError::InvalidReason);
        }
        if self.ended() {
            return Err(crate::ConnectionActionError::Ended);
        }
        if self.allowlist.close_sessions(key, reason.as_bytes()) {
            Ok(())
        } else {
            Err(crate::ConnectionActionError::NotConnected)
        }
    }
}
