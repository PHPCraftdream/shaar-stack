//! What the application does for a `Rotator`, the journal's effects over the
//! Servers it runs, and the lock of the journal file.

use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use super::super::run::{Effects, Journal, RotationId};
use super::RotatorError;
use super::view::Board;
use crate::identity::PeerKey;
use crate::network::{RotationOffer, RotationOfferError, RotationPhase};
use crate::{AccessError, ServerControl, SessionClose};

/// The Servers of one program, as its [`Rotator`](crate::Rotator) sees them.
///
/// The `Rotator` keeps the host until its journal ends. A host that owns running
/// Servers built with [`Rotator::attach`](crate::Rotator::attach) therefore ends it
/// with [`Rotator::close`](crate::Rotator::close).
pub trait RotationHost: Send + Sync + 'static {
    /// The running Server of `key`, a source or a target; `None` while the program
    /// runs none. It is called from the SDK's tasks: it returns at once, does not
    /// panic and does not call the `Rotator`. Do not call the `Rotator` while
    /// holding a lock that it takes.
    fn source(&self, key: PeerKey) -> Option<ServerControl>;

    /// The Server of one group's new key, started and admitting `request.contacts`.
    ///
    /// The same `request.label` always names the same key, so store its seed before
    /// returning and reuse a Server that already runs. The groups of one advance are
    /// asked at once. The future is dropped after 60 s, or with the call that asked,
    /// and the request is made again later.
    ///
    /// Build a new Server with the contacts in its START list and name them with
    /// [`ServerBuilder::fallback_priority`](crate::ServerBuilder::fallback_priority),
    /// at most 16. A Server with a network gives the relay carrier only to start
    /// keys with a place, and hole punching and Yggdrasil standby only to the keys
    /// that hold a place then: a contact beyond the 16 reaches it over native QUIC only.
    ///
    /// The publish gate opens a Server started with
    /// [`ServerBuilder::start_paused`](crate::ServerBuilder::start_paused). One
    /// that the program paused with
    /// [`ServerControl::pause`](crate::ServerControl::pause) stays paused, and its
    /// group fails with [`GroupFailure::Gate`](crate::GroupFailure::Gate).
    fn target(
        &self,
        request: TargetRequest,
    ) -> Pin<Box<dyn Future<Output = Result<TargetServer, TargetFailure>> + Send>>;
}

/// What [`RotationHost::target`] is asked for. `Debug` prints no key and no label.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct TargetRequest {
    /// A stable name of this group of one rotation, to store its seed under.
    pub label: String,
    /// The key the Server must have: the one the plan named, or the one that was
    /// offered. `None` for a fresh key that was not offered yet.
    pub expected: Option<PeerKey>,
    /// The contacts the Server has to serve, all of them for its allow list: those
    /// to be offered, and later the offered and moved ones, also the moved ones that
    /// were cut from the old key since. A contact cut while only offered is left out.
    pub contacts: Vec<PeerKey>,
}

impl fmt::Debug for TargetRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TargetRequest")
            .field("contacts", &self.contacts.len())
            .finish_non_exhaustive()
    }
}

/// A started target Server: its key and its control handle.
///
/// Construct it with [`TargetServer::new`].
#[non_exhaustive]
#[derive(Clone)]
pub struct TargetServer {
    /// The key of the Server.
    pub key: PeerKey,
    /// The control handle of that Server.
    pub control: ServerControl,
}

impl TargetServer {
    /// Creates a handle for a started target Server.
    pub fn new(key: PeerKey, control: ServerControl) -> Self {
        Self { key, control }
    }
}

impl fmt::Debug for TargetServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TargetServer")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// The program could not serve a target; it keeps the reason to itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetFailure;

impl fmt::Display for TargetFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the rotation target is not available")
    }
}

impl std::error::Error for TargetFailure {}

/// The effects of the journal over the Servers of the host. A source that does not
/// run is left to [`Rotator::attach`](crate::Rotator::attach).
pub(super) struct HostEffects {
    board: Arc<Board>,
    /// Held for as long as the owner may write the file.
    _lock: JournalLock,
}

impl HostEffects {
    pub(super) fn new(board: Arc<Board>, lock: JournalLock) -> Self {
        Self { board, _lock: lock }
    }
}

impl Effects for HostEffects {
    fn offer(
        &self,
        source: PeerKey,
        contact: PeerKey,
        offer: RotationOffer,
    ) -> Result<(), RotationOfferError> {
        self.board
            .host
            .source(source)
            .map_or(Ok(()), |server| server.offer_rotation(contact, offer))
    }

    fn withdraw(
        &self,
        source: PeerKey,
        contact: PeerKey,
        rotation_id: RotationId,
    ) -> Result<(), RotationOfferError> {
        self.board.host.source(source).map_or(Ok(()), |server| {
            server.withdraw_rotation(contact, rotation_id)
        })
    }

    fn remove(
        &self,
        source: PeerKey,
        contact: PeerKey,
        close: SessionClose,
    ) -> Result<(), AccessError> {
        self.board
            .host
            .source(source)
            .map_or(Ok(()), |server| server.remove_key(contact, close))
    }

    fn reapply(
        &self,
        source: PeerKey,
        contact: PeerKey,
        offer: RotationOffer,
        phase: RotationPhase,
    ) -> Result<(), RotationOfferError> {
        self.board.host.source(source).map_or(Ok(()), |server| {
            server.reapply_rotation(contact, offer, phase)
        })
    }

    fn moved(&self, source: PeerKey, contact: PeerKey, offer: RotationOffer) {
        if let Some(server) = self.board.host.source(source) {
            server.mark_moved(contact, &offer);
        }
    }

    fn committed(&self, journal: &Arc<Journal>) {
        self.board.written(journal);
    }
}

/// An exclusive lock on `<journal>.lock`, so that one `Rotator` owns a journal file.
pub(super) struct JournalLock(File);

impl JournalLock {
    /// Blocks. The journal may not exist yet; a link to it is followed.
    pub(super) fn take(journal: &Path) -> Result<Self, RotatorError> {
        let failed = |error: io::Error| RotatorError::File(error.kind());
        let journal = fs::canonicalize(journal).unwrap_or_else(|_| journal.to_path_buf());
        let mut name = journal
            .file_name()
            .ok_or(RotatorError::File(io::ErrorKind::InvalidInput))?
            .to_owned();
        name.push(".lock");
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(journal.with_file_name(name))
            .map_err(failed)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(RotatorError::Locked),
            // A platform without file locks: one owner per file stays the program's rule.
            Err(TryLockError::Error(error)) if error.kind() == io::ErrorKind::Unsupported => {}
            Err(TryLockError::Error(error)) => return Err(failed(error)),
        }
        Ok(Self(file))
    }
}

impl Drop for JournalLock {
    fn drop(&mut self) {
        // Closing the file unlocks it too, on Windows possibly later.
        let _ = self.0.unlock();
    }
}
