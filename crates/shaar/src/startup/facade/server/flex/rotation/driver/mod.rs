//! The rotation driver (FLEX-L8c): one [`Rotator`] per journal file moves chosen
//! contacts of a source address to new keys.
//!
//! The SDK keeps the journal, the order of the steps, the states and the
//! confirmation hook. The application keeps the journal path, the seeds of the new
//! keys, builds and stops the target Servers, owns its contacts and decides when
//! anything is retired.
//!
//! After a restart of the application: [`Rotator::open`]; [`Rotator::advance`] every
//! rotation of the view that is not finished or has a moved contact; start each
//! source through [`Rotator::attach`]; then advance the same rotations again.
//!
//! [`Rotator::attach`] restores the open offers without the publish gate. That is
//! harmless: a contact probes the target before it accepts, so an unserved target
//! gets no acceptance. Advancing first only spares the contact that failed try.

mod advance;
mod host;
#[cfg(test)]
mod tests;
mod view;

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::sleep;

use self::host::{HostEffects, JournalLock};
use self::view::Board;
use super::desk::{Clock, unix_now};
use super::run::{
    EffectError, FileError, JournalAt, JournalError, JournalHandle, QUEUE, RunError, SystemDisk,
};
use crate::identity::PeerKey;
use crate::network::RotationOfferError;
use crate::{AccessError, RotationPlan, ServerBuilder, SessionClose};

pub use super::run::JournalSeal;
pub use host::{RotationHost, TargetFailure, TargetRequest, TargetServer};
pub use view::{
    ContactProgress, GroupFailure, GroupStatus, RotationStage, RotationStatus, RotationView,
};

/// The pause before a cancel that found a confirmation running is repeated.
const CONFIRMING_PAUSE: Duration = Duration::from_millis(100);
/// Enough pauses to outlast the 3 s bound of a confirmation.
const CONFIRMING_ATTEMPTS: u32 = 50;

/// Why a call of a [`Rotator`] failed; carries no key, id or path. Positions count
/// the contacts of the call, for [`Rotator::begin`] in the order of the plan.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotatorError {
    /// The `Rotator` no longer runs its journal.
    Closed,
    /// This rotation is already being advanced, or too many calls wait.
    Busy,
    /// Another `Rotator` holds the journal file.
    Locked,
    /// The journal file, or its lock file, could not be read or written.
    File(io::ErrorKind),
    /// The content of the journal file is not a valid record.
    Content,
    /// No rotation has this id.
    UnknownRotation,
    /// The contact at this position is not in the rotation.
    UnknownContact { position: usize },
    /// The contact at this position is in another unfinished rotation of the source.
    ContactBusy { position: usize },
    /// The contact at this position already moved or was cut.
    ContactNotActive { position: usize },
    /// The window is empty, longer than 30 days, or closed before anything was offered.
    Window,
    /// The journal holds as many rotations or contacts as it may.
    Limit,
    /// The rotation still has a planned contact or an open offer.
    Unfinished,
    /// The contact was not offered, so there is nothing to cut.
    NotOffered,
    /// A target could not be served; nothing was offered. The view names the group.
    Targets,
    /// A Server refused an offer or a withdrawal. The record is written; a repeat of
    /// the call tries again.
    Offer(RotationOfferError),
    /// A Server refused the removal of a cut contact. The record is written.
    Access(AccessError),
}

impl fmt::Display for RotatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("the rotator is closed"),
            Self::Busy => f.write_str("the rotator is busy"),
            Self::Locked => f.write_str("another rotator holds the journal file"),
            Self::File(kind) => write!(f, "the rotation journal file failed: {kind}"),
            Self::Content => f.write_str("the rotation journal is not a valid record"),
            Self::UnknownRotation => f.write_str("no such rotation"),
            Self::UnknownContact { position } => {
                write!(f, "contact at position {position} is not in the rotation")
            }
            Self::ContactBusy { position } => {
                write!(f, "contact at position {position} is busy")
            }
            Self::ContactNotActive { position } => {
                write!(f, "contact at position {position} is moved or cut")
            }
            Self::Window => f.write_str("the rotation window is closed or longer than 30 days"),
            Self::Limit => f.write_str("the rotation journal is full"),
            Self::Unfinished => f.write_str("the rotation is not finished"),
            Self::NotOffered => f.write_str("the contact was not offered"),
            Self::Targets => f.write_str("a rotation target could not be served"),
            Self::Offer(error) => write!(f, "a rotation offer failed: {error}"),
            Self::Access(error) => write!(f, "a contact was not removed: {error}"),
        }
    }
}

impl std::error::Error for RotatorError {}

impl From<JournalError> for RotatorError {
    fn from(error: JournalError) -> Self {
        match error {
            JournalError::UnknownRotation => Self::UnknownRotation,
            JournalError::UnknownContact(position) => Self::UnknownContact { position },
            JournalError::ContactBusy(position) => Self::ContactBusy { position },
            JournalError::ContactNotActive(position) => Self::ContactNotActive { position },
            JournalError::Window => Self::Window,
            JournalError::TooManyRotations
            | JournalError::TooManyEntries
            | JournalError::TooManyGroups
            | JournalError::TooManyContacts
            | JournalError::TooLarge => Self::Limit,
            JournalError::Unfinished => Self::Unfinished,
            JournalError::NotOffered | JournalError::Cancelled => Self::NotOffered,
            JournalError::TargetIsSource
            | JournalError::TargetIsContact
            | JournalError::RepeatedTarget
            | JournalError::MissingTarget
            | JournalError::Stale => Self::Targets,
            _ => Self::Content,
        }
    }
}

impl From<FileError> for RotatorError {
    fn from(error: FileError) -> Self {
        match error {
            FileError::Io(_, kind) => Self::File(kind),
            FileError::Content(_) => Self::Content,
        }
    }
}

impl From<RunError> for RotatorError {
    fn from(error: RunError) -> Self {
        match error {
            RunError::Busy => Self::Busy,
            RunError::Closed => Self::Closed,
            RunError::Journal(error) => error.into(),
            RunError::File(error) => error.into(),
            RunError::Writer => Self::File(io::ErrorKind::Other),
            RunError::Effect(EffectError::Rotation(error)) => Self::Offer(error),
            RunError::Effect(EffectError::Access(error)) => Self::Access(error),
        }
    }
}

/// Moves chosen contacts of the addresses of one program to new keys, one rotation
/// at a time or several with disjoint contacts.
///
/// One `Rotator` owns one journal file; a `<file>.lock` next to it keeps a second
/// one out. Its journal stays open while a Server built with [`Rotator::attach`]
/// runs, also after the `Rotator` is dropped; [`Rotator::close`] ends it at once.
///
/// Every change of the record is written before its effect on a Server, so a crash
/// at any point is repaired by repeating the call. A call that was dropped after
/// its first poll may still take effect.
pub struct Rotator {
    handle: JournalHandle,
    board: Arc<Board>,
    task: JoinHandle<()>,
}

impl fmt::Debug for Rotator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rotator").finish_non_exhaustive()
    }
}

impl Rotator {
    /// Opens the journal at `path`, creating none until the first change, for the
    /// Servers of `host`. An invalid file, a sealed one included, is refused and
    /// left as it is.
    /// cancel-safe: YES — a dropped call releases the file.
    pub async fn open(
        path: impl Into<PathBuf>,
        host: impl RotationHost,
    ) -> Result<Self, RotatorError> {
        let path: PathBuf = path.into();
        Self::with_clock(path, Arc::new(host), Arc::new(unix_now)).await
    }

    /// [`Rotator::open`] for a journal that is sealed on disk: the file and the
    /// staged `<file>.new` hold only what `seal` made, so no key can be read there
    /// without it. A plain journal, one of another seal and a damaged file are
    /// [`RotatorError::Content`] and left as they are; nothing converts a plain
    /// journal. A seal that fails is a failed write: [`RotatorError::File`].
    /// cancel-safe: YES — a dropped call releases the file.
    pub async fn open_sealed(
        path: impl Into<PathBuf>,
        host: impl RotationHost,
        seal: impl JournalSeal,
    ) -> Result<Self, RotatorError> {
        let at = JournalAt {
            path: path.into(),
            seal: Some(Arc::new(seal)),
        };
        Self::with_clock(at, Arc::new(host), Arc::new(unix_now)).await
    }

    async fn with_clock(
        at: impl Into<JournalAt>,
        host: Arc<dyn RotationHost>,
        clock: Clock,
    ) -> Result<Self, RotatorError> {
        let at: JournalAt = at.into();
        let locked = at.path.clone();
        let lock = tokio::task::spawn_blocking(move || JournalLock::take(&locked))
            .await
            .map_err(|_| RotatorError::File(io::ErrorKind::Other))??;
        let board = Arc::new(Board::new(host, Arc::clone(&clock)));
        let effects = HostEffects::new(Arc::clone(&board), lock);
        let (handle, task) =
            JournalHandle::start(at, Arc::new(SystemDisk), Box::new(effects), clock, QUEUE).await?;
        board.written(&handle.snapshot().await?);
        Ok(Self {
            handle,
            board,
            task,
        })
    }

    /// Prepares the Server of a source address: installs the confirmation hook of
    /// the journal (it replaces `rotation_confirm`), restores the offered and moved
    /// contacts that are in its allow list, and keeps the hard-cut ones out of that
    /// list. Call it for every start of a source, just before the start: it reads
    /// the journal as it is now, and a later [`Rotator::lift_cut`] or
    /// [`Rotator::forget`] gives no key back to the builder's list. A
    /// `rotation_confirm` after it would lose the recorded consent, so the build of
    /// such a builder is refused.
    ///
    /// The open offers are restored without the publish gate of
    /// [`Rotator::advance`]. That is harmless, because a contact asks the target
    /// before it sends its acceptance and keeps the old key when the target does not
    /// answer; advance the rotation before the start to spare it that failed try.
    /// cancel-safe: YES — nothing changes.
    pub async fn attach(&self, builder: ServerBuilder) -> Result<ServerBuilder, RotatorError> {
        let source = builder.key();
        let journal = self.handle.snapshot().await?;
        Ok(builder.rotation_records(
            self.handle.confirm_hook(source),
            journal.restore(source),
            journal.cuts(source),
        ))
    }

    /// Records `plan` as a new rotation whose offers close `window` from now (whole
    /// seconds, at most 30 days), and gives its id. Nothing is offered before
    /// [`Rotator::advance`]. A contact of another unfinished rotation of the source
    /// is refused.
    /// cancel-safe: NO — the rotation may be recorded; the view lists it.
    pub async fn begin(
        &self,
        plan: RotationPlan,
        window: Duration,
    ) -> Result<[u8; 16], RotatorError> {
        let random = iroh_base::SecretKey::generate().to_bytes();
        let mut id = [0; 16];
        id.copy_from_slice(&random[..16]);
        let not_after = (self.board.clock)().saturating_add(window.as_secs());
        self.handle.begin(plan, id, not_after).await?;
        Ok(id)
    }

    /// Cancels the planned and offered ones of `contacts` and withdraws their
    /// offers. Gives the positions of the moved and cut ones, which stay. While a
    /// Server confirms an acceptance the call is repeated, for about 5 s.
    /// cancel-safe: NO — the cancel may be recorded and the offer not withdrawn;
    /// repeat the call.
    pub async fn cancel(
        &self,
        id: [u8; 16],
        contacts: &[PeerKey],
    ) -> Result<Vec<usize>, RotatorError> {
        let mut attempt = 1;
        loop {
            match self.handle.cancel(id, contacts.to_vec()).await {
                Err(RunError::Effect(EffectError::Rotation(RotationOfferError::Confirming)))
                    if attempt < CONFIRMING_ATTEMPTS =>
                {
                    sleep(CONFIRMING_PAUSE).await;
                    attempt += 1;
                }
                done => return Ok(done?),
            }
        }
    }

    /// The hard cut of an offered or moved contact from the old key: records it and
    /// removes the key from the source, which [`Rotator::attach`] repeats at every
    /// later start, until [`Rotator::lift_cut`]. It concerns the old key only: a
    /// contact that had moved stays a contact of its target.
    /// cancel-safe: NO — see [`Rotator::cancel`].
    pub async fn cut(
        &self,
        id: [u8; 16],
        contact: PeerKey,
        close: SessionClose,
    ) -> Result<(), RotatorError> {
        Ok(self.handle.cut(id, contact, close).await?)
    }

    /// Lifts the hard cut of a contact that was only offered: its entry becomes
    /// cancelled, so [`Rotator::attach`] keeps its key in the list again and
    /// [`Rotator::begin`] takes it. Nobody is admitted and nothing is offered: a
    /// running source that left the key out needs `ServerControl::allow_key`. A
    /// contact that is not cut stays as it is. The cut of a moved contact is final:
    /// `ContactNotActive`.
    /// cancel-safe: NO — it may be recorded; repeat the call.
    pub async fn lift_cut(&self, id: [u8; 16], contact: PeerKey) -> Result<(), RotatorError> {
        Ok(self.handle.lift_cut(id, contact).await?)
    }

    /// Gives the running Server of `source` what the journal records of `contacts`:
    /// the open offer or the move, also the move of a contact that was cut from the
    /// old key afterwards. A Server drops the rotation of a key that leaves its allow
    /// list, and [`Rotator::attach`] restores the listed keys only, so call this after
    /// `ServerControl::allow_key`. The two steps are not one: until this call takes
    /// effect the contact's key can open a data session on the old address, also one
    /// that had moved, and the mark does not close that session.
    ///
    /// The journal is only read, and nobody is admitted. A contact without a recorded
    /// offer or move changes nothing, as does a rotation the Server holds, except that
    /// a recorded move marks an offer of the same rotation and target. A source that
    /// does not run is `Ok`. An offered or moved contact that the Server does not
    /// admit is `Offer(NotActive)`, and the others are still done; a cut one that is
    /// not admitted is no error. Pass all contacts in one call: it is one command of
    /// the journal, whose queue is bounded, and a full queue is `Busy`.
    /// cancel-safe: NO — it may still be applied; repeat the call.
    pub async fn reapply(&self, source: PeerKey, contacts: &[PeerKey]) -> Result<(), RotatorError> {
        Ok(self.handle.reapply(source, contacts.to_vec()).await?)
    }

    /// Drops a finished rotation from the journal. Its moved contacts are no longer
    /// restored as moved and its cut ones no longer kept out, so take them out of
    /// the contact list of the source first.
    /// cancel-safe: NO — it may be recorded.
    pub async fn forget(&self, id: [u8; 16]) -> Result<(), RotatorError> {
        Ok(self.handle.forget(id).await?)
    }

    /// The view of every rotation. It is published at each change of the record and
    /// at each advance; a call of this method samples the Servers again, which is
    /// how a stopped one shows.
    pub fn watch(&self) -> watch::Receiver<Arc<RotationView>> {
        self.board.subscribe()
    }

    /// Ends the journal and releases its file. A Server that still holds the hook
    /// refuses every later acceptance.
    /// cancel-safe: NO — the journal may still be ending.
    pub async fn close(self) {
        self.handle.stop().await;
        // A panic of the owner ended it too.
        let _ = self.task.await;
    }
}
