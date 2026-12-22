//! The single owner of the rotation journal (FLEX-L8b). One task handles one
//! command at a time: the next record (pure), its durable write on a blocking
//! thread, the effects of the step, the answer. No lock; the memory changes only
//! after the write. Dropping every handle ends the task after the command in
//! progress; commands still queued are dropped unanswered.

use std::fmt;
use std::io;
use std::sync::Arc;

use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::super::desk::Clock;
use super::file::{Disk, FileError, JournalAt, JournalFile, Step};
use super::record::{Journal, JournalError, MemberState, RotationId};
use crate::identity::PeerKey;
use crate::network::{RotationOffer, RotationOfferError, RotationPhase};
use crate::{AccessError, RotationConfirm, RotationPlan, SessionClose};

/// How many commands may wait for the owner.
pub(crate) const QUEUE: usize = 64;

/// The effects of the journal on the running Servers. Every call returns at once
/// and is idempotent. A source that is not running is `Ok`: its next start applies
/// the record (`Journal::restore`, and `Journal::cuts` for the removed keys).
/// `Closed` of a stopping Server counts the same.
pub(crate) trait Effects: Send + 'static {
    fn offer(
        &self,
        source: PeerKey,
        contact: PeerKey,
        offer: RotationOffer,
    ) -> Result<(), RotationOfferError>;

    fn withdraw(
        &self,
        source: PeerKey,
        contact: PeerKey,
        rotation_id: RotationId,
    ) -> Result<(), RotationOfferError>;

    fn remove(
        &self,
        source: PeerKey,
        contact: PeerKey,
        close: SessionClose,
    ) -> Result<(), AccessError>;

    /// Puts the recorded offer or move of `contact` back into the live table of a
    /// Server that lost it.
    fn reapply(
        &self,
        source: PeerKey,
        contact: PeerKey,
        offer: RotationOffer,
        phase: RotationPhase,
    ) -> Result<(), RotationOfferError>;

    /// The record says durably that `contact` moved: the live Server is told, so a
    /// lost answer of the hook strands nobody.
    fn moved(&self, source: PeerKey, contact: PeerKey, offer: RotationOffer);

    /// The record was written and is now `journal`.
    fn committed(&self, _journal: &Arc<Journal>) {}
}

/// Why a Server refused an effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EffectError {
    Rotation(RotationOfferError),
    Access(AccessError),
}

/// Why a command failed; no path, key or id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunError {
    /// The queue of the owner is full; nothing was queued.
    Busy,
    /// The owner is gone, or ended before it answered.
    Closed,
    /// The record refused the command.
    Journal(JournalError),
    /// The record was not written; no effect of this step followed.
    File(FileError),
    /// The blocking write ended without a result; no effect of this step followed.
    Writer,
    /// The record is written and an effect failed; a repeat performs it again.
    Effect(EffectError),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => f.write_str("the rotation journal owner is busy"),
            Self::Closed => f.write_str("the rotation journal owner is gone"),
            Self::Journal(error) => fmt::Display::fmt(error, f),
            Self::File(error) => fmt::Display::fmt(error, f),
            Self::Writer => f.write_str("the rotation journal write did not finish"),
            Self::Effect(EffectError::Rotation(error)) => {
                write!(f, "a rotation effect failed: {error}")
            }
            Self::Effect(EffectError::Access(error)) => {
                write!(f, "a rotation effect failed: {error}")
            }
        }
    }
}

impl std::error::Error for RunError {}

type Reply = oneshot::Sender<Result<(), RunError>>;

enum Command {
    Begin {
        plan: RotationPlan,
        id: RotationId,
        not_after: u64,
        reply: Reply,
    },
    OfferAll {
        id: RotationId,
        targets: Vec<Option<PeerKey>>,
        reply: Reply,
    },
    Accept {
        source: PeerKey,
        contact: PeerKey,
        id: RotationId,
        target: PeerKey,
        /// When the hook was called: a slow queue closes no window.
        now: u64,
        reply: Reply,
    },
    Cancel {
        id: RotationId,
        contacts: Vec<PeerKey>,
        reply: oneshot::Sender<Result<Vec<usize>, RunError>>,
    },
    Cut {
        id: RotationId,
        contact: PeerKey,
        close: SessionClose,
        reply: Reply,
    },
    Forget {
        id: RotationId,
        reply: Reply,
    },
    LiftCut {
        id: RotationId,
        contact: PeerKey,
        reply: Reply,
    },
    Reapply {
        source: PeerKey,
        contacts: Vec<PeerKey>,
        reply: Reply,
    },
    Snapshot {
        reply: oneshot::Sender<Arc<Journal>>,
    },
    /// Ends the owner also while hooks still hold handles.
    Close,
}

/// The way to the owner task. A command is queued at the first poll of its call
/// and then runs even when the future is dropped.
#[derive(Clone)]
pub(crate) struct JournalHandle {
    commands: mpsc::Sender<Command>,
    clock: Clock,
}

impl JournalHandle {
    /// Opens the journal file on a blocking thread and starts its owner task with a
    /// queue of `queue` commands, at least 1. The task ends once every handle and
    /// hook is dropped.
    pub(crate) async fn start(
        at: impl Into<JournalAt>,
        disk: Arc<dyn Disk>,
        effects: Box<dyn Effects>,
        clock: Clock,
        queue: usize,
    ) -> Result<(Self, JoinHandle<()>), FileError> {
        let at: JournalAt = at.into();
        let opened = tokio::task::spawn_blocking(move || JournalFile::open(at, disk)).await;
        let (file, journal) =
            opened.map_err(|_| FileError::Io(Step::Read, io::ErrorKind::Other))??;
        let (commands, received) = mpsc::channel(queue);
        let owner = Owner {
            file: Arc::new(file),
            journal: Arc::new(journal),
            effects,
            clock: Arc::clone(&clock),
            unsettled: false,
        };
        let task = tokio::spawn(owner.run(received));
        Ok((Self { commands, clock }, task))
    }

    /// Records `plan` as the rotation `id`, every contact planned.
    pub(crate) async fn begin(
        &self,
        plan: RotationPlan,
        id: RotationId,
        not_after: u64,
    ) -> Result<(), RunError> {
        self.call(|reply| Command::Begin {
            plan,
            id,
            not_after,
            reply,
        })
        .await?
    }

    /// Records the targets of the groups, then offers the open offers of `id`.
    pub(crate) async fn offer_all(
        &self,
        id: RotationId,
        targets: Vec<Option<PeerKey>>,
    ) -> Result<(), RunError> {
        self.call(|reply| Command::OfferAll { id, targets, reply })
            .await?
    }

    /// Records the cancel, then withdraws the cancelled ones of `contacts`. The
    /// value holds the positions of the moved and cut ones, which stay.
    pub(crate) async fn cancel(
        &self,
        id: RotationId,
        contacts: Vec<PeerKey>,
    ) -> Result<Vec<usize>, RunError> {
        self.call(|reply| Command::Cancel {
            id,
            contacts,
            reply,
        })
        .await?
    }

    /// Records the hard cut, then removes the contact key from its source.
    pub(crate) async fn cut(
        &self,
        id: RotationId,
        contact: PeerKey,
        close: SessionClose,
    ) -> Result<(), RunError> {
        self.call(|reply| Command::Cut {
            id,
            contact,
            close,
            reply,
        })
        .await?
    }

    /// Drops a finished rotation. Its cut keys leave `cuts`, so the application
    /// must have dropped them from its own contact list before.
    pub(crate) async fn forget(&self, id: RotationId) -> Result<(), RunError> {
        self.call(|reply| Command::Forget { id, reply }).await?
    }

    /// Records that the cut of an offered `contact` is lifted; no effect follows.
    pub(crate) async fn lift_cut(&self, id: RotationId, contact: PeerKey) -> Result<(), RunError> {
        self.call(|reply| Command::LiftCut { id, contact, reply })
            .await?
    }

    /// Puts what the record holds of `contacts` back on the Server of `source`;
    /// nothing is written. One command, however many contacts.
    pub(crate) async fn reapply(
        &self,
        source: PeerKey,
        contacts: Vec<PeerKey>,
    ) -> Result<(), RunError> {
        self.call(|reply| Command::Reapply {
            source,
            contacts,
            reply,
        })
        .await?
    }

    /// The record as last written.
    pub(crate) async fn snapshot(&self) -> Result<Arc<Journal>, RunError> {
        self.call(|reply| Command::Snapshot { reply }).await
    }

    /// The confirmation hook of the Server of `source`. A call queues the
    /// acceptance at once, with the current time; its future is `true` only after
    /// the record says `moved` durably. A dropped future does not unqueue it.
    pub(crate) fn confirm_hook(&self, source: PeerKey) -> impl RotationConfirm + use<> {
        let handle = self.clone();
        move |contact: PeerKey, offer: RotationOffer| {
            let now = (handle.clock)();
            let queued = handle.submit(|reply| Command::Accept {
                source,
                contact,
                id: offer.rotation_id,
                target: offer.target,
                now,
                reply,
            });
            async move {
                match queued {
                    Ok(answer) => matches!(answer.await, Ok(Ok(()))),
                    Err(_) => false,
                }
            }
        }
    }

    /// Asks the owner to end after the commands queued before this one; from then on
    /// every command and hook is refused.
    pub(crate) async fn stop(&self) {
        // A failed send means that the owner is already gone.
        let _ = self.commands.send(Command::Close).await;
    }

    /// Queues a command without waiting.
    fn submit<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<oneshot::Receiver<T>, RunError> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .try_send(command(reply))
            .map_err(|error| match error {
                TrySendError::Full(_) => RunError::Busy,
                TrySendError::Closed(_) => RunError::Closed,
            })?;
        Ok(answer)
    }

    async fn call<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, RunError> {
        self.submit(command)?.await.map_err(|_| RunError::Closed)
    }
}

/// The state of the owner task.
struct Owner {
    file: Arc<JournalFile>,
    journal: Arc<Journal>,
    effects: Box<dyn Effects>,
    clock: Clock,
    /// The file may differ from `journal`: the next command writes in any case.
    unsettled: bool,
}

impl Owner {
    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        while let Some(command) = commands.recv().await {
            if matches!(command, Command::Close) {
                break;
            }
            self.handle(command).await;
            if commands.is_closed() {
                break;
            }
        }
    }

    /// An answer nobody waits for is dropped.
    async fn handle(&mut self, command: Command) {
        match command {
            Command::Begin {
                plan,
                id,
                not_after,
                reply,
            } => {
                let next = self.journal.begin(&plan, id, not_after, (self.clock)());
                let _ = reply.send(self.commit(next).await);
            }
            Command::OfferAll { id, targets, reply } => {
                let next = self.journal.offer_all(id, &targets, (self.clock)());
                let done = self.commit(next).await.and_then(|()| self.offer(id));
                let _ = reply.send(done);
            }
            Command::Accept {
                source,
                contact,
                id,
                target,
                now,
                reply,
            } => {
                let next = self.journal.accept(source, contact, id, target, now);
                let done = self.commit(next).await;
                if done.is_ok() {
                    self.confirm_moved(source, contact, id);
                }
                let _ = reply.send(done);
            }
            Command::Cancel {
                id,
                contacts,
                reply,
            } => {
                let cancelled = self.journal.cancel(id, &contacts);
                let done = match cancelled {
                    Ok((next, kept)) => self
                        .commit(Ok(next))
                        .await
                        .and_then(|()| self.withdraw(id, &contacts, &kept))
                        .map(|()| kept),
                    Err(error) => Err(RunError::Journal(error)),
                };
                let _ = reply.send(done);
            }
            Command::Cut {
                id,
                contact,
                close,
                reply,
            } => {
                let next = self.journal.cut(id, contact);
                let done = self
                    .commit(next)
                    .await
                    .and_then(|()| self.remove(id, contact, close));
                let _ = reply.send(done);
            }
            Command::Forget { id, reply } => {
                let next = self.journal.forget(id, (self.clock)());
                let _ = reply.send(self.commit(next).await);
            }
            Command::LiftCut { id, contact, reply } => {
                let next = self.journal.lift_cut(id, contact);
                let _ = reply.send(self.commit(next).await);
            }
            Command::Reapply {
                source,
                contacts,
                reply,
            } => {
                let _ = reply.send(self.reapply(source, contacts));
            }
            Command::Snapshot { reply } => {
                let _ = reply.send(Arc::clone(&self.journal));
            }
            // Taken by `run`.
            Command::Close => {}
        }
    }

    /// Writes `next` durably and only then makes it current. An unchanged record
    /// is not written again.
    async fn commit(&mut self, next: Result<Journal, JournalError>) -> Result<(), RunError> {
        let next = next.map_err(RunError::Journal)?;
        if !self.unsettled && next == *self.journal {
            return Ok(());
        }
        let next = Arc::new(next);
        let (file, written) = (Arc::clone(&self.file), Arc::clone(&next));
        match tokio::task::spawn_blocking(move || file.replace(&written)).await {
            Ok(Ok(())) => {
                self.journal = next;
                self.unsettled = false;
                self.effects.committed(&self.journal);
                Ok(())
            }
            Ok(Err(error)) => {
                // After a failed directory sync the rename has already happened.
                self.unsettled |= matches!(error, FileError::Io(Step::SyncDirectory, _));
                Err(RunError::File(error))
            }
            Err(_) => {
                self.unsettled = true;
                Err(RunError::Writer)
            }
        }
    }

    /// Tells the Server of `source` the recorded move of `contact`.
    fn confirm_moved(&self, source: PeerKey, contact: PeerKey, id: RotationId) {
        let Some(rotation) = self.journal.rotations.get(&id) else {
            return;
        };
        if let Some((group, MemberState::Moved)) = rotation.member(&contact)
            && let Some(offer) = rotation.offer(id, group)
        {
            self.effects.moved(source, contact, offer);
        }
    }

    fn source_of(&self, id: RotationId) -> Option<PeerKey> {
        self.journal
            .rotations
            .get(&id)
            .map(|rotation| rotation.source)
    }

    /// Offers every open offer of `id`; the first failure is the answer.
    fn offer(&self, id: RotationId) -> Result<(), RunError> {
        let Some(source) = self.source_of(id) else {
            return Ok(());
        };
        let mut done = Ok(());
        for (contact, offer) in self.journal.offers(source, (self.clock)()) {
            if offer.rotation_id == id {
                done = done.and(rotated(self.effects.offer(source, contact, offer)));
            }
        }
        done
    }

    /// Reapplies the recorded ones of `contacts`: the offered and the moved, and as
    /// moved those cut after they moved, which have not moved back. The first failure
    /// is the answer, and the others are still done; a cut one that is not admitted
    /// is as its cut left it.
    fn reapply(&self, source: PeerKey, mut contacts: Vec<PeerKey>) -> Result<(), RunError> {
        contacts.sort_unstable();
        let mut done = Ok(());
        for (contact, offer, state) in self.journal.recorded(source) {
            if contacts.binary_search(&contact).is_err() {
                continue;
            }
            let phase = match state {
                MemberState::Offered => RotationPhase::Offered,
                _ => RotationPhase::Moved,
            };
            match self.effects.reapply(source, contact, offer, phase) {
                Err(RotationOfferError::NotActive) if state == MemberState::MovedCut => {}
                applied => done = done.and(rotated(applied)),
            }
        }
        done
    }

    /// Withdraws `contacts` but the `kept` positions, which are sorted.
    fn withdraw(
        &self,
        id: RotationId,
        contacts: &[PeerKey],
        kept: &[usize],
    ) -> Result<(), RunError> {
        let Some(source) = self.source_of(id) else {
            return Ok(());
        };
        let mut done = Ok(());
        for (position, &contact) in contacts.iter().enumerate() {
            if kept.binary_search(&position).is_err() {
                done = done.and(rotated(self.effects.withdraw(source, contact, id)));
            }
        }
        done
    }

    fn remove(
        &self,
        id: RotationId,
        contact: PeerKey,
        close: SessionClose,
    ) -> Result<(), RunError> {
        let Some(source) = self.source_of(id) else {
            return Ok(());
        };
        match self.effects.remove(source, contact, close) {
            Ok(()) | Err(AccessError::Closed) => Ok(()),
            Err(error) => Err(RunError::Effect(EffectError::Access(error))),
        }
    }
}

fn rotated(result: Result<(), RotationOfferError>) -> Result<(), RunError> {
    match result {
        Ok(()) | Err(RotationOfferError::Closed) => Ok(()),
        Err(error) => Err(RunError::Effect(EffectError::Rotation(error))),
    }
}
