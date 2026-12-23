//! The writer of the journal: the [`Journal`] of an opened store.
//!
//! [`Journal::append`] numbers the call and queues it. One thread takes everything queued,
//! writes it as one `batch` frame, syncs it and only then publishes its newest revision: an
//! append is durable whole or not at all, and at most one frame is ever unsynced. A batch that
//! outgrows a frame is split between appends. Any failure ends the journal for the run: the
//! queued records are dropped, nothing is tried again and the watch closes.
//!
//! An import is saved as a compaction of its own, all or nothing and of any size.
//!
//! A compaction follows a batch that removed an address, a contact, a conversation or a key
//! label, and one after which the appended bytes exceed the snapshot and [`COMPACT_FLOOR`].
//! Before it the files of removed keys go, and only labels whose files are gone are forgotten.
//! A start compacts where a stopped run owes it, and where it forgot a label.
//!
//! Dropping the journal does not wait: the thread still writes what is queued, then lets go of
//! the store and closes the watch. A process that exits first loses those records, none of
//! which was reported durable. [`FileJournal::close`] waits for the thread.

use std::fmt;
use std::mem;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use tokio::sync::watch;

use super::slots::{self, LogError, Sealer, SlotLog};
use super::{Batch, CodecError, Mirror};
use crate::runtime::data::{Journal, Record, Revision, Saved, StoreError};
use crate::store::disk::Disk;
use crate::store::keys::FileKeys;
use crate::store::vault::OpenError;
use crate::store::{Opened, Store};

/// Appended bytes under which the size alone never compacts (4 MiB).
const COMPACT_FLOOR: u64 = 4 * 1024 * 1024;

impl<D: Disk> Store<D>
where
    D::File: 'static,
{
    /// Reads the journal, removes the key files that its removed addresses left and starts its
    /// writer. A second journal while one still writes is refused as in use. Blocks.
    pub fn journal(&self) -> Result<FileJournal, OpenError> {
        open(Arc::clone(&self.opened), COMPACT_FLOOR)
    }

    /// [`Store::journal`] with another floor of the size rule.
    #[cfg(test)]
    pub(in crate::store) fn journal_over(&self, floor: u64) -> Result<FileJournal, OpenError> {
        open(Arc::clone(&self.opened), floor)
    }
}

#[derive(Default)]
struct Queue {
    appends: Vec<Vec<Record>>,
    /// The newest revision given out.
    revision: Revision,
    /// The journal is dropped: write what is queued and end.
    end: bool,
    /// The writer is gone: nothing more is queued.
    lost: bool,
    /// It ended by a failure.
    failed: bool,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    wake: Condvar,
}

impl Shared {
    // Held for one queue operation, never across a disk call.
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The one writer of a store's journal, until dropped.
struct Claim<D: Disk>(Arc<Opened<D>>);

impl<D: Disk> Claim<D> {
    fn new(opened: Arc<Opened<D>>) -> Option<Self> {
        if opened.writing.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(Self(opened))
        }
    }
}

impl<D: Disk> Drop for Claim<D> {
    fn drop(&mut self) {
        self.0.writing.store(false, Ordering::Release);
    }
}

/// The journal of an opened [`Store`].
pub struct FileJournal {
    shared: Arc<Shared>,
    durable: watch::Receiver<Revision>,
    /// What recovery found, until it is loaded.
    loaded: Mutex<Option<Saved>>,
    torn: bool,
    thread: Option<JoinHandle<()>>,
}

fn open<D: Disk>(opened: Arc<Opened<D>>, floor: u64) -> Result<FileJournal, OpenError>
where
    D::File: 'static,
{
    let claim = Claim::new(opened).ok_or(OpenError::InUse)?;
    let sealer = Sealer::new(&claim.0.unlocked);
    let found = slots::recover(&claim.0.disk, &sealer)?;
    let mut mirror = found.mirror;
    // Those a stopped run left. A label forgotten here is still on disk until a compaction.
    let forgot = purge(&claim.0, &mut mirror);
    let loaded = Mutex::new(Some(mirror.saved()));
    let shared = Arc::new(Shared::default());
    let (sender, durable) = watch::channel(0);
    let writer = Writer {
        shared: Arc::clone(&shared),
        sealer,
        mirror,
        log: Some(found.log),
        snapshot: found.snapshot,
        floor,
        claim,
        durable: sender,
    };
    let owed = found.removed || forgot;
    let thread = thread::Builder::new()
        .name("shaar-journal".to_owned())
        .spawn(move || writer.work(owed))
        .map_err(|_| OpenError::Io)?;
    Ok(FileJournal {
        shared,
        durable,
        loaded,
        torn: found.torn,
        thread: Some(thread),
    })
}

/// Removes the files of the removed keys and, only if all went, forgets their labels; whether
/// it forgot any. A file that stays is tried again at the next compaction and the next start.
fn purge<D: Disk>(opened: &Arc<Opened<D>>, mirror: &mut Mirror) -> bool {
    let keys = FileKeys::new(Arc::clone(opened));
    let labels = !mirror.removed_keys().is_empty();
    if keys.purge(mirror.removed_keys()).is_err() {
        return false;
    }
    mirror.retain_removed_keys(|_| false);
    labels
}

impl FileJournal {
    /// Whether recovery cut a torn last batch off.
    pub fn torn(&self) -> bool {
        self.torn
    }

    /// Writes what is queued, ends the writer and waits for it: an error when a record was not
    /// saved, now or earlier. Blocks: run it off the async executor.
    pub fn close(mut self) -> Result<(), StoreError> {
        self.stop();
        let joined = self.thread.take().map(JoinHandle::join);
        match joined {
            Some(Ok(())) if !self.shared.queue().failed => Ok(()),
            _ => Err(StoreError::Failed),
        }
    }

    /// The appends that wait for the writer.
    #[cfg(test)]
    pub(in crate::store) fn queued(&self) -> usize {
        self.shared.queue().appends.len()
    }

    fn stop(&self) {
        self.shared.queue().end = true;
        self.shared.wake.notify_one();
    }
}

impl Drop for FileJournal {
    fn drop(&mut self) {
        self.stop();
    }
}

impl fmt::Debug for FileJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileJournal { .. }")
    }
}

impl Journal for FileJournal {
    /// What recovery found; it is handed over once.
    async fn load(&self) -> Result<Saved, StoreError> {
        let mut loaded = self.loaded.lock().unwrap_or_else(PoisonError::into_inner);
        loaded.take().ok_or(StoreError::Failed)
    }

    fn append(&self, records: Vec<Record>) -> Revision {
        let mut queue = self.shared.queue();
        if !records.is_empty() {
            queue.revision += 1;
            if !queue.lost {
                queue.appends.push(records);
                self.shared.wake.notify_one();
            }
        }
        queue.revision
    }

    fn durable(&self) -> watch::Receiver<Revision> {
        self.durable.clone()
    }

    /// Returns once the writer has ended and let its share of the store go.
    async fn finish(self) {
        // Only the writer holds a sender, so nothing else can keep the watch open.
        let mut durable = self.durable.clone();
        drop(self);
        while durable.changed().await.is_ok() {}
    }
}

/// What the writer thread owns.
struct Writer<D: Disk> {
    shared: Arc<Shared>,
    sealer: Sealer,
    mirror: Mirror,
    /// `None` only after a compaction that failed.
    log: Option<SlotLog<D::File>>,
    /// Bytes of the slot up to the end of its snapshot.
    snapshot: u64,
    floor: u64,
    claim: Claim<D>,
    /// The last field, so that the watch closes only after the share of the store is let go,
    /// also when the thread panics.
    durable: watch::Sender<Revision>,
}

// Also after a panic: no record stays queued.
impl<D: Disk> Drop for Writer<D> {
    fn drop(&mut self) {
        let mut queue = self.shared.queue();
        queue.lost = true;
        queue.failed |= thread::panicking();
        queue.appends = Vec::new();
    }
}

impl<D: Disk> Writer<D> {
    fn work(mut self, owed: bool) {
        if self.run(owed).is_err() {
            self.shared.queue().failed = true;
        }
    }

    fn run(&mut self, owed: bool) -> Result<(), LogError> {
        if owed || self.outgrown() {
            self.compact()?;
        }
        let mut taken = Vec::new();
        loop {
            let newest = {
                let mut queue = self.shared.queue();
                while queue.appends.is_empty() && !queue.end {
                    queue = self
                        .shared
                        .wake
                        .wait(queue)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                if queue.appends.is_empty() {
                    return Ok(());
                }
                mem::swap(&mut queue.appends, &mut taken);
                queue.revision
            };
            self.save(&mut taken, newest)?;
        }
    }

    /// Writes the taken appends, numbered one after another up to `newest`.
    fn save(&mut self, taken: &mut Vec<Vec<Record>>, newest: Revision) -> Result<(), LogError> {
        // Counts the append before the current one.
        let before = newest - taken.len() as Revision;
        let mut batch = Batch::default();
        let mut removed = false;
        for (revision, mut records) in (before..).zip(taken.drain(..)) {
            if let [Record::Import(_)] = records.as_slice()
                && let Some(Record::Import(snapshot)) = records.pop()
            {
                // What came before is saved first; then the import as a whole new slot.
                self.flush(mem::take(&mut batch))?;
                self.durable.send_replace(revision);
                self.mirror.import(snapshot)?;
                self.compact()?;
                self.durable.send_replace(revision + 1);
                continue;
            }
            let changes = self.mirror.append(records)?;
            if !batch.push(&changes) {
                self.flush(mem::take(&mut batch))?;
                self.durable.send_replace(revision);
                // An empty batch takes every append.
                if !batch.push(&changes) {
                    return Err(CodecError::TooLarge.into());
                }
            }
            removed |= changes.removes();
        }
        self.flush(batch)?;
        self.durable.send_replace(newest);
        if removed || self.outgrown() {
            self.compact()?;
        }
        Ok(())
    }

    /// One frame and its sync; a batch without changes needs neither.
    fn flush(&mut self, batch: Batch) -> Result<(), LogError> {
        if batch.is_empty() {
            return Ok(());
        }
        let log = self.log.as_mut().ok_or(LogError::Lost)?;
        log.append(&self.sealer, &batch.finish())?;
        log.sync()
    }

    fn outgrown(&self) -> bool {
        self.log
            .as_ref()
            .is_some_and(|log| log.end() - self.snapshot > self.snapshot.max(self.floor))
    }

    /// Called only when every change of the copy is durable, so removed keys may go.
    fn compact(&mut self) -> Result<(), LogError> {
        purge(&self.claim.0, &mut self.mirror);
        let log = self.log.take().ok_or(LogError::Lost)?;
        let log = slots::compact(&self.claim.0.disk, &self.sealer, log, &mut self.mirror)?;
        self.snapshot = log.end();
        self.log = Some(log);
        Ok(())
    }
}
