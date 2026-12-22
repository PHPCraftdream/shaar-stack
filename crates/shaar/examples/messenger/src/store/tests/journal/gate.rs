//! A [`MemoryDisk`] whose syncs can be held and whose key files can be kept.

use std::io::{self, ErrorKind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use tokio::sync::watch;

use super::within;
use crate::store::disk::memory::{MemoryDisk, MemoryFile, MemoryLock};
use crate::store::disk::{Dir, Disk, DiskFile, LockError, Name};

#[derive(Default)]
pub(super) struct Held {
    /// Syncs that may still pass; `None` lets every one pass.
    permits: Option<usize>,
    /// Key files cannot be removed.
    pub(super) keeps_keys: bool,
}

/// Holds the syncs of a disk and keeps its key files.
#[derive(Clone)]
pub(super) struct Gate {
    held: Arc<(Mutex<Held>, Condvar)>,
    /// Syncs that have come to a closed gate.
    arrived: Arc<watch::Sender<usize>>,
}

impl Gate {
    fn lock(&self) -> MutexGuard<'_, Held> {
        self.held.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn set(&self, change: impl FnOnce(&mut Held)) {
        change(&mut self.lock());
        self.held.1.notify_all();
    }

    pub(super) fn hold(&self) {
        self.set(|held| held.permits = Some(0));
    }

    pub(super) fn pass_one(&self) {
        self.set(|held| held.permits = Some(held.permits.unwrap_or(0) + 1));
    }

    pub(super) fn open(&self) {
        self.set(|held| held.permits = None);
    }

    fn sync(&self) {
        let mut held = self.lock();
        if held.permits == Some(0) {
            self.arrived.send_modify(|arrived| *arrived += 1);
        }
        while held.permits == Some(0) {
            held = self
                .held
                .1
                .wait(held)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if let Some(permits) = &mut held.permits {
            *permits -= 1;
        }
    }

    /// Returns once `count` syncs have come to the closed gate.
    pub(super) async fn arrival(&self, count: usize) {
        let mut arrived = self.arrived.subscribe();
        within(arrived.wait_for(|arrived| *arrived >= count))
            .await
            .expect("the gate lives");
    }
}

/// A [`MemoryDisk`] behind a [`Gate`].
#[derive(Clone)]
pub(super) struct Gated {
    pub(super) disk: MemoryDisk,
    pub(super) gate: Gate,
}

impl Gated {
    pub(super) fn new() -> Self {
        Self {
            disk: MemoryDisk::new(),
            gate: Gate {
                held: Arc::default(),
                arrived: Arc::new(watch::Sender::new(0)),
            },
        }
    }

    fn file(&self, file: io::Result<MemoryFile>) -> io::Result<GatedFile> {
        Ok(GatedFile {
            file: file?,
            gate: self.gate.clone(),
        })
    }
}

pub(super) struct GatedFile {
    file: MemoryFile,
    gate: Gate,
}

impl DiskFile for GatedFile {
    fn size(&mut self) -> io::Result<u64> {
        self.file.size()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.file.write_at(offset, data)
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.gate.sync();
        self.file.sync()
    }
}

impl Disk for Gated {
    type File = GatedFile;
    type Lock = MemoryLock;

    fn lock(&self) -> Result<MemoryLock, LockError> {
        self.disk.lock()
    }

    fn create_new(&self, name: Name) -> io::Result<GatedFile> {
        self.file(self.disk.create_new(name))
    }

    fn open(&self, name: Name) -> io::Result<GatedFile> {
        self.file(self.disk.open(name))
    }

    fn open_write(&self, name: Name) -> io::Result<GatedFile> {
        self.file(self.disk.open_write(name))
    }

    fn remove(&self, name: Name) -> io::Result<()> {
        if matches!(name, Name::Key(_)) && self.gate.lock().keeps_keys {
            return Err(ErrorKind::PermissionDenied.into());
        }
        self.disk.remove(name)
    }

    fn rename(&self, from: Name, to: Name) -> io::Result<()> {
        self.disk.rename(from, to)
    }

    fn sync_dir(&self, dir: Dir) -> io::Result<()> {
        self.disk.sync_dir(dir)
    }

    fn keys_empty(&self) -> io::Result<bool> {
        self.disk.keys_empty()
    }
}
