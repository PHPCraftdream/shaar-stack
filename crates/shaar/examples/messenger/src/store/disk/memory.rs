//! A disk in memory with a crash model, for tests.
//!
//! Every file keeps its synced content and the changes made since; every folder its synced
//! entries and its current ones. [`MemoryDisk::crash`] is the disk a restart would find.
//! The changing calls (create, write, set length, sync, remove, rename, folder sync) are
//! counted, so that a test can stop or fail any one of them.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{Dir, Disk, DiskFile, LockError, Name};

/// What a stop leaves of the data that was not synced.
#[derive(Clone, Copy, Debug)]
pub enum Unsynced {
    /// Nothing: the synced content.
    Lost,
    /// The changes of each file in order, cut after this many written bytes.
    Prefix(usize),
    /// The new lengths, with zeros where new data was to extend the file.
    Zeroed,
    /// Everything.
    Applied,
}

/// What a stop leaves of the folder entries that were not synced.
#[derive(Clone, Copy, Debug)]
pub enum Entries {
    /// The synced entries: new files vanish, removed and renamed ones come back.
    Lost,
    /// The current entries.
    Kept,
}

enum Change {
    Write { at: usize, data: Vec<u8> },
    Resize(usize),
}

#[derive(Default)]
struct Inode {
    synced: Vec<u8>,
    now: Vec<u8>,
    pending: Vec<Change>,
}

impl Inode {
    fn after(&self, unsynced: Unsynced) -> Vec<u8> {
        let mut budget = match unsynced {
            Unsynced::Lost => return self.synced.clone(),
            Unsynced::Applied => return self.now.clone(),
            Unsynced::Prefix(bytes) => Some(bytes),
            Unsynced::Zeroed => None,
        };
        let mut content = self.synced.clone();
        for change in &self.pending {
            match change {
                Change::Resize(len) => content.resize(*len, 0),
                Change::Write { at, data } => match &mut budget {
                    None => content.resize(content.len().max(at + data.len()), 0),
                    Some(left) => {
                        let take = data.len().min(*left);
                        if take > 0 {
                            write(&mut content, *at, &data[..take]);
                        }
                        *left -= take;
                        if take < data.len() {
                            break;
                        }
                    }
                },
            }
        }
        content
    }
}

fn write(content: &mut Vec<u8>, at: usize, data: &[u8]) {
    content.resize(content.len().max(at + data.len()), 0);
    content[at..at + data.len()].copy_from_slice(data);
}

#[derive(Default)]
struct State {
    files: Vec<Inode>,
    entries: BTreeMap<Name, usize>,
    synced: BTreeMap<Name, usize>,
    locked: bool,
    operations: u64,
    stop_at: Option<u64>,
    failure: Option<(u64, io::ErrorKind)>,
    read_only: bool,
}

/// Why a changing call does not happen; `torn` leaves a part of a write behind.
struct Fault {
    kind: io::ErrorKind,
    torn: bool,
}

impl From<Fault> for io::Error {
    fn from(fault: Fault) -> Self {
        fault.kind.into()
    }
}

impl State {
    fn step(&mut self) -> Result<(), Fault> {
        if self.read_only {
            return Err(Fault {
                kind: io::ErrorKind::PermissionDenied,
                torn: false,
            });
        }
        self.operations += 1;
        if self.stop_at.is_some_and(|last| self.operations > last) {
            return Err(Fault {
                kind: io::ErrorKind::Other,
                torn: false,
            });
        }
        match self.failure {
            Some((at, kind)) if at == self.operations => Err(Fault { kind, torn: true }),
            _ => Ok(()),
        }
    }

    fn inode(&self, name: Name) -> io::Result<usize> {
        self.entries
            .get(&name)
            .copied()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
}

fn state(shared: &Mutex<State>) -> MutexGuard<'_, State> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The fake disk; its clones are the same disk.
#[derive(Clone, Default)]
pub struct MemoryDisk {
    shared: Arc<Mutex<State>>,
}

impl MemoryDisk {
    /// An empty state folder.
    pub fn new() -> Self {
        Self::default()
    }

    /// The changing calls made so far.
    pub fn operations(&self) -> u64 {
        state(&self.shared).operations
    }

    /// Lets `more` changing calls happen; every later one fails, as after a stop.
    pub fn stop_after(&self, more: u64) {
        let mut state = state(&self.shared);
        state.stop_at = Some(state.operations + more);
    }

    /// Fails the `nth` changing call from now, 1 being the next; a failed write is torn.
    pub fn fail_nth(&self, nth: u64, kind: io::ErrorKind) {
        let mut state = state(&self.shared);
        state.failure = Some((state.operations + nth, kind));
    }

    /// Makes every changing call fail as on a read-only file system.
    pub fn set_read_only(&self, read_only: bool) {
        state(&self.shared).read_only = read_only;
    }

    /// The most written bytes of one file that are not synced: the bound of
    /// [`Unsynced::Prefix`] cuts worth trying.
    pub fn unsynced_bytes(&self) -> usize {
        let state = state(&self.shared);
        let written = |inode: &Inode| {
            let lengths = inode.pending.iter().map(|change| match change {
                Change::Write { data, .. } => data.len(),
                Change::Resize(_) => 0,
            });
            lengths.sum::<usize>()
        };
        state.files.iter().map(written).max().unwrap_or(0)
    }

    /// The disk a restart finds: a new one, unlocked, with everything on it durable.
    pub fn crash(&self, unsynced: Unsynced, entries: Entries) -> Self {
        let state = state(&self.shared);
        let files = state.files.iter().map(|inode| {
            let content = inode.after(unsynced);
            Inode {
                synced: content.clone(),
                now: content,
                pending: Vec::new(),
            }
        });
        let kept = match entries {
            Entries::Lost => &state.synced,
            Entries::Kept => &state.entries,
        };
        Self {
            shared: Arc::new(Mutex::new(State {
                files: files.collect(),
                entries: kept.clone(),
                synced: kept.clone(),
                ..State::default()
            })),
        }
    }

    fn file(&self, inode: usize, writable: bool) -> MemoryFile {
        MemoryFile {
            shared: Arc::clone(&self.shared),
            inode,
            writable,
        }
    }
}

/// The lock of a [`MemoryDisk`].
pub struct MemoryLock {
    shared: Arc<Mutex<State>>,
}

impl Drop for MemoryLock {
    fn drop(&mut self) {
        state(&self.shared).locked = false;
    }
}

/// An open file of a [`MemoryDisk`].
pub struct MemoryFile {
    shared: Arc<Mutex<State>>,
    inode: usize,
    writable: bool,
}

impl MemoryFile {
    fn writable(&self) -> io::Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
}

fn index(value: u64) -> io::Result<usize> {
    usize::try_from(value).map_err(|_| io::ErrorKind::InvalidInput.into())
}

impl DiskFile for MemoryFile {
    fn size(&mut self) -> io::Result<u64> {
        Ok(state(&self.shared).files[self.inode].now.len() as u64)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let state = state(&self.shared);
        let content = &state.files[self.inode].now;
        let from = index(offset)?.min(content.len());
        let read = buf.len().min(content.len() - from);
        buf[..read].copy_from_slice(&content[from..from + read]);
        Ok(read)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.writable()?;
        let at = index(offset)?;
        let mut state = state(&self.shared);
        let step = state.step();
        let done = match &step {
            Ok(()) => data,
            Err(fault) if fault.torn => &data[..data.len() / 2],
            Err(_) => &[],
        };
        if !done.is_empty() {
            let inode = &mut state.files[self.inode];
            write(&mut inode.now, at, done);
            inode.pending.push(Change::Write {
                at,
                data: done.to_vec(),
            });
        }
        step.map_err(io::Error::from)
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.writable()?;
        let len = index(len)?;
        let mut state = state(&self.shared);
        state.step()?;
        let inode = &mut state.files[self.inode];
        inode.now.resize(len, 0);
        inode.pending.push(Change::Resize(len));
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        let mut state = state(&self.shared);
        state.step()?;
        let inode = &mut state.files[self.inode];
        inode.synced.clone_from(&inode.now);
        inode.pending.clear();
        Ok(())
    }
}

impl Disk for MemoryDisk {
    type File = MemoryFile;
    type Lock = MemoryLock;

    fn lock(&self) -> Result<MemoryLock, LockError> {
        let mut state = state(&self.shared);
        if state.locked {
            return Err(LockError::InUse);
        }
        state.locked = true;
        Ok(MemoryLock {
            shared: Arc::clone(&self.shared),
        })
    }

    fn create_new(&self, name: Name) -> io::Result<MemoryFile> {
        let mut state = state(&self.shared);
        if state.entries.contains_key(&name) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state.step()?;
        let inode = state.files.len();
        state.files.push(Inode::default());
        state.entries.insert(name, inode);
        Ok(self.file(inode, true))
    }

    fn open(&self, name: Name) -> io::Result<MemoryFile> {
        let inode = state(&self.shared).inode(name)?;
        Ok(self.file(inode, false))
    }

    fn open_write(&self, name: Name) -> io::Result<MemoryFile> {
        let inode = state(&self.shared).inode(name)?;
        Ok(self.file(inode, true))
    }

    fn remove(&self, name: Name) -> io::Result<()> {
        let mut state = state(&self.shared);
        state.inode(name)?;
        state.step()?;
        state.entries.remove(&name);
        Ok(())
    }

    fn rename(&self, from: Name, to: Name) -> io::Result<()> {
        let mut state = state(&self.shared);
        let inode = state.inode(from)?;
        state.step()?;
        state.entries.remove(&from);
        state.entries.insert(to, inode);
        Ok(())
    }

    fn sync_dir(&self, dir: Dir) -> io::Result<()> {
        let mut state = state(&self.shared);
        state.step()?;
        let State {
            entries, synced, ..
        } = &mut *state;
        synced.retain(|name, _| name.dir() != dir);
        let current = entries.iter().filter(|(name, _)| name.dir() == dir);
        synced.extend(current.map(|(name, inode)| (*name, *inode)));
        Ok(())
    }

    fn keys_empty(&self) -> io::Result<bool> {
        let state = state(&self.shared);
        Ok(!state.entries.keys().any(|name| name.dir() == Dir::Keys))
    }
}
