//! A disk in memory with a crash model, for tests.
//!
//! Every file keeps its synced content and the changes made since; every folder its synced
//! entries and the changes of them made since. [`MemoryDisk::crash`] is the disk a restart
//! would find. A failed sync makes nothing durable, then or later, as Linux may: the content
//! and the entries stay readable, and a stop may or may not keep them. The changing calls
//! (create, write, set length, sync, remove, rename, folder sync) are counted, so that a test
//! can stop or fail any one of them.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{Dir, Disk, DiskFile, LockError, Name};

/// Most open entry changes that [`MemoryDisk::entry_choices`] enumerates.
const MAX_CHOSEN_CHANGES: usize = 12;
/// Most ways that [`MemoryDisk::data_choices`] enumerates.
const MAX_DATA_CHOICES: usize = 4096;

/// What a stop leaves of the data that was not synced.
#[derive(Clone, Copy, Debug)]
pub enum Unsynced {
    /// Nothing: the synced content.
    Lost,
    /// The changes of each file in order, cut after this many written bytes.
    Prefix(usize),
    /// The new lengths, with zeros where new data was to extend the file.
    Zeroed,
    /// The new lengths; this many of the first written bytes are absent, zeros where they
    /// extend the file, and the later ones are written.
    ZeroHead(usize),
    /// Everything.
    Applied,
}

/// What a stop leaves of the folder entries.
#[derive(Clone, Copy, Debug)]
pub enum Entries {
    /// The synced entries: new files vanish, removed and renamed ones come back.
    Lost,
    /// The synced entries and, of the changes not known to be durable in their order, those
    /// whose bit is set.
    Only(u64),
    /// The entries as they are now.
    Kept,
}

/// A call that a test can put something in front of.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Call {
    /// Opening this file for reading.
    Open(Name),
    /// Any rename.
    Rename,
}

type Hook = Box<dyn FnOnce() + Send>;

enum Change {
    Write { at: usize, data: Vec<u8> },
    Resize(usize),
}

/// One change of a folder; a rename is one change.
enum EntryChange {
    Create(Name, usize),
    Remove(Name),
    Rename(Name, Name, usize),
}

impl EntryChange {
    fn dir(&self) -> Dir {
        match self {
            Self::Create(name, _) | Self::Remove(name) | Self::Rename(_, name, _) => name.dir(),
        }
    }

    /// The names it changes; one of them twice where it is only one.
    fn names(&self) -> [Name; 2] {
        match *self {
            Self::Create(name, _) | Self::Remove(name) => [name, name],
            Self::Rename(from, to, _) => [from, to],
        }
    }

    fn inode(&self) -> Option<usize> {
        match *self {
            Self::Create(_, inode) | Self::Rename(_, _, inode) => Some(inode),
            Self::Remove(_) => None,
        }
    }

    fn apply(&self, entries: &mut BTreeMap<Name, usize>) {
        match *self {
            Self::Create(name, inode) => {
                entries.insert(name, inode);
            }
            Self::Remove(name) => {
                entries.remove(&name);
            }
            Self::Rename(from, to, inode) => {
                entries.remove(&from);
                entries.insert(to, inode);
            }
        }
    }
}

#[derive(Default)]
struct Inode {
    synced: Vec<u8>,
    now: Vec<u8>,
    pending: Vec<Change>,
}

impl Inode {
    /// Whether the content is not known to be on the disk.
    fn unsettled(&self) -> bool {
        !self.pending.is_empty() || self.now != self.synced
    }

    fn after(&self, unsynced: Unsynced) -> Vec<u8> {
        match unsynced {
            Unsynced::Lost => self.synced.clone(),
            Unsynced::Prefix(bytes) => self.replay(0, bytes),
            Unsynced::Zeroed => self.replay(usize::MAX, usize::MAX),
            Unsynced::ZeroHead(bytes) => self.replay(bytes, usize::MAX),
            Unsynced::Applied => self.now.clone(),
        }
    }

    /// The synced content with the pending changes: the first `hole` written bytes only
    /// extend the file, and the replay ends after `keep` written bytes.
    fn replay(&self, mut hole: usize, mut keep: usize) -> Vec<u8> {
        let mut content = self.synced.clone();
        for change in &self.pending {
            match change {
                Change::Resize(len) => content.resize(*len, 0),
                Change::Write { at, data } => {
                    let take = data.len().min(keep);
                    if take > 0 {
                        let skip = hole.min(take);
                        content.resize(content.len().max(at + take), 0);
                        write(&mut content, at + skip, &data[skip..take]);
                        hole -= skip;
                    }
                    keep -= take;
                    if take < data.len() {
                        break;
                    }
                }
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
    /// Entry changes that the next folder sync makes durable.
    unsynced: Vec<EntryChange>,
    /// Entry changes whose folder sync failed: no later sync makes them durable.
    dropped: Vec<EntryChange>,
    hooks: Vec<(Call, Hook)>,
    locked: bool,
    operations: u64,
    stop_at: Option<u64>,
    failure: Option<(u64, io::ErrorKind)>,
    read_only: bool,
}

/// Why a changing call does not happen; `failed` is an injected failure, which leaves a part
/// of a write and drops what a sync was to make durable.
struct Fault {
    kind: io::ErrorKind,
    failed: bool,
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
                failed: false,
            });
        }
        self.operations += 1;
        if self.stop_at.is_some_and(|last| self.operations > last) {
            return Err(Fault {
                kind: io::ErrorKind::Other,
                failed: false,
            });
        }
        match self.failure {
            Some((at, kind)) if at == self.operations => Err(Fault { kind, failed: true }),
            _ => Ok(()),
        }
    }

    fn inode(&self, name: Name) -> io::Result<usize> {
        self.entries
            .get(&name)
            .copied()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn change(&mut self, change: EntryChange) {
        change.apply(&mut self.entries);
        self.unsynced.push(change);
    }

    /// The entry changes a stop may or may not keep, the older ones first.
    fn open_changes(&self) -> impl Iterator<Item = &EntryChange> {
        self.dropped.iter().chain(&self.unsynced)
    }

    /// The files with content to choose: those some entry can still name.
    fn unsettled(&self) -> Vec<usize> {
        let named: BTreeSet<usize> = self
            .entries
            .values()
            .chain(self.synced.values())
            .copied()
            .chain(self.open_changes().filter_map(EntryChange::inode))
            .collect();
        named
            .into_iter()
            .filter(|&inode| self.files[inode].unsettled())
            .collect()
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

    /// Fails the `nth` changing call from now, 1 being the next; a failed write is torn and a
    /// failed sync drops what was pending.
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

    /// The entry changes that a stop may or may not keep.
    pub fn unsynced_entries(&self) -> usize {
        state(&self.shared).open_changes().count()
    }

    /// Every way a stop can leave the folder entries: each subset of those changes, and the
    /// entries as they are.
    pub fn entry_choices(&self) -> impl Iterator<Item = Entries> + use<> {
        let changes = self.unsynced_entries();
        assert!(changes <= MAX_CHOSEN_CHANGES, "too many changes to choose");
        (0..1_u64 << changes)
            .map(Entries::Only)
            .chain([Entries::Kept])
    }

    /// Every way to give each file whose content is not known to be durable one of `kinds`,
    /// for [`MemoryDisk::crash_each`].
    pub fn data_choices(&self, kinds: &[Unsynced]) -> Vec<Vec<Unsynced>> {
        let files = state(&self.shared).unsettled().len();
        let mut choices = vec![Vec::new()];
        for _ in 0..files {
            assert!(
                choices.len() * kinds.len() <= MAX_DATA_CHOICES,
                "too many files to choose for"
            );
            choices = choices
                .iter()
                .flat_map(|chosen| {
                    kinds.iter().map(move |&kind| {
                        let mut longer = chosen.clone();
                        longer.push(kind);
                        longer
                    })
                })
                .collect();
        }
        choices
    }

    /// The disk a restart finds: a new one, unlocked, with everything on it durable.
    pub fn crash(&self, unsynced: Unsynced, entries: Entries) -> Self {
        let state = state(&self.shared);
        let files = state.files.iter().map(|inode| inode.after(unsynced));
        Self::restarted(&state, files.collect(), entries)
    }

    /// As [`MemoryDisk::crash`], with what is left of each file chosen for itself: `data` is
    /// one of [`MemoryDisk::data_choices`].
    pub fn crash_each(&self, data: &[Unsynced], entries: Entries) -> Self {
        let state = state(&self.shared);
        let unsettled = state.unsettled();
        assert_eq!(unsettled.len(), data.len(), "a choice for each such file");
        let mut files: Vec<Vec<u8>> = state
            .files
            .iter()
            .map(|inode| inode.synced.clone())
            .collect();
        for (&inode, &unsynced) in unsettled.iter().zip(data) {
            files[inode] = state.files[inode].after(unsynced);
        }
        Self::restarted(&state, files, entries)
    }

    fn restarted(state: &State, files: Vec<Vec<u8>>, entries: Entries) -> Self {
        let mut kept = state.synced.clone();
        match entries {
            Entries::Lost => {}
            Entries::Kept => kept.clone_from(&state.entries),
            Entries::Only(mask) => {
                for (bit, change) in state.open_changes().take(64).enumerate() {
                    if (mask >> bit) & 1 == 1 {
                        change.apply(&mut kept);
                    }
                }
            }
        }
        let files = files.into_iter().map(|content| Inode {
            synced: content.clone(),
            now: content,
            pending: Vec::new(),
        });
        Self {
            shared: Arc::new(Mutex::new(State {
                files: files.collect(),
                entries: kept.clone(),
                synced: kept,
                ..State::default()
            })),
        }
    }

    /// Runs `hook` once, just before the next `call`.
    pub fn before(&self, call: Call, hook: impl FnOnce() + Send + 'static) {
        state(&self.shared).hooks.push((call, Box::new(hook)));
    }

    fn run_hook(&self, call: Call) {
        let hook = {
            let mut state = state(&self.shared);
            let at = state.hooks.iter().position(|(on, _)| *on == call);
            at.map(|at| state.hooks.remove(at).1)
        };
        // Outside the guard: a hook uses the disk.
        if let Some(hook) = hook {
            hook();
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
            Err(fault) if fault.failed => &data[..data.len() / 2],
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
        // As Windows, which flushes no read handle.
        self.writable()?;
        let mut state = state(&self.shared);
        let step = state.step();
        let inode = &mut state.files[self.inode];
        match &step {
            Ok(()) => {
                inode.synced = inode.replay(0, usize::MAX);
                inode.pending.clear();
            }
            // Readable still, and never to be made durable by a later sync.
            Err(fault) if fault.failed => inode.pending.clear(),
            Err(_) => {}
        }
        step.map_err(io::Error::from)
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
        state.change(EntryChange::Create(name, inode));
        Ok(self.file(inode, true))
    }

    fn open(&self, name: Name) -> io::Result<MemoryFile> {
        self.run_hook(Call::Open(name));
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
        state.change(EntryChange::Remove(name));
        Ok(())
    }

    fn rename(&self, from: Name, to: Name) -> io::Result<()> {
        self.run_hook(Call::Rename);
        let mut state = state(&self.shared);
        let inode = state.inode(from)?;
        state.step()?;
        state.change(EntryChange::Rename(from, to, inode));
        Ok(())
    }

    fn sync_dir(&self, dir: Dir) -> io::Result<()> {
        let mut state = state(&self.shared);
        let step = state.step();
        let State {
            synced,
            unsynced,
            dropped,
            ..
        } = &mut *state;
        if matches!(step, Ok(()) | Err(Fault { failed: true, .. })) {
            let (here, elsewhere): (Vec<_>, Vec<_>) = std::mem::take(unsynced)
                .into_iter()
                .partition(|change| change.dir() == dir);
            *unsynced = elsewhere;
            if step.is_ok() {
                for change in &here {
                    change.apply(synced);
                }
                // A dropped change whose every name is durably changed again cannot return.
                dropped.retain(|old| {
                    !old.names()
                        .iter()
                        .all(|name| here.iter().any(|new| new.names().contains(name)))
                });
            } else {
                dropped.extend(here);
            }
        }
        step.map_err(io::Error::from)
    }

    fn keys_empty(&self) -> io::Result<bool> {
        let state = state(&self.shared);
        Ok(!state.entries.keys().any(|name| name.dir() == Dir::Keys))
    }
}
