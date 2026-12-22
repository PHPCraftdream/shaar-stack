//! The slot files: recovery after every cut and changed byte, unwritten and moved frames,
//! versions, both slots, and a stop or a failure at each step of a compaction and a recovery.

use std::io::{self, ErrorKind};
use std::mem;
use std::sync::{Arc, Mutex};

use shaar::identity::KeyCost;
use zeroize::Zeroizing;

use crate::core::contacts::ConversationId;
use crate::core::proto::{MessageId, MessageText};
use crate::runtime::data::{History, Record};
use crate::store::disk::memory::{Entries, MemoryDisk, MemoryFile, MemoryLock, Unsynced};
use crate::store::disk::{Dir, Disk, DiskFile, LockError, Name, Slot};
use crate::store::journal::frame::{FRAME_HEAD, FRAMING, HEADER_LEN, MAX_FRAME, WORDS};
use crate::store::journal::slots::{
    LogError, MAX_SLOT, Sealer, SlotLog, compact, initialize, recover,
};
use crate::store::journal::{Batch, CodecError, Mirror, PAD_BYTES};
use crate::store::seal::{self, NoRandom};
use crate::store::vault::{self, OpenError};

const A: Name = Name::Slot(Slot::A);
const B: Name = Name::Slot(Slot::B);
/// The frame of a small text.
const SMALL: usize = FRAMING + PAD_BYTES;
/// Where the version of a header is.
const VERSION_AT: usize = 8;
/// More changing calls than a compaction or a recovery of a small store makes.
const MOST_STEPS: u64 = 32;
/// What a stop may leave of unsynced data.
const UNSYNCED: [Unsynced; 10] = [
    Unsynced::Lost,
    Unsynced::Prefix(1),
    Unsynced::Prefix(HEADER_LEN),
    Unsynced::Prefix(100),
    Unsynced::Prefix(700),
    Unsynced::Zeroed,
    Unsynced::ZeroHead(WORDS),
    Unsynced::ZeroHead(HEADER_LEN),
    Unsynced::ZeroHead(100),
    Unsynced::Applied,
];

fn sealer() -> Sealer {
    Sealer {
        key: Zeroizing::new([5; 32]),
        vault_id: [9; 16],
        random: seal::os_random,
    }
}

fn message(number: u64, text: &str) -> Record {
    let id = MessageId::from_bytes(u128::from(number).to_be_bytes());
    let text = MessageText::new(text).unwrap();
    History::default()
        .insert_incoming(ConversationId::new(1), id, number, text)
        .unwrap()
}

/// The numbers of the messages held.
fn held(mirror: &Mirror) -> Vec<u64> {
    let saved = mirror.saved();
    let entries = saved.history.entries(ConversationId::new(1));
    entries.map(|entry| entry.time).collect()
}

/// Appends one record as a batch of its own and syncs it.
fn write(log: &mut SlotLog<MemoryFile>, sealer: &Sealer, mirror: &mut Mirror, record: Record) {
    let changes = mirror.append(vec![record]).unwrap();
    let mut batch = Batch::default();
    assert!(batch.push(&changes));
    log.append(sealer, &batch.finish()).unwrap();
    log.sync().unwrap();
}

/// A new store whose first slot holds these messages as batches.
fn written_with(sealer: &Sealer, count: u64, text: &str) -> MemoryDisk {
    let disk = MemoryDisk::new();
    initialize(&disk, sealer).unwrap();
    disk.sync_dir(Dir::Root).unwrap();
    let mut open = recover(&disk, sealer).unwrap();
    for number in 1..=count {
        let record = message(number, text);
        write(&mut open.log, sealer, &mut open.mirror, record);
    }
    disk
}

fn written(sealer: &Sealer, count: u64) -> MemoryDisk {
    written_with(sealer, count, "hello")
}

fn bytes(disk: &MemoryDisk, name: Name) -> Option<Vec<u8>> {
    let size = disk.open(name).ok()?.size().unwrap();
    let mut bytes = vec![0; usize::try_from(size).unwrap()];
    let read = disk.read_into(name, &mut bytes).unwrap();
    assert_eq!(read, Some(bytes.len()));
    Some(bytes)
}

/// A disk with exactly these slot files, durable.
fn disk_of(a: Option<&[u8]>, b: Option<&[u8]>) -> MemoryDisk {
    let disk = MemoryDisk::new();
    for (name, content) in [(A, a), (B, b)] {
        if let Some(content) = content {
            disk.write_new(name, content).unwrap();
        }
    }
    disk.sync_dir(Dir::Root).unwrap();
    disk
}

/// The messages that recovery finds and whether it cut a torn tail.
fn read(disk: &MemoryDisk, sealer: &Sealer) -> Result<(Vec<u64>, bool), OpenError> {
    recover(disk, sealer).map(|found| (held(&found.mirror), found.torn))
}

/// Recovery refuses these slots and changes nothing.
fn refused(a: &[u8], b: &[u8], sealer: &Sealer, why: OpenError) {
    let disk = disk_of(Some(a), Some(b));
    let before = disk.operations();
    assert_eq!(read(&disk, sealer), Err(why));
    assert_eq!(disk.operations(), before, "nothing may be touched");
}

#[test]
fn a_new_store_recovers_empty_and_keeps_what_is_appended() {
    let disk = MemoryDisk::new();
    let cost = KeyCost {
        memory_kib: 8,
        passes: 1,
        lanes: 1,
    };
    let unlocked = vault::create(&disk, None, cost, |unlocked| {
        Ok(initialize(&disk, &Sealer::new(unlocked))?)
    })
    .unwrap();
    let sealer = Sealer::new(&unlocked);
    let mut open = recover(&disk, &sealer).unwrap();
    assert!(open.mirror.saved().model.is_none() && !open.torn);
    assert_eq!(held(&open.mirror), Vec::<u64>::new());
    assert_eq!((open.log.slot(), open.log.generation()), (Slot::A, 1));
    assert_eq!(bytes(&disk, B), Some(Vec::new()));
    let record = message(1, "kept");
    write(&mut open.log, &sealer, &mut open.mirror, record);
    assert_eq!(open.log.end(), (HEADER_LEN + 2 * SMALL) as u64);

    let after = disk.crash(Unsynced::Lost, Entries::Lost);
    assert_eq!(read(&after, &sealer), Ok((vec![1], false)));
}

#[test]
fn every_cut_of_a_slot_is_a_torn_tail_or_no_snapshot() {
    let sealer = sealer();
    let full = bytes(&written(&sealer, 2), A).unwrap();
    assert_eq!(full.len(), HEADER_LEN + 3 * SMALL);
    let snapshot = HEADER_LEN + SMALL;
    for length in 0..snapshot {
        refused(&full[..length], &[], &sealer, OpenError::Damaged);
    }
    for length in snapshot..=full.len() {
        let batches = (length - snapshot) / SMALL;
        let boundary = snapshot + batches * SMALL;
        let expected: Vec<u64> = (1..=batches as u64).collect();
        let disk = disk_of(Some(&full[..length]), Some(&[]));
        let torn = length != boundary;
        assert_eq!(
            read(&disk, &sealer),
            Ok((expected.clone(), torn)),
            "{length}"
        );
        assert_eq!(bytes(&disk, A).unwrap(), full[..boundary], "{length}");
        // The tail is gone: it reads clean now.
        assert_eq!(read(&disk, &sealer), Ok((expected, false)), "{length}");
    }
}

#[test]
fn an_unfilled_tail_of_zeros_is_torn_up_to_one_frame() {
    let sealer = sealer();
    let full = bytes(&written(&sealer, 1), A).unwrap();
    for zeros in [1, FRAME_HEAD, SMALL, MAX_FRAME] {
        let long = [&full[..], &vec![0; zeros]].concat();
        let disk = disk_of(Some(&long), Some(&[]));
        assert_eq!(read(&disk, &sealer), Ok((vec![1], true)), "{zeros}");
        assert_eq!(bytes(&disk, A).unwrap(), full);
    }
    // More than one frame cannot be one unfinished write.
    let long = [&full[..], &vec![0; MAX_FRAME + 1]].concat();
    refused(&long, &[], &sealer, OpenError::Damaged);
    // Both length words unwritten, the rest of the head there.
    let mut part = [&full[..], &[0; SMALL]].concat();
    part[full.len() + FRAME_HEAD - 1] = 1;
    let disk = disk_of(Some(&part), Some(&[]));
    assert_eq!(read(&disk, &sealer), Ok((vec![1], true)));
    // Words that no split of a writer's leaves.
    for at in [0, WORDS - 1] {
        let mut wrong = [&full[..], &[0; SMALL]].concat();
        wrong[full.len() + at] = 1;
        refused(&wrong, &[], &sealer, OpenError::Damaged);
    }
}

#[test]
fn a_last_frame_with_one_side_of_a_page_boundary_missing_is_torn() {
    let sealer = sealer();
    // The first side missing, as a stop can leave an append that was not synced.
    let disk = written(&sealer, 1);
    let mut open = recover(&disk, &sealer).unwrap();
    let changes = open.mirror.append(vec![message(2, "hello")]).unwrap();
    let mut batch = Batch::default();
    assert!(batch.push(&changes));
    open.log.append(&sealer, &batch.finish()).unwrap();
    let full = bytes(&disk, A).unwrap();
    for split in 1..=SMALL {
        let after = disk.crash(Unsynced::ZeroHead(split), Entries::Lost);
        let expected = if bytes(&after, A).as_ref() == Some(&full) {
            (vec![1, 2], false)
        } else {
            (vec![1], true)
        };
        assert_eq!(read(&after, &sealer), Ok(expected), "{split}");
    }
    // The second side missing.
    let last = full.len() - SMALL;
    for split in 1..SMALL {
        let mut left = full.clone();
        left[last + split..].fill(0);
        let expected = if left == full {
            (vec![1, 2], false)
        } else {
            (vec![1], true)
        };
        let disk = disk_of(Some(&left), Some(&[]));
        assert_eq!(read(&disk, &sealer), Ok(expected), "{split}");
    }
}

#[test]
fn an_unwritten_head_before_a_whole_frame_is_damage() {
    let sealer = sealer();
    let full = bytes(&written(&sealer, 3), A).unwrap();
    // The first two batches: each has a whole frame behind it.
    for frame in [1, 2] {
        let at = HEADER_LEN + frame * SMALL;
        for zeros in [0..5, 0..WORDS, 0..FRAME_HEAD, 0..SMALL, 3..SMALL] {
            let mut changed = full.clone();
            changed[at + zeros.start..at + zeros.end].fill(0);
            refused(&changed, &[], &sealer, OpenError::Damaged);
        }
    }
}

#[test]
fn a_slot_of_another_vault_with_frames_is_not_erased() {
    let sealer = sealer();
    let other = Sealer {
        vault_id: [8; 16],
        ..self::sealer()
    };
    let ours = bytes(&written(&sealer, 1), A).unwrap();
    let theirs = bytes(&written(&other, 1), A).unwrap();
    refused(&ours, &theirs, &sealer, OpenError::Damaged);
    refused(&theirs, &ours, &sealer, OpenError::Damaged);
    refused(&theirs, &[], &sealer, OpenError::Damaged);
    // A header alone holds nothing.
    let disk = disk_of(Some(&ours), Some(&theirs[..HEADER_LEN]));
    assert_eq!(read(&disk, &sealer), Ok((vec![1], false)));
    assert_eq!(bytes(&disk, B), Some(Vec::new()));
}

#[test]
fn an_append_after_a_torn_recovery_reads_again() {
    let sealer = sealer();
    let full = bytes(&written(&sealer, 2), A).unwrap();
    let disk = disk_of(Some(&full[..full.len() - 1]), Some(&[]));
    let mut open = recover(&disk, &sealer).unwrap();
    assert!(open.torn);
    let record = message(3, "after");
    write(&mut open.log, &sealer, &mut open.mirror, record);
    let after = disk.crash(Unsynced::Lost, Entries::Lost);
    for disk in [disk, after] {
        assert_eq!(read(&disk, &sealer), Ok((vec![1, 3], false)));
    }
}

#[test]
fn every_changed_byte_is_found() {
    let sealer = sealer();
    let full = bytes(&written(&sealer, 2), A).unwrap();
    let last = full.len() - SMALL;
    for at in 0..full.len() {
        let mut changed = full.clone();
        changed[at] ^= 0x02;
        // Past the two copies of its length, the last batch reads as a torn write.
        // The changed byte 5 of its length reads as the second copy of 0x20100, which is what
        // a frame of that length leaves without its first two bytes: torn as well.
        if at == last + 5 || at >= last + 8 {
            let disk = disk_of(Some(&changed), Some(&[]));
            assert_eq!(read(&disk, &sealer), Ok((vec![1], true)), "{at}");
            continue;
        }
        let why = if at == VERSION_AT {
            OpenError::Newer
        } else {
            OpenError::Damaged
        };
        refused(&changed, &[], &sealer, why);
    }
}

#[test]
fn a_frame_reads_only_where_it_was_written() {
    let sealer = sealer();
    let full = bytes(&written(&sealer, 3), A).unwrap();
    // The same texts in another slot file under the same key.
    let twin = bytes(&written(&sealer, 3), A).unwrap();
    let (header, frames) = full.split_at(HEADER_LEN);
    let [end, one, two, three] = frames.as_chunks::<SMALL>().0 else {
        panic!("an end and three batches");
    };
    let [end, one, two, three] = [end, one, two, three].map(<[u8; SMALL]>::as_slice);
    let theirs = twin[HEADER_LEN..].as_chunks::<SMALL>().0;
    let slot = |frames: &[&[u8]]| [header, &frames.concat()].concat();
    let damaged: [&[&[u8]]; 6] = [
        &[end, two, one, three],
        &[end, one, one, two, three],
        &[end, two, three],
        &[one, end, two, three],
        &[&theirs[0], one, two, three],
        &[end, &theirs[1], two, three],
    ];
    for frames in damaged {
        refused(&slot(frames), &[], &sealer, OpenError::Damaged);
    }
    // A frame that fails and ends the file is a torn tail, however it came there.
    let repeated = slot(&[end, one, two, three, one]);
    let dropped = slot(&[end, one, three]);
    let spliced = slot(&[end, one, two, &theirs[3]]);
    for (bytes, whole) in [(repeated, 3), (dropped, 1), (spliced, 2)] {
        let disk = disk_of(Some(&bytes), Some(&[]));
        let expected: Vec<u64> = (1..=whole).collect();
        assert_eq!(read(&disk, &sealer), Ok((expected, true)));
    }
    // A slot is its header, not its file name.
    let moved = disk_of(Some(&[]), Some(&full));
    assert_eq!(read(&moved, &sealer), Ok((vec![1, 2, 3], false)));
}

#[test]
fn a_newer_version_and_an_oversized_slot_touch_nothing() {
    let sealer = sealer();
    let full = bytes(&written(&sealer, 1), A).unwrap();
    let mut newer = full.clone();
    newer[VERSION_AT] = 2;
    let short = &newer[..VERSION_AT + 1];
    for (a, b) in [
        (&newer[..], &full[..]),
        (&full[..], &newer[..]),
        (&full[..], short),
        (short, &full[..]),
        (&[][..], short),
    ] {
        refused(a, b, &sealer, OpenError::Newer);
    }
    // One slot above the bound, allocated once.
    let disk = disk_of(Some(&full), Some(&[]));
    disk.open_write(B).unwrap().set_len(MAX_SLOT + 1).unwrap();
    let before = disk.operations();
    assert_eq!(read(&disk, &sealer), Err(OpenError::Damaged));
    assert_eq!(disk.operations(), before);
    // A newer version still comes first.
    let mut first = disk.open_write(A).unwrap();
    first.write_at(VERSION_AT as u64, &[2]).unwrap();
    let before = disk.operations();
    assert_eq!(read(&disk, &sealer), Err(OpenError::Newer));
    assert_eq!(disk.operations(), before);
}

#[test]
fn every_state_of_both_slots_gives_the_newest_whole_snapshot() {
    let sealer = sealer();
    let disk = written(&sealer, 1);
    let mut open = recover(&disk, &sealer).unwrap();
    let mut log = compact(&disk, &sealer, open.log, &mut open.mirror).unwrap();
    assert_eq!((log.slot(), log.generation()), (Slot::B, 2));
    assert_eq!(bytes(&disk, A), Some(Vec::new()));
    let older = bytes(&disk, B).unwrap();
    write(&mut log, &sealer, &mut open.mirror, message(2, "hello"));
    let log = compact(&disk, &sealer, log, &mut open.mirror).unwrap();
    assert_eq!((log.slot(), log.generation()), (Slot::A, 3));
    assert_eq!(bytes(&disk, B), Some(Vec::new()));
    let newer = bytes(&disk, A).unwrap();

    let whole = |generation, numbers| {
        Some(Whole {
            generation,
            numbers,
        })
    };
    let state = |content, whole| SlotState { content, whole };
    let states: [SlotState<'_>; 7] = [
        state(None, None),
        state(Some(&[]), None),
        // Cut within its end, and before it.
        state(Some(&older[..older.len() - 1]), None),
        state(Some(&older), whole(2, &[1])),
        state(Some(&newer[..newer.len() - SMALL]), None),
        state(Some(&newer[..newer.len() - 1]), None),
        state(Some(&newer), whole(3, &[1, 2])),
    ];
    for a in &states {
        for b in &states {
            let disk = disk_of(a.content, b.content);
            let before = disk.operations();
            let expected = match (a.whole, b.whole) {
                (Some(one), Some(two)) if one.generation == two.generation => None,
                (Some(one), Some(two)) if one.generation > two.generation => Some(one),
                (one, two) => two.or(one),
            };
            let found = read(&disk, &sealer).map(|(numbers, _)| numbers);
            match expected {
                Some(whole) => assert_eq!(found.as_deref(), Ok(whole.numbers)),
                None => {
                    assert_eq!(found, Err(OpenError::Damaged));
                    assert_eq!(disk.operations(), before);
                }
            }
        }
    }
}

/// The generation and the messages of a whole snapshot.
#[derive(Clone, Copy)]
struct Whole {
    generation: u64,
    numbers: &'static [u64],
}

/// What a slot file may be.
struct SlotState<'a> {
    content: Option<&'a [u8]>,
    whole: Option<Whole>,
}

#[test]
fn a_stop_at_any_step_of_a_compaction_loses_nothing() {
    let sealer = sealer();
    let base = written(&sealer, 3);
    let all = vec![1, 2, 3];
    for torn_write in [false, true] {
        let mut done = false;
        for step in 0..MOST_STEPS {
            let disk = base.crash(Unsynced::Applied, Entries::Kept);
            let mut open = recover(&disk, &sealer).unwrap();
            if torn_write {
                disk.fail_nth(step + 1, ErrorKind::StorageFull);
            } else {
                disk.stop_after(step);
            }
            done = compact(&disk, &sealer, open.log, &mut open.mirror).is_ok();
            for unsynced in UNSYNCED {
                let after = disk.crash(unsynced, Entries::Kept);
                let found = read(&after, &sealer).map(|(numbers, _)| numbers);
                assert_eq!(found.as_ref(), Ok(&all), "{step} {unsynced:?}");
            }
            if done {
                assert!(step >= 7, "every step was stopped");
                break;
            }
        }
        assert!(done, "the compaction never finished");
    }
}

#[test]
fn a_recovery_after_a_failed_compaction_may_stop_or_fail_at_any_step_too() {
    let sealer = sealer();
    for failed in 1..MOST_STEPS {
        for step in 0..MOST_STEPS {
            let mut recovered = false;
            for stops in [true, false] {
                let disk = written(&sealer, 2);
                let mut open = recover(&disk, &sealer).unwrap();
                disk.fail_nth(failed, ErrorKind::Other);
                if compact(&disk, &sealer, open.log, &mut open.mirror).is_ok() {
                    // The failure is still armed: there is nothing left to recover from.
                    assert!(failed > 7, "a step never failed");
                    return;
                }
                // The process ends, the system does not: what was not synced is still there.
                if stops {
                    disk.stop_after(step);
                } else {
                    disk.fail_nth(step + 1, ErrorKind::Other);
                }
                recovered = recover(&disk, &sealer).is_ok();
                if !recovered && !stops {
                    // Started again.
                    assert!(recover(&disk, &sealer).is_ok(), "{failed} {step}");
                }
                for unsynced in UNSYNCED {
                    let after = disk.crash(unsynced, Entries::Kept);
                    let found = read(&after, &sealer).map(|(numbers, _)| numbers);
                    assert_eq!(found, Ok(vec![1, 2]), "{failed} {step} {unsynced:?}");
                }
            }
            if recovered {
                break;
            }
            assert!(step + 1 < MOST_STEPS, "the recovery never finished");
        }
    }
    panic!("the compaction never finished");
}

type Writes = Arc<Mutex<Vec<(Name, u64, usize)>>>;

/// A disk that records what is written to it: what a failed sync left in memory only cannot
/// be told from the rest by reading.
struct Recording {
    disk: MemoryDisk,
    writes: Writes,
}

struct Recorded {
    file: MemoryFile,
    name: Name,
    writes: Writes,
}

impl Recording {
    fn new(disk: MemoryDisk) -> Self {
        Self {
            disk,
            writes: Writes::default(),
        }
    }

    fn taken(&self) -> Vec<(Name, u64, usize)> {
        mem::take(&mut *self.writes.lock().unwrap())
    }

    fn wrap(&self, name: Name, file: io::Result<MemoryFile>) -> io::Result<Recorded> {
        Ok(Recorded {
            file: file?,
            name,
            writes: Arc::clone(&self.writes),
        })
    }
}

impl DiskFile for Recorded {
    fn size(&mut self) -> io::Result<u64> {
        self.file.size()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let written = (self.name, offset, data.len());
        self.writes.lock().unwrap().push(written);
        self.file.write_at(offset, data)
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.file.sync()
    }
}

impl Disk for Recording {
    type File = Recorded;
    type Lock = MemoryLock;

    fn lock(&self) -> Result<MemoryLock, LockError> {
        self.disk.lock()
    }

    fn create_new(&self, name: Name) -> io::Result<Recorded> {
        self.wrap(name, self.disk.create_new(name))
    }

    fn open(&self, name: Name) -> io::Result<Recorded> {
        self.wrap(name, self.disk.open(name))
    }

    fn open_write(&self, name: Name) -> io::Result<Recorded> {
        self.wrap(name, self.disk.open_write(name))
    }

    fn remove(&self, name: Name) -> io::Result<()> {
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

#[test]
fn recovery_writes_again_what_may_be_in_memory_only() {
    let sealer = sealer();
    // One slot: only the last appended frame can be such.
    let disk = written(&sealer, 2);
    let length = bytes(&disk, A).unwrap().len();
    let recording = Recording::new(disk);
    recover(&recording, &sealer).unwrap();
    let last = (length - SMALL) as u64;
    assert_eq!(recording.taken(), [(A, last, SMALL)]);

    // The sync of a compaction failed: the new slot is whole, as the older one is.
    let disk = written(&sealer, 2);
    let mut open = recover(&disk, &sealer).unwrap();
    disk.fail_nth(5, ErrorKind::Other);
    assert!(compact(&disk, &sealer, open.log, &mut open.mirror).is_err());
    assert_eq!(bytes(&disk, A).unwrap().len(), length);
    let newer = bytes(&disk, B).unwrap().len();
    let recording = Recording::new(disk);
    recover(&recording, &sealer).unwrap();
    assert_eq!(recording.taken(), [(B, 0, newer)]);
}

#[test]
fn a_failed_write_or_sync_ends_the_log_and_keeps_the_older_data() {
    let sealer = sealer();
    let disk = written(&sealer, 1);
    let text = [b' '; PAD_BYTES];
    let lost = Err(LogError::Lost);
    let full = Err(LogError::Io(ErrorKind::StorageFull));

    let mut open = recover(&disk, &sealer).unwrap();
    // Refused input writes nothing and loses nothing.
    let malformed = Err(LogError::Codec(CodecError::Malformed));
    assert_eq!(open.log.append(&sealer, &text[1..]), malformed);
    assert_eq!(open.log.append(&sealer, &[]), malformed);
    disk.fail_nth(1, ErrorKind::StorageFull);
    assert_eq!(open.log.append(&sealer, &text), full);
    let before = disk.operations();
    assert_eq!(open.log.append(&sealer, &text), lost);
    assert_eq!(open.log.sync(), lost);
    let compacted = compact(&disk, &sealer, open.log, &mut open.mirror);
    assert_eq!(compacted.err(), Some(LogError::Lost));
    assert_eq!(disk.operations(), before);
    assert_eq!(read(&disk, &sealer), Ok((vec![1], true)));

    let mut open = recover(&disk, &sealer).unwrap();
    disk.fail_nth(1, ErrorKind::StorageFull);
    assert_eq!(open.log.sync(), full);
    assert_eq!(open.log.append(&sealer, &text), lost);

    fn no_random(_: &mut [u8]) -> Result<(), NoRandom> {
        Err(NoRandom)
    }
    let blind = Sealer {
        random: no_random,
        ..self::sealer()
    };
    let mut open = recover(&disk, &sealer).unwrap();
    let before = disk.operations();
    assert_eq!(open.log.append(&blind, &text), Err(LogError::NoRandom));
    assert_eq!(open.log.append(&sealer, &text), lost);
    assert_eq!(disk.operations(), before);

    disk.set_read_only(true);
    assert_eq!(read(&disk, &sealer), Err(OpenError::Unwritable));
}

#[test]
fn an_authentic_text_that_is_refused_is_damage() {
    let sealer = sealer();
    let disk = written(&sealer, 1);
    let mut open = recover(&disk, &sealer).unwrap();
    // Spaces alone are a frame the writer would seal and no reader takes.
    open.log.append(&sealer, &[b' '; PAD_BYTES]).unwrap();
    let before = disk.operations();
    assert_eq!(read(&disk, &sealer), Err(OpenError::Damaged));
    assert_eq!(disk.operations(), before);
}
