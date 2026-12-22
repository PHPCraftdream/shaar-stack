//! The slot files: recovery after every cut and changed byte, moved frames, versions, both
//! slots, and a stop at each step of a compaction and of a recovery.

use std::io::ErrorKind;

use shaar::identity::KeyCost;
use zeroize::Zeroizing;

use crate::core::contacts::ConversationId;
use crate::core::proto::{MessageId, MessageText};
use crate::runtime::data::{History, Record};
use crate::store::disk::memory::{Entries, MemoryDisk, MemoryFile, Unsynced};
use crate::store::disk::{Dir, Disk, DiskFile, Name, Slot};
use crate::store::journal::frame::{FRAME_HEAD, FRAMING, HEADER_LEN, MAX_FRAME};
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
/// What a stop may leave of unsynced data.
const UNSYNCED: [Unsynced; 8] = [
    Unsynced::Lost,
    Unsynced::Prefix(1),
    Unsynced::Prefix(HEADER_LEN),
    Unsynced::Prefix(100),
    Unsynced::Prefix(1000),
    Unsynced::Prefix(270_000),
    Unsynced::Zeroed,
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
    // Zeros where a head should be, but not the whole head.
    let mut part = [&full[..], &[0; SMALL]].concat();
    part[full.len() + FRAME_HEAD - 1] = 1;
    refused(&part, &[], &sealer, OpenError::Damaged);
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
        if at >= last + 8 {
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
    let ours: Vec<&[u8]> = frames.chunks_exact(SMALL).collect();
    let theirs: Vec<&[u8]> = twin[HEADER_LEN..].chunks_exact(SMALL).collect();
    let [end, one, two, three] = ours[..] else {
        panic!("an end and three batches");
    };
    let slot = |frames: &[&[u8]]| [header, &frames.concat()].concat();
    let damaged: [&[&[u8]]; 6] = [
        &[end, two, one, three],
        &[end, one, one, two, three],
        &[end, two, three],
        &[one, end, two, three],
        &[theirs[0], one, two, three],
        &[end, theirs[1], two, three],
    ];
    for frames in damaged {
        refused(&slot(frames), &[], &sealer, OpenError::Damaged);
    }
    // A frame that fails and ends the file is a torn tail, however it came there.
    let torn: [(&[&[u8]], Vec<u64>); 3] = [
        (&[end, one, two, three, one], vec![1, 2, 3]),
        (&[end, one, three], vec![1]),
        (&[end, one, two, theirs[3]], vec![1, 2]),
    ];
    for (frames, expected) in torn {
        let disk = disk_of(Some(&slot(frames)), Some(&[]));
        assert_eq!(read(&disk, &sealer), Ok((expected, true)));
    }
    // A slot is its header, not its file name.
    let moved = disk_of(Some(&[]), Some(&full));
    assert_eq!(read(&moved, &sealer), Ok((vec![1, 2, 3], false)));
    // Another vault reads nothing of it.
    let other = Sealer {
        vault_id: [8; 16],
        ..self::sealer()
    };
    refused(&full, &[], &other, OpenError::Damaged);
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
    for (start, why) in [(&[][..], OpenError::Damaged), (short, OpenError::Newer)] {
        let disk = disk_of(Some(&full), Some(start));
        let mut long = disk.open_write(B).unwrap();
        long.set_len(MAX_SLOT + 1).unwrap();
        let before = disk.operations();
        assert_eq!(read(&disk, &sealer), Err(why));
        assert_eq!(disk.operations(), before);
    }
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

    // Each state of a slot, and the generation and messages of a whole one.
    let states: [(Option<&[u8]>, Option<(u64, Vec<u64>)>); 7] = [
        (None, None),
        (Some(&[]), None),
        // Cut within its end, and before it.
        (Some(&older[..older.len() - 1]), None),
        (Some(&older), Some((2, vec![1]))),
        (Some(&newer[..newer.len() - SMALL]), None),
        (Some(&newer[..newer.len() - 1]), None),
        (Some(&newer), Some((3, vec![1, 2]))),
    ];
    for (a, whole_a) in &states {
        for (b, whole_b) in &states {
            let disk = disk_of(*a, *b);
            let before = disk.operations();
            let expected = match (whole_a, whole_b) {
                (Some(one), Some(two)) if one.0 == two.0 => None,
                (Some(one), Some(two)) => Some(&one.max(two).1),
                (Some(one), None) | (None, Some(one)) => Some(&one.1),
                (None, None) => None,
            };
            let found = read(&disk, &sealer).map(|(numbers, _)| numbers);
            match expected {
                Some(numbers) => assert_eq!(found.as_ref(), Ok(numbers)),
                None => {
                    assert_eq!(found, Err(OpenError::Damaged));
                    assert_eq!(disk.operations(), before);
                }
            }
        }
    }
}

#[test]
fn a_stop_at_any_step_of_a_compaction_loses_nothing() {
    let sealer = sealer();
    // Enough for a snapshot of two parts.
    let base = written_with(&sealer, 40, &"a".repeat(8 * 1024));
    let all: Vec<u64> = (1..=40).collect();
    for torn_write in [false, true] {
        for step in 0.. {
            let disk = base.crash(Unsynced::Applied, Entries::Kept);
            let mut open = recover(&disk, &sealer).unwrap();
            if torn_write {
                disk.fail_nth(step + 1, ErrorKind::StorageFull);
            } else {
                disk.stop_after(step);
            }
            let done = compact(&disk, &sealer, open.log, &mut open.mirror).is_ok();
            for unsynced in UNSYNCED {
                for entries in [Entries::Lost, Entries::Kept] {
                    let after = disk.crash(unsynced, entries);
                    let found = read(&after, &sealer).map(|(numbers, _)| numbers);
                    assert_eq!(found.as_ref(), Ok(&all), "{step} {unsynced:?} {entries:?}");
                }
            }
            if done {
                assert!(step >= 8, "every step was stopped");
                break;
            }
        }
    }
}

#[test]
fn a_recovery_after_a_failed_compaction_may_stop_at_any_step_too() {
    let sealer = sealer();
    for failed in 1.. {
        let mut done = false;
        for step in 0.. {
            let disk = written(&sealer, 2);
            let mut open = recover(&disk, &sealer).unwrap();
            disk.fail_nth(failed, ErrorKind::Other);
            done = compact(&disk, &sealer, open.log, &mut open.mirror).is_ok();
            // The process ends, the system does not: what was not synced is still there.
            disk.stop_after(step);
            let recovered = recover(&disk, &sealer).is_ok();
            for unsynced in UNSYNCED {
                let after = disk.crash(unsynced, Entries::Kept);
                let found = read(&after, &sealer).map(|(numbers, _)| numbers);
                assert_eq!(found, Ok(vec![1, 2]), "{failed} {step} {unsynced:?}");
            }
            if recovered {
                break;
            }
        }
        if done {
            break;
        }
    }
}

#[test]
fn a_failed_append_and_an_unwritable_folder_keep_the_older_data() {
    let sealer = sealer();
    let disk = written(&sealer, 1);
    let mut open = recover(&disk, &sealer).unwrap();
    let text = [b' '; PAD_BYTES];
    let malformed = Err(LogError::Codec(CodecError::Malformed));
    assert_eq!(open.log.append(&sealer, &text[1..]), malformed);
    assert_eq!(open.log.append(&sealer, &[]), malformed);

    fn no_random(_: &mut [u8]) -> Result<(), NoRandom> {
        Err(NoRandom)
    }
    let blind = Sealer {
        random: no_random,
        ..self::sealer()
    };
    let before = disk.operations();
    assert_eq!(open.log.append(&blind, &text), Err(LogError::NoRandom));
    assert_eq!(disk.operations(), before);

    disk.fail_nth(1, ErrorKind::StorageFull);
    let full = Err(LogError::Io(ErrorKind::StorageFull));
    assert_eq!(open.log.append(&sealer, &text), full);
    assert_eq!(read(&disk, &sealer), Ok((vec![1], true)));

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
