//! The two slot files: a new store, recovery, appending and compaction.
//!
//! One slot takes the appends. A compaction writes the other one from its start with the
//! next generation, syncs it, and only then empties the old one, so a slot that is not empty
//! and holds a whole snapshot holds every durable record. Recovery takes the highest
//! generation with an authentic `end`. It cuts a torn tail; other damage, a newer version and
//! a slot of another vault touch nothing. The caller holds the lock of the state folder. Every
//! call blocks.
//!
//! The writer syncs each appended frame before the next one, so at most one frame is ever
//! unsynced, and what a stop leaves unfinished is one frame at the end. Hence a head that is
//! not wholly written is a torn tail only within one maximum frame of the end, and only with
//! no whole frame behind it: a frame behind it was written once this one was durable, and
//! then the head is damage.
//!
//! After a failed sync, pages may read as written and not be on the disk, and a later sync
//! passes over them. So recovery writes again, before its sync, what it cannot know to be
//! durable. Where the other slot has content, which an interrupted compaction leaves, that is
//! the whole chosen slot: it may be in memory only, and the other, which may be the one
//! durable copy, is about to be emptied. Otherwise only the last appended frame can be such,
//! since each was synced before the next: writing that one again costs at most one frame a
//! start, where the whole slot would cost up to its length.

use std::fmt;
use std::io;

use zeroize::Zeroizing;

use super::frame::{
    Chain, FRAME_HEAD, FRAMING, HEADER_LEN, Header, MAX_FRAME, Start, WORDS, half_written, length,
};
use super::{CodecError, FRAME_BYTES, Mirror, PAD_BYTES, Replay};
use crate::store::disk::{Dir, Disk, DiskFile, Name, Slot};
use crate::store::seal::{self, Key, NoRandom, Random, TAG_LEN};
use crate::store::vault::{OpenError, Unlocked};

/// Largest slot file (128 MiB): none is written longer and none longer is read.
pub(in crate::store) const MAX_SLOT: u64 = 128 * 1024 * 1024;

/// What seals the journal of one store.
pub(in crate::store) struct Sealer {
    pub(in crate::store) key: Key,
    pub(in crate::store) vault_id: [u8; 16],
    pub(in crate::store) random: Random,
}

impl Sealer {
    pub(in crate::store) fn new<L>(unlocked: &Unlocked<L>) -> Self {
        Self {
            key: unlocked.journal_key.clone(),
            vault_id: unlocked.vault_id,
            random: seal::os_random,
        }
    }
}

/// Why a slot was not written. The journal is then lost for the rest of the run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::store) enum LogError {
    Io(io::ErrorKind),
    NoRandom,
    Codec(CodecError),
    /// An earlier write or sync of this slot failed.
    Lost,
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Io(_) => "the journal cannot be written",
            Self::NoRandom => "the system gives no random bytes",
            Self::Codec(_) => "the journal text is above a bound",
            Self::Lost => "the journal was lost by an earlier failure",
        })
    }
}

impl std::error::Error for LogError {}

impl From<io::Error> for LogError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl From<NoRandom> for LogError {
    fn from(_: NoRandom) -> Self {
        Self::NoRandom
    }
}

impl From<CodecError> for LogError {
    fn from(error: CodecError) -> Self {
        Self::Codec(error)
    }
}

// For the writes of a new store, which report as its opening does.
impl From<LogError> for OpenError {
    fn from(error: LogError) -> Self {
        match error {
            LogError::Io(kind) => kind.into(),
            LogError::NoRandom => Self::NoRandom,
            LogError::Codec(_) | LogError::Lost => Self::Io,
        }
    }
}

/// The slot that takes the appends.
pub(in crate::store) struct SlotLog<F> {
    file: F,
    slot: Slot,
    generation: u64,
    chain: Chain,
    /// Where the next frame goes.
    end: u64,
    /// A write or a sync failed: what the file holds is not known.
    lost: bool,
}

impl<F: DiskFile> SlotLog<F> {
    /// Writes a slot from its start: nothing but a header, not yet synced.
    fn start<D: Disk<File = F>>(
        disk: &D,
        sealer: &Sealer,
        slot: Slot,
        generation: u64,
    ) -> Result<Self, LogError> {
        let mut header = Header {
            vault_id: sealer.vault_id,
            file_id: [0; 16],
            generation,
        };
        (sealer.random)(&mut header.file_id)?;
        let mut file = open_or_create(disk, slot)?;
        file.set_len(0)?;
        file.write_at(0, &header.encode())?;
        Ok(Self {
            file,
            slot,
            generation,
            chain: Chain::new(sealer.key.clone(), &header),
            end: HEADER_LEN as u64,
            lost: false,
        })
    }

    #[cfg(test)]
    pub(in crate::store) fn slot(&self) -> Slot {
        self.slot
    }

    #[cfg(test)]
    pub(in crate::store) fn generation(&self) -> u64 {
        self.generation
    }

    /// The bytes written.
    pub(in crate::store) fn end(&self) -> u64 {
        self.end
    }

    /// Writes one plaintext as the next frame. The caller syncs it before the next one.
    pub(in crate::store) fn append(
        &mut self,
        sealer: &Sealer,
        plain: &[u8],
    ) -> Result<(), LogError> {
        if self.lost {
            return Err(LogError::Lost);
        }
        if plain.is_empty() || plain.len() > FRAME_BYTES || !plain.len().is_multiple_of(PAD_BYTES) {
            return Err(CodecError::Malformed.into());
        }
        let end = self.end + (FRAMING + plain.len()) as u64;
        if end > MAX_SLOT {
            return Err(CodecError::TooLarge.into());
        }
        let written = self.write(sealer, plain);
        self.lost = written.is_err();
        if !self.lost {
            self.end = end;
        }
        written
    }

    fn write(&mut self, sealer: &Sealer, plain: &[u8]) -> Result<(), LogError> {
        let frame = self.chain.seal(sealer.random, plain)?;
        self.file.write_at(self.end, &frame)?;
        self.chain.advance(&frame);
        Ok(())
    }

    /// Makes the frames durable.
    pub(in crate::store) fn sync(&mut self) -> Result<(), LogError> {
        if self.lost {
            return Err(LogError::Lost);
        }
        let synced = self.file.sync();
        self.lost = synced.is_err();
        Ok(synced?)
    }
}

/// The slot file, made with a durable entry if it is absent.
fn open_or_create<D: Disk>(disk: &D, slot: Slot) -> io::Result<D::File> {
    match disk.open_write(Name::Slot(slot)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let file = disk.create_new(Name::Slot(slot))?;
            disk.sync_dir(Dir::Root)?;
            Ok(file)
        }
        result => result,
    }
}

fn empty<D: Disk>(disk: &D, slot: Slot) -> io::Result<()> {
    let mut file = open_or_create(disk, slot)?;
    file.set_len(0)?;
    file.sync()
}

fn other(slot: Slot) -> Slot {
    match slot {
        Slot::A => Slot::B,
        Slot::B => Slot::A,
    }
}

/// Writes the slots of a new store: an empty snapshot in one, the other empty. Both are
/// synced; the folder is for the caller.
pub(in crate::store) fn initialize<D: Disk>(disk: &D, sealer: &Sealer) -> Result<(), LogError> {
    let mut log = SlotLog::start(disk, sealer, Slot::A, 1)?;
    Mirror::default().snapshot(|plain| log.append(sealer, &plain))?;
    log.sync()?;
    Ok(empty(disk, Slot::B)?)
}

/// Writes `mirror` as a snapshot into the other slot and then empties `old`. After an error
/// at most one of them is whole, or both are and the newer one counts.
pub(in crate::store) fn compact<D: Disk>(
    disk: &D,
    sealer: &Sealer,
    old: SlotLog<D::File>,
    mirror: &mut Mirror,
) -> Result<SlotLog<D::File>, LogError> {
    if old.lost {
        return Err(LogError::Lost);
    }
    let generation = old.generation.checked_add(1).ok_or(CodecError::TooLarge)?;
    let mut new = SlotLog::start(disk, sealer, other(old.slot), generation)?;
    mirror.snapshot(|plain| new.append(sealer, &plain))?;
    new.sync()?;
    let mut old = old.file;
    old.set_len(0)?;
    old.sync()?;
    Ok(new)
}

/// What recovery found.
pub(in crate::store) struct Recovered<F> {
    pub(in crate::store) mirror: Mirror,
    pub(in crate::store) log: SlotLog<F>,
    /// A torn last batch was cut off.
    pub(in crate::store) torn: bool,
    /// Bytes of the slot up to the end of its snapshot.
    pub(in crate::store) snapshot: u64,
    /// A batch after the snapshot removed something.
    pub(in crate::store) removed: bool,
}

/// How the frames of a slot end.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Tail {
    /// With a whole frame.
    Clean,
    /// With what a stopped write leaves.
    Torn,
    /// With anything else.
    Damaged,
}

/// A slot as far as its frames open.
struct Scan {
    /// `None` without an authentic `end`.
    mirror: Option<Mirror>,
    chain: Chain,
    /// Where the last good frame starts and ends.
    last: u64,
    end: u64,
    tail: Tail,
    /// Where the `end` of the snapshot ends.
    snapshot: u64,
    /// A batch removed something.
    removed: bool,
}

/// A slot with a header of this store.
struct Candidate<F> {
    slot: Slot,
    file: F,
    size: u64,
    header: Header,
}

/// What the headers of the two slot files give.
struct Candidates<F> {
    /// The slots of this store, the highest generation first.
    found: Vec<Candidate<F>>,
    both_filled: bool,
}

/// Fills `buf` from `offset`.
fn read_exact<F: DiskFile>(file: &mut F, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut read = 0;
    while read < buf.len() {
        match file.read_at(offset + read as u64, &mut buf[read..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(more) => read += more,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Whether a frame that a writer can have made lies whole in `rest` behind the one that
/// starts it, which is no shorter than the smallest frame.
fn frame_follows(rest: &[u8]) -> bool {
    rest.windows(WORDS)
        .enumerate()
        .skip(FRAMING + PAD_BYTES)
        .any(|(at, head)| length(head).is_some_and(|len| FRAMING + len <= rest.len() - at))
}

/// Writes `from..to` again as it reads, so that the next sync sends it to the disk.
fn rewrite<F: DiskFile>(file: &mut F, from: u64, to: u64, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut at = from;
    while at < to {
        let chunk = usize::try_from(to - at).map_or(MAX_FRAME, |left| left.min(MAX_FRAME));
        buf.resize(chunk, 0);
        read_exact(file, at, buf)?;
        file.write_at(at, buf)?;
        at += chunk as u64;
    }
    Ok(())
}

/// Reads the headers of both slots. A newer version, a file above the bound or frames of
/// another vault end it.
fn candidates<D: Disk>(disk: &D, sealer: &Sealer) -> Result<Candidates<D::File>, OpenError> {
    let mut found = Vec::with_capacity(2);
    let mut longest = 0;
    let mut filled = 0;
    let mut foreign = false;
    for slot in [Slot::A, Slot::B] {
        let mut file = match disk.open(Name::Slot(slot)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        let size = file.size()?;
        longest = size.max(longest);
        filled += u8::from(size > 0);
        let mut start = [0; HEADER_LEN];
        let have = usize::try_from(size).map_or(HEADER_LEN, |size| size.min(HEADER_LEN));
        read_exact(&mut file, 0, &mut start[..have])?;
        match Header::read(&start[..have]) {
            Start::Header(header) if header.vault_id == sealer.vault_id => found.push(Candidate {
                slot,
                file,
                size,
                header,
            }),
            Start::Newer => return Err(OpenError::Newer),
            // Another vault's journal is not to be emptied; a header alone holds nothing.
            Start::Header(_) => foreign |= size > HEADER_LEN as u64,
            Start::Other => {}
        }
    }
    // Only now: a newer version in either slot comes first.
    if longest > MAX_SLOT || foreign {
        return Err(OpenError::Damaged);
    }
    found.sort_by_key(|candidate| std::cmp::Reverse(candidate.header.generation));
    Ok(Candidates {
        found,
        both_filled: filled == 2,
    })
}

/// Opens the frames of a slot up to the first that does not open and says what that one is.
/// An authentic text that the codec refuses is damage whatever follows.
fn scan<F: DiskFile>(
    candidate: &mut Candidate<F>,
    sealer: &Sealer,
    body: &mut Vec<u8>,
) -> Result<Scan, OpenError> {
    let size = candidate.size;
    let mut chain = Chain::new(sealer.key.clone(), &candidate.header);
    let mut replay = Replay::default();
    let mut last = HEADER_LEN as u64;
    let mut end = last;
    let mut snapshot = 0;
    let tail = loop {
        let rest = size - end;
        if rest == 0 {
            break Tail::Clean;
        }
        if rest < FRAME_HEAD as u64 {
            break Tail::Torn;
        }
        let mut head = [0; FRAME_HEAD];
        read_exact(&mut candidate.file, end, &mut head)?;
        let Some(len) = length(&head) else {
            let mut words = [0; WORDS];
            words.copy_from_slice(&head[..WORDS]);
            // See the module: a head not wholly written, at the end, with nothing behind it.
            let torn = match usize::try_from(rest) {
                Ok(rest) if rest <= MAX_FRAME && half_written(&words) => {
                    body.resize(rest, 0);
                    read_exact(&mut candidate.file, end, body)?;
                    !frame_follows(body)
                }
                _ => false,
            };
            break if torn { Tail::Torn } else { Tail::Damaged };
        };
        let whole = (FRAMING + len) as u64;
        if whole > rest {
            break Tail::Torn;
        }
        body.resize(len + TAG_LEN, 0);
        read_exact(&mut candidate.file, end + FRAME_HEAD as u64, body)?;
        let Some(plain) = chain.open(&head, body) else {
            break if whole == rest {
                Tail::Torn
            } else {
                Tail::Damaged
            };
        };
        replay.read(plain).map_err(|_| OpenError::Damaged)?;
        last = end;
        end += whole;
        if snapshot == 0 && replay.is_complete() {
            snapshot = end;
        }
    };
    let removed = replay.removed();
    Ok(Scan {
        snapshot,
        removed,
        mirror: replay.finish(),
        chain,
        last,
        end,
        tail,
    })
}

/// Reads the journal of an initialized store and leaves the chosen slot ready for appends,
/// the other one empty.
pub(in crate::store) fn recover<D: Disk>(
    disk: &D,
    sealer: &Sealer,
) -> Result<Recovered<D::File>, OpenError> {
    // It holds opened texts: wiped at the end, and reserved whole so that it never moves.
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_FRAME));
    let Candidates { found, both_filled } = candidates(disk, sealer)?;
    let mut chosen: Option<(Candidate<D::File>, Scan)> = None;
    for mut candidate in found {
        let generation = candidate.header.generation;
        if chosen
            .as_ref()
            .is_some_and(|(best, _)| best.header.generation > generation)
        {
            break;
        }
        let scan = scan(&mut candidate, sealer, &mut body)?;
        // Without its end it is a compaction that did not finish. No writer gives two
        // whole slots one generation.
        if scan.mirror.is_some() && chosen.replace((candidate, scan)).is_some() {
            return Err(OpenError::Damaged);
        }
    }
    let Some((
        candidate,
        Scan {
            mirror: Some(mirror),
            chain,
            last,
            end,
            tail,
            snapshot,
            removed,
        },
    )) = chosen
    else {
        return Err(OpenError::Damaged);
    };
    if tail == Tail::Damaged {
        return Err(OpenError::Damaged);
    }
    let slot = candidate.slot;
    let mut file = disk.open_write(Name::Slot(slot))?;
    file.set_len(end)?;
    // See the module on failed syncs.
    let from = if both_filled { 0 } else { last };
    rewrite(&mut file, from, end, &mut body)?;
    // Durable before the other slot goes: a stopped process may have left this one in memory
    // only.
    file.sync()?;
    disk.sync_dir(Dir::Root)?;
    empty(disk, other(slot))?;
    let log = SlotLog {
        file,
        slot,
        generation: candidate.header.generation,
        chain,
        end,
        lost: false,
    };
    Ok(Recovered {
        mirror,
        log,
        torn: tail == Tail::Torn,
        snapshot,
        removed,
    })
}
