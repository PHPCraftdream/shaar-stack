//! The two slot files: a new store, recovery, appending and compaction.
//!
//! One slot takes the appends. A compaction writes the other one from its start with the
//! next generation, syncs it, and only then empties the old one, so a slot that is not empty
//! and holds a whole snapshot holds every durable record. Recovery takes the highest
//! generation with an authentic `end`. It cuts a torn tail; other damage and a newer version
//! touch nothing. The caller holds the lock of the state folder. Every call blocks.

use std::fmt;
use std::io;

use super::frame::{Chain, FRAME_HEAD, FRAMING, HEADER_LEN, Header, MAX_FRAME, Start, length};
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
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Io(_) => "the journal cannot be written",
            Self::NoRandom => "the system gives no random bytes",
            Self::Codec(_) => "the journal text is above a bound",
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
            LogError::Codec(_) => Self::Io,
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
        })
    }

    pub(in crate::store) fn slot(&self) -> Slot {
        self.slot
    }

    pub(in crate::store) fn generation(&self) -> u64 {
        self.generation
    }

    /// The bytes written.
    pub(in crate::store) fn end(&self) -> u64 {
        self.end
    }

    /// Writes one plaintext as the next frame; [`SlotLog::sync`] makes it durable.
    pub(in crate::store) fn append(
        &mut self,
        sealer: &Sealer,
        plain: &[u8],
    ) -> Result<(), LogError> {
        if plain.is_empty() || plain.len() > FRAME_BYTES || !plain.len().is_multiple_of(PAD_BYTES) {
            return Err(CodecError::Malformed.into());
        }
        let end = self.end + (FRAMING + plain.len()) as u64;
        if end > MAX_SLOT {
            return Err(CodecError::TooLarge.into());
        }
        let frame = self.chain.seal(sealer.random, plain)?;
        self.file.write_at(self.end, &frame)?;
        self.chain.advance(&frame);
        self.end = end;
        Ok(())
    }

    pub(in crate::store) fn sync(&mut self) -> Result<(), LogError> {
        Ok(self.file.sync()?)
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
    /// Where the last good frame ends.
    end: u64,
    tail: Tail,
}

/// A slot with a header of this store.
struct Candidate<F> {
    slot: Slot,
    file: F,
    size: u64,
    header: Header,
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

/// Reads the headers of both slots and returns those of this store, the highest generation
/// first. A newer version or a file above the bound ends it.
fn candidates<D: Disk>(disk: &D, sealer: &Sealer) -> Result<Vec<Candidate<D::File>>, OpenError> {
    let mut found = Vec::with_capacity(2);
    let mut longest = 0;
    for slot in [Slot::A, Slot::B] {
        let mut file = match disk.open(Name::Slot(slot)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        let size = file.size()?;
        longest = size.max(longest);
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
            Start::Header(_) | Start::Other => {}
        }
    }
    // Only now: a newer version in either slot comes first.
    if longest > MAX_SLOT {
        return Err(OpenError::Damaged);
    }
    found.sort_by_key(|candidate| std::cmp::Reverse(candidate.header.generation));
    Ok(found)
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
    let mut end = HEADER_LEN as u64;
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
            // Zeros are a length that was set and not filled.
            let unfilled = head == [0; FRAME_HEAD] && rest <= MAX_FRAME as u64;
            break if unfilled { Tail::Torn } else { Tail::Damaged };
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
        end += whole;
    };
    Ok(Scan {
        mirror: replay.finish(),
        chain,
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
    let mut body = Vec::new();
    let mut chosen: Option<(Candidate<D::File>, Scan)> = None;
    for mut candidate in candidates(disk, sealer)? {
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
            end,
            tail,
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
    };
    Ok(Recovered {
        mirror,
        log,
        torn: tail == Tail::Torn,
    })
}
