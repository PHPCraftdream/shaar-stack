//! The journal of the model and the history: the plaintexts and the slot files that hold them.
//!
//! The writer keeps its own copy of what is saved, a [`Mirror`]. It turns every record into
//! changes to that copy: a whole model becomes the difference from it. The changes of one
//! append go into one [`Batch`] and are never split. A compaction cuts the copy into `part`
//! texts closed by one `end` with the counts. A [`Replay`] reads the texts back in order.
//!
//! On disk each text is one sealed frame of one of two slot files. [`FileJournal`] writes
//! them.

pub(in crate::store) mod codec;
mod delta;
pub(in crate::store) mod frame;
pub(in crate::store) mod slots;
mod writer;

pub use delta::{Changes, Mirror};
pub use writer::FileJournal;

use std::fmt;

use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use self::codec::{Block, Plain};
use crate::core::Language;

/// Every plaintext is padded with spaces to a multiple of this.
pub const PAD_BYTES: usize = 256;
/// Largest plaintext of one frame (1 MiB).
pub const FRAME_BYTES: usize = 1024 * 1024;
/// Largest plaintext of one `part` (256 KiB).
pub const PART_BYTES: usize = 256 * 1024;
/// Most parts of one snapshot.
pub const MAX_PARTS: usize = 1024;
/// Most changes in one frame.
pub const MAX_FRAME_CHANGES: usize = 16 * 1024;
/// Most removed key labels remembered at once.
pub const MAX_REMOVED_KEYS: usize = 4096;

/// Why a plaintext was not written or not read; carries none of it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodecError {
    /// Not a padded text of this format: the padding, the syntax, an unknown field or kind,
    /// or a value or count out of its bounds.
    Malformed,
    /// A text, an append or a list is above its bound.
    TooLarge,
    /// A text or a change stands where it may not.
    Order,
    /// The parts do not add up to the counts of their end.
    Counts,
    /// A change does not fit what is saved.
    Refused,
}

impl fmt::Display for CodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Malformed => "the journal text is malformed",
            Self::TooLarge => "the journal text is above a bound",
            Self::Order => "the journal texts are out of order",
            Self::Counts => "the snapshot does not match its counts",
            Self::Refused => "a change does not fit the saved state",
        })
    }
}

impl std::error::Error for CodecError {}

// Settings are read leniently: a damaged value never refuses the store.

/// The default of the request switch of an address, also for a text written before it.
fn on() -> bool {
    true
}

/// Whether the request switch stands at its default, so that it is not written.
fn is_on(on: &bool) -> bool {
    *on
}

/// Anything but `true` reads as off.
fn switch<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(serde_json::Value::deserialize(deserializer)?.as_bool() == Some(true))
}

/// Anything but a known code reads as no choice.
fn choice<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Language>, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(value.as_str().and_then(Language::from_code))
}

/// A `batch` text being filled with whole appends.
pub struct Batch(Block);

impl Default for Batch {
    fn default() -> Self {
        Self(Block::batch())
    }
}

impl Batch {
    /// Takes the changes of one append. `false`: they do not fit and nothing was taken; an
    /// empty batch takes every append that [`Mirror::append`] returned.
    pub fn push(&mut self, changes: &Changes) -> bool {
        self.0.push(changes.text(), changes.count())
    }

    /// Whether there is nothing to write.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The padded plaintext.
    pub fn finish(self) -> Zeroizing<Vec<u8>> {
        self.0.finish()
    }
}

/// Reads the plaintexts of one slot in their order: the parts, the end, then the batches.
/// After an error it holds a half-applied state and must be discarded.
#[derive(Default)]
pub struct Replay {
    mirror: Mirror,
    parts: usize,
    complete: bool,
    /// A batch removed something.
    removed: bool,
}

impl Replay {
    /// Applies the next plaintext.
    pub fn read(&mut self, plain: &[u8]) -> Result<(), CodecError> {
        match codec::decode(plain)? {
            Plain::Part(part) => {
                if self.complete || part.n != self.parts {
                    return Err(CodecError::Order);
                }
                if self.parts >= MAX_PARTS {
                    return Err(CodecError::TooLarge);
                }
                for op in part.ops.0 {
                    let change = op.change()?;
                    if !change.builds() {
                        return Err(CodecError::Order);
                    }
                    self.mirror.apply(change)?;
                }
                self.parts += 1;
            }
            Plain::End(counts) => {
                if self.complete {
                    return Err(CodecError::Order);
                }
                if counts != self.mirror.counts(self.parts) {
                    return Err(CodecError::Counts);
                }
                self.complete = true;
            }
            Plain::Batch(batch) => {
                if !self.complete {
                    return Err(CodecError::Order);
                }
                for op in batch.ops.0 {
                    let change = op.change()?;
                    self.removed |= change.removes();
                    self.mirror.apply(change)?;
                }
            }
        }
        Ok(())
    }

    /// Whether a batch removed something that owes a compaction.
    fn removed(&self) -> bool {
        self.removed
    }

    /// Whether the end of the snapshot was read.
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// The state that was read; `None` without a complete snapshot.
    pub fn finish(self) -> Option<Mirror> {
        self.complete.then_some(self.mirror)
    }
}
