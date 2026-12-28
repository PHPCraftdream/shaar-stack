//! The plaintext of one frame: a `part` or a `batch` being filled with encoded changes, and
//! the wiped buffer they are encoded into.

use std::io;

use zeroize::Zeroizing;

use super::{FRAME_BYTES, MAX_FRAME_CHANGES, PAD_BYTES, PART_BYTES};

/// What closes a `part` or a `batch`.
const TAIL: &[u8] = b"]}}";
const BATCH_HEAD: &str = r#"{"batch":{"ops":["#;

/// A plaintext being written: wiped when it is dropped, and no copy stays behind when it
/// grows.
#[derive(Default)]
pub(in crate::store) struct Wiped(Zeroizing<Vec<u8>>);

impl Wiped {
    pub(in crate::store) fn extend(&mut self, bytes: &[u8]) {
        let needed = self.0.len() + bytes.len();
        if needed > self.0.capacity() {
            let mut larger = Zeroizing::new(Vec::with_capacity(needed.next_power_of_two()));
            larger.extend_from_slice(&self.0);
            self.0 = larger;
        }
        self.0.extend_from_slice(bytes);
    }

    pub(in crate::store) fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Empties it for the next use; the room is wiped with the buffer.
    pub(in crate::store) fn clear(&mut self) {
        self.0.clear();
    }
}

impl io::Write for Wiped {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Adds the spaces up to the next multiple of [`PAD_BYTES`].
pub(in crate::store) fn pad(mut text: Wiped) -> Zeroizing<Vec<u8>> {
    let length = text.bytes().len();
    text.extend(&[b' '; PAD_BYTES][..length.next_multiple_of(PAD_BYTES) - length]);
    text.0
}

/// A `part` or a `batch` being filled with encoded changes.
pub(in crate::store) struct Block {
    text: Wiped,
    changes: usize,
    limit: usize,
}

impl Block {
    /// Bytes of a `batch` that are not its changes.
    pub(in crate::store) const BATCH_OVERHEAD: usize = BATCH_HEAD.len() + TAIL.len();

    pub(in crate::store) fn batch() -> Self {
        Self::new(BATCH_HEAD.as_bytes(), FRAME_BYTES)
    }

    pub(in crate::store) fn part(number: usize) -> Self {
        let head = format!(r#"{{"part":{{"n":{number},"ops":["#);
        Self::new(head.as_bytes(), PART_BYTES)
    }

    // Both limits are multiples of the padding, so padding never passes them.
    fn new(head: &[u8], limit: usize) -> Self {
        let mut text = Wiped::default();
        text.extend(head);
        Self {
            text,
            changes: 0,
            limit,
        }
    }

    /// Adds `count` changes joined by commas; `false`, adding nothing, when they do not fit.
    pub(in crate::store) fn push(&mut self, changes: &[u8], count: usize) -> bool {
        if count == 0 {
            return true;
        }
        let comma = usize::from(self.changes > 0);
        if self.changes + count > MAX_FRAME_CHANGES
            || self.text.bytes().len() + comma + changes.len() + TAIL.len() > self.limit
        {
            return false;
        }
        if comma > 0 {
            self.text.extend(b",");
        }
        self.text.extend(changes);
        self.changes += count;
        true
    }

    pub(in crate::store) fn is_empty(&self) -> bool {
        self.changes == 0
    }

    pub(in crate::store) fn finish(mut self) -> Zeroizing<Vec<u8>> {
        self.text.extend(TAIL);
        pad(self.text)
    }
}
