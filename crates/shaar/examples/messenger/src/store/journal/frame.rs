//! The bytes of a slot file: a plain header, then sealed frames.
//!
//! The header is the magic `SHAARMJL` (8), the version (1), the vault id (16), a random file
//! id (16) and the generation (8). A frame is `len` (4), its complement (4), a nonce (24),
//! `len` bytes of ciphertext and a tag (16). Numbers are big-endian. The associated data of a
//! frame is the header of its slot, its sequence number from zero, the tag of the frame
//! before it (zeros for the first) and `len`, so a frame reads only where it was written.

use super::{FRAME_BYTES, PAD_BYTES};
use crate::store::seal::{self, Key, NONCE_LEN, NoRandom, Random, TAG_LEN};

const MAGIC: &[u8; 8] = b"SHAARMJL";
const VERSION: u8 = 1;
const ID_LEN: usize = 16;

const VERSION_AT: usize = MAGIC.len();
const VAULT_AT: usize = VERSION_AT + 1;
const FILE_AT: usize = VAULT_AT + ID_LEN;
const GENERATION_AT: usize = FILE_AT + ID_LEN;
/// Bytes of a slot header.
pub(in crate::store) const HEADER_LEN: usize = GENERATION_AT + 8;

const NONCE_AT: usize = 8;
/// Bytes of a frame before its ciphertext.
pub(in crate::store) const FRAME_HEAD: usize = NONCE_AT + NONCE_LEN;
/// Bytes of a frame that are not its ciphertext.
pub(in crate::store) const FRAMING: usize = FRAME_HEAD + TAG_LEN;
/// Largest frame.
pub(in crate::store) const MAX_FRAME: usize = FRAMING + FRAME_BYTES;

const AAD_LEN: usize = HEADER_LEN + 8 + TAG_LEN + 4;

/// What the header of a slot says.
pub(in crate::store) struct Header {
    pub(in crate::store) vault_id: [u8; ID_LEN],
    /// Drawn anew each time the slot is written from its start.
    pub(in crate::store) file_id: [u8; ID_LEN],
    pub(in crate::store) generation: u64,
}

/// The start of a slot file, as far as no key is needed.
pub(in crate::store) enum Start {
    Header(Header),
    /// A version above this one.
    Newer,
    /// No header: an empty or half-written file, or damage.
    Other,
}

impl Header {
    pub(in crate::store) fn encode(&self) -> [u8; HEADER_LEN] {
        let mut bytes = [0; HEADER_LEN];
        bytes[..VERSION_AT].copy_from_slice(MAGIC);
        bytes[VERSION_AT] = VERSION;
        bytes[VAULT_AT..FILE_AT].copy_from_slice(&self.vault_id);
        bytes[FILE_AT..GENERATION_AT].copy_from_slice(&self.file_id);
        bytes[GENERATION_AT..].copy_from_slice(&self.generation.to_be_bytes());
        bytes
    }

    /// Reads the first bytes of a file; `bytes` may be shorter than a header.
    pub(in crate::store) fn read(bytes: &[u8]) -> Start {
        if !bytes.starts_with(MAGIC) {
            return Start::Other;
        }
        match bytes.get(VERSION_AT) {
            Some(&version) if version > VERSION => Start::Newer,
            Some(&VERSION) if bytes.len() >= HEADER_LEN => {
                let id = |at: usize| {
                    let mut id = [0; ID_LEN];
                    id.copy_from_slice(&bytes[at..at + ID_LEN]);
                    id
                };
                let mut generation = [0; 8];
                generation.copy_from_slice(&bytes[GENERATION_AT..HEADER_LEN]);
                Start::Header(Self {
                    vault_id: id(VAULT_AT),
                    file_id: id(FILE_AT),
                    generation: u64::from_be_bytes(generation),
                })
            }
            _ => Start::Other,
        }
    }
}

/// The length of the ciphertext that `head` announces; `None` when the two copies disagree
/// or no writer writes such a length.
pub(in crate::store) fn length(head: &[u8; FRAME_HEAD]) -> Option<usize> {
    let word = |at: usize| {
        let mut word = [0; 4];
        word.copy_from_slice(&head[at..at + 4]);
        u32::from_be_bytes(word)
    };
    let (len, complement) = (word(0), word(4));
    if len != !complement {
        return None;
    }
    let len = usize::try_from(len).ok()?;
    (len > 0 && len <= FRAME_BYTES && len.is_multiple_of(PAD_BYTES)).then_some(len)
}

/// Where the next frame of one slot stands.
pub(in crate::store) struct Chain {
    key: Key,
    header: [u8; HEADER_LEN],
    sequence: u64,
    previous: [u8; TAG_LEN],
}

impl Chain {
    pub(in crate::store) fn new(key: Key, header: &Header) -> Self {
        Self {
            key,
            header: header.encode(),
            sequence: 0,
            previous: [0; TAG_LEN],
        }
    }

    fn aad(&self, len: u32) -> [u8; AAD_LEN] {
        let mut aad = [0; AAD_LEN];
        let (header, rest) = aad.split_at_mut(HEADER_LEN);
        header.copy_from_slice(&self.header);
        rest[..8].copy_from_slice(&self.sequence.to_be_bytes());
        rest[8..8 + TAG_LEN].copy_from_slice(&self.previous);
        rest[8 + TAG_LEN..].copy_from_slice(&len.to_be_bytes());
        aad
    }

    fn pass(&mut self, tag: [u8; TAG_LEN]) {
        self.sequence += 1;
        self.previous = tag;
    }

    /// The next frame around `plain`, which is at most [`FRAME_BYTES`]. The chain moves on
    /// with [`Chain::advance`], once the frame is written.
    pub(in crate::store) fn seal(&self, random: Random, plain: &[u8]) -> Result<Vec<u8>, NoRandom> {
        let len = u32::try_from(plain.len()).expect("a frame is far below 4 GiB");
        let mut frame = Vec::with_capacity(FRAMING + plain.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&(!len).to_be_bytes());
        frame.resize(FRAME_HEAD, 0);
        frame.extend_from_slice(plain);
        let aad = self.aad(len);
        let (nonce, tag) = seal::seal(&self.key, random, &aad, &mut frame[FRAME_HEAD..])?;
        frame[NONCE_AT..FRAME_HEAD].copy_from_slice(&nonce);
        frame.extend_from_slice(&tag);
        Ok(frame)
    }

    /// Passes a frame that [`Chain::seal`] made.
    pub(in crate::store) fn advance(&mut self, frame: &[u8]) {
        let mut tag = [0; TAG_LEN];
        tag.copy_from_slice(&frame[frame.len() - TAG_LEN..]);
        self.pass(tag);
    }

    /// Opens the next frame in place and passes it: `body` is its ciphertext and tag, of the
    /// length that [`length`] gave for `head`. `None`: it is not the frame written here.
    pub(in crate::store) fn open<'a>(
        &mut self,
        head: &[u8; FRAME_HEAD],
        body: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        let text_len = body.len().checked_sub(TAG_LEN)?;
        let (text, tail) = body.split_at_mut(text_len);
        let mut nonce = [0; NONCE_LEN];
        nonce.copy_from_slice(&head[NONCE_AT..]);
        let mut tag = [0; TAG_LEN];
        tag.copy_from_slice(tail);
        let aad = self.aad(u32::try_from(text.len()).ok()?);
        if !seal::open(&self.key, &nonce, &aad, text, &tag) {
            return None;
        }
        self.pass(tag);
        Some(text)
    }
}
