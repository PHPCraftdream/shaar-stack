//! The sealed form of the journal file (SDK-ROTATE-SEAL): a mark of the SDK and
//! then what the program's seal made of the plain document. The SDK holds no key.

use super::record::MAX_DOCUMENT_BYTES;

/// How a program keeps the journal of a [`Rotator`](crate::Rotator) unreadable on
/// disk: an authenticated encryption under a key of its own, given to
/// [`Rotator::open_sealed`](crate::Rotator::open_sealed).
///
/// Both calls run on a blocking thread and do not call the `Rotator`.
pub trait JournalSeal: Send + Sync + 'static {
    /// The sealed form of `plain`, at most 4096 bytes longer than it; `None` when it
    /// cannot be made, which fails the write. Every change of the journal calls
    /// this, so a cipher takes a new nonce each time.
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>>;

    /// What [`JournalSeal::seal`] was given; `None` for anything it did not make
    /// with this key, damaged bytes included.
    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>>;
}

/// The first bytes of a sealed file. The first one is never valid UTF-8, so the
/// plain reader refuses the file whatever the seal makes.
pub(super) const MARK: &[u8] = b"\x89shaar-sealed-journal\n";
/// The most a seal may add to the document.
pub(super) const MAX_SEAL_OVERHEAD: usize = 4096;
/// The read bound of a sealed file.
pub(super) const MAX_SEALED_BYTES: usize = MARK.len() + MAX_DOCUMENT_BYTES + MAX_SEAL_OVERHEAD;

/// The content of a sealed file; `None` when the seal fails or adds too much.
pub(super) fn seal_file(seal: &dyn JournalSeal, plain: &[u8]) -> Option<Vec<u8>> {
    let body = seal
        .seal(plain)
        .filter(|body| body.len() <= plain.len() + MAX_SEAL_OVERHEAD)?;
    Some([MARK, &body].concat())
}

/// The document of a sealed file; `None` without the mark or when the seal
/// refuses what follows it.
pub(super) fn open_file(seal: &dyn JournalSeal, content: &[u8]) -> Option<Vec<u8>> {
    seal.open(content.strip_prefix(MARK)?)
}

/// A seal of tests: a keystream of one byte and a checksum. It hides the text from
/// a search, not from an attacker.
#[cfg(test)]
pub(crate) struct ToySeal(pub(crate) u8);

#[cfg(test)]
impl ToySeal {
    fn tag(&self, plain: &[u8]) -> [u8; 8] {
        let mut hash = 0xcbf2_9ce4_8422_2325_u64 ^ u64::from(self.0);
        for &byte in plain {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
        hash.to_be_bytes()
    }
}

#[cfg(test)]
impl JournalSeal for ToySeal {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let mut out: Vec<u8> = plain.iter().map(|byte| byte ^ self.0).collect();
        out.extend_from_slice(&self.tag(plain));
        Some(out)
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        let (body, tag) = sealed.split_last_chunk::<8>()?;
        let plain: Vec<u8> = body.iter().map(|byte| byte ^ self.0).collect();
        (self.tag(&plain) == *tag).then_some(plain)
    }
}
