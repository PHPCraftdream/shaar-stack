//! Best-effort persistence of agreed bootstrap DNS positives (leaf
//! DNS-CACHE-B2).
//!
//! The cache of agreed positive answers survives process restarts: it is
//! stored as one ktav document at `identity::default_data_dir()` /
//! `bootstrap-dns-v1.ktav`, bound to the fingerprint of the embedded
//! resolver catalog only. At most 16 names and 16 KiB are persisted, and
//! the live pair-acceptance time is stored as Unix seconds so it survives
//! a reload unchanged at second granularity. Every operation is
//! best-effort: any I/O, parse, or validation failure drops the persisted
//! view and never blocks or fails startup. This module performs no
//! permission, ACL, or other privileged filesystem work, and it never
//! touches the real user data dir in tests (tests always pass explicit
//! temporary directories).
//!
//! Module placement note: `mod.rs` of `preflight` is outside this leaf's
//! scope, so `resolve.rs` declares this module with an explicit `#[path]`
//! attribute pointing at `preflight/persist/mod.rs`.

pub(crate) mod file;
pub(crate) mod format;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "fieldset_tests.rs"]
mod fieldset_tests;

// Relocated persisted-selector test modules (leaf DNS-CACHE-B2): declared
// HERE — never through `secure/select/tests/mod.rs` — so every persisted
// load-path test lives in the persistence subtree. The select types they
// exercise are visible at exactly `pub(in crate::startup::preflight)`,
// and these modules never touch the real user data directory.
#[cfg(test)]
#[path = "selector_tests.rs"]
mod selector_tests;

#[cfg(test)]
#[path = "restore_tests.rs"]
mod restore_tests;

use std::fmt;
use std::net::Ipv4Addr;
use std::path::Path;

/// Persisted document file name under the default data directory.
pub(crate) const FILE_NAME: &str = "bootstrap-dns-v1.ktav";
/// Upper bound for one persisted document file in bytes.
pub(crate) const MAX_FILE_BYTES: u64 = 16 * 1024;
/// Upper bound for persisted names; mirrors the live cache bound.
pub(crate) const MAX_ENTRIES: usize = 16;

/// Fixed, redacted classification of a persistence read, validation, or
/// write failure. The variant set is exhaustive and closed: NO path, file
/// name, document content, key, or address is ever carried, and both
/// `Debug` and `Display` render only the fixed class. Every caller stays
/// best-effort: any status drops the persisted view (or the write) and
/// never blocks or fails startup.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum CacheIoStatus {
    /// No persisted document exists yet (a first run) — not a failure.
    Missing,
    /// The document on disk exceeds [`MAX_FILE_BYTES`] bytes.
    Oversize,
    /// The document is not UTF-8 or is not a parseable ktav document.
    InvalidFormat,
    /// The document parsed but was rejected: wrong version, foreign
    /// fingerprint, non-canonical/duplicate names, future agreement
    /// stamps, malformed addresses, or an entry-list overflow.
    Mismatch,
    /// Any other filesystem error while reading or writing.
    Io,
    /// The path exists but is not a regular file (directory, symlink,
    /// FIFO, ...): rejected from `symlink_metadata` BEFORE any open.
    NotRegular,
    /// The bounded cold read did not finish within its fixed short limit;
    /// like every other class it is redacted and the caller proceeds from
    /// an empty cache.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the production timeout is reported by B3c")
    )]
    Timeout,
}

impl fmt::Display for CacheIoStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Missing => "no persisted document",
            Self::Oversize => "persisted document oversize",
            Self::InvalidFormat => "persisted document unparseable",
            Self::Mismatch => "persisted document rejected",
            Self::Io => "persisted document io error",
            Self::NotRegular => "persisted document not a regular file",
            Self::Timeout => "persisted document read timeout",
        };
        f.write_str(text)
    }
}

/// One exported positive: name, address, live agreement time in Unix
/// milliseconds. The DNS TTL is not exported (not an approved field).
pub(crate) type Exported = (String, Ipv4Addr, u64);

/// Load usable persisted entries for `fingerprint` as of `now_ms` (Unix
/// milliseconds; agreement timestamps in the future reject the document)
/// with a fixed [`CacheIoStatus`] classification of any failure; callers
/// stay best-effort and drop the persisted view on any status.
pub(crate) fn load(
    path: &Path,
    fingerprint: u64,
    now_ms: u64,
) -> Result<Vec<Exported>, CacheIoStatus> {
    file::load(path, fingerprint, now_ms)
}

/// Persist `entries` for `fingerprint`; `Ok(())` only when the document
/// was fully written (temp file plus atomic rename within the same
/// directory), otherwise the fixed [`CacheIoStatus`] class.
pub(crate) fn save(
    path: &Path,
    fingerprint: u64,
    entries: &[Exported],
) -> Result<(), CacheIoStatus> {
    let document = format::Document::new(fingerprint, entries);
    file::save(path, &document)
}
