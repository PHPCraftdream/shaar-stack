// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Persistence of DHT warm-start endpoints (leaf DHT-WARM-1, part B1).
//!
//! The set of recently verified DHT endpoints survives process restarts:
//! it is stored as one plain-text ktav document on the user's disk. This
//! module performs NO privileged work (no permission, ACL, or service
//! manipulation), NEVER waits on the network, and starts no thread, task,
//! or timer — leaf B2 wires it into the publisher coordinator. Only IPv4
//! endpoint addresses are persisted. Everything read from disk is
//! UNTRUSTED input: parse and validation failures map to fixed, redacted
//! statuses that carry no path, content, or address.

pub(crate) mod file;
pub(crate) mod format;
pub(crate) mod merge;
pub(crate) mod policy;

use std::fmt;
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};

/// Persisted document file name under the data directory.
#[allow(dead_code)] // wired by leaf B2
pub(crate) const FILE_NAME: &str = "dht-warm-v1.ktav";
/// Upper bound for one persisted document file in bytes.
#[allow(dead_code)] // wired by leaf B2
pub(crate) const MAX_FILE_BYTES: u64 = 4096;
/// Upper bound for persisted entries; mirrors the merge truncation bound.
#[allow(dead_code)] // wired by leaf B2
pub(crate) const MAX_ENTRIES: usize = 16;
/// Entries older than this (7 days) are dropped on merge/load refresh.
#[allow(dead_code)] // wired by leaf B2
pub(crate) const MAX_AGE_SECS: u64 = 604_800;

/// The data-directory-relative default path (a PURE function: B1 never
/// calls `crate::identity::default_data_dir`; the caller supplies the dir).
#[allow(dead_code)] // wired by leaf B2
pub(crate) fn default_path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE_NAME)
}

/// One persisted warm-start endpoint with its last verification time in
/// whole Unix seconds.
#[allow(dead_code)] // wired by leaf B2
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stored {
    pub(crate) address: SocketAddrV4,
    pub(crate) verified_at_secs: u64,
}

/// The outcome of a cache read. Every refusal carries an EMPTY entry list
/// and a zero drop count; `dropped` counts only policy drops of a VALID
/// document.
#[allow(dead_code)] // wired by leaf B2
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Loaded {
    pub(crate) status: LoadStatus,
    pub(crate) entries: Vec<Stored>,
    pub(crate) dropped: usize,
}

/// Fixed, redacted classification of a cache read. The variant set is
/// closed: NO path, file name, document content, or address is ever
/// carried; both `Debug` and `Display` render only the fixed phrase.
#[allow(dead_code)] // wired by leaf B2
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoadStatus {
    /// No persisted document exists yet (a first run) — not a failure.
    Absent,
    /// The document was read, validated, and loaded.
    Loaded,
    /// The document is not UTF-8 or is not a parseable/valid ktav document.
    Corrupt,
    /// The document on disk exceeds [`MAX_FILE_BYTES`] bytes.
    Oversized,
    /// The document declares a format version other than 1.
    WrongVersion,
    /// The path exists but is not a regular file (directory, symlink, ...).
    NotRegularFile,
    /// Any other filesystem error while reading.
    Io,
}

impl fmt::Display for LoadStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Absent => "no persisted document",
            Self::Loaded => "persisted document loaded",
            Self::Corrupt => "persisted document corrupt",
            Self::Oversized => "persisted document oversize",
            Self::WrongVersion => "persisted document wrong version",
            Self::NotRegularFile => "persisted document not a regular file",
            Self::Io => "persisted document io error",
        };
        f.write_str(text)
    }
}

/// Fixed classification of a cache write. `Written` carries only the
/// entry COUNT (a bare number is allowed in redaction), never a path or
/// an address.
#[allow(dead_code)] // wired by leaf B2
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteStatus {
    /// The document was written; the count is its entry count.
    Written(usize),
    /// Every input entry was rejected by the policy; nothing was written.
    Empty,
    /// The rendered document exceeds [`MAX_FILE_BYTES`] bytes.
    TooLarge,
    /// Any other filesystem or serialization error.
    Io,
}

impl fmt::Display for WriteStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Written(count) => return write!(f, "written {count} entries"),
            Self::Empty => "nothing to write",
            Self::TooLarge => "document too large",
            Self::Io => "write io error",
        };
        f.write_str(text)
    }
}

/// Load usable persisted entries as of `now_secs` (Unix seconds) with the
/// given address policy; any non-loaded status means an EMPTY warm list.
#[allow(dead_code)] // wired by leaf B2
pub(crate) fn read_cache(path: &Path, now_secs: u64, policy: policy::AddressPolicy) -> Loaded {
    file::read_cache(path, now_secs, policy)
}

/// Filter `entries` through the policy, cap at [`MAX_ENTRIES`] (input
/// arrives already merged and newest-first; the cap is defensive), render
/// and atomically write the document. `Ok(count)` is the number of entries
/// the written document contains. When nothing survives the filter, the
/// filesystem is NOT touched and `Err(WriteStatus::Empty)` is returned.
#[allow(dead_code)] // wired by leaf B2
pub(crate) fn write_cache(
    path: &Path,
    entries: &[Stored],
    policy: policy::AddressPolicy,
) -> Result<usize, WriteStatus> {
    let kept: Vec<Stored> = entries
        .iter()
        .copied()
        .filter(|stored| policy.accepts(stored.address))
        .take(MAX_ENTRIES)
        .collect();
    if kept.is_empty() {
        return Err(WriteStatus::Empty);
    }
    let document = format::Document::new(&kept);
    file::write_cache(path, &document)
}

/// The loaded endpoints' addresses, newest first (entries are stored
/// newest-first and the loader preserves file order); empty for every
/// non-loaded status.
#[allow(dead_code)] // wired by leaf B2
pub(crate) fn candidates(loaded: &Loaded) -> Vec<SocketAddrV4> {
    loaded.entries.iter().map(|stored| stored.address).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_path_joins_the_file_name() {
        let dir = std::path::Path::new("data");
        assert_eq!(
            default_path(dir),
            std::path::PathBuf::from("data").join(FILE_NAME)
        );
    }
}
