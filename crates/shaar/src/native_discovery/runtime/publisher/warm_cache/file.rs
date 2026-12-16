// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Filesystem layer of the warm-start endpoint cache: plain `std::fs`
//! only, no privileged work.
//!
//! Writes are best-effort and interruption-safe: the document is fully
//! rendered through `ktav` first (an oversize render is refused BEFORE any
//! filesystem touch), written to a UNIQUE sibling temp file (pid plus a
//! process-wide counter, so concurrent writers or crashed predecessors can
//! never collide), created with `create_new(true)`, flushed with
//! `sync_all`, closed, and then atomically renamed onto the target WITHOUT
//! unlinking it first (`fs::rename` is atomic within one filesystem
//! volume; on Windows it maps to `MoveFileExW` with
//! `MOVEFILE_REPLACE_EXISTING`). On ANY error after the temp file was
//! created, the temp file is removed best-effort before the error is
//! returned. On Unix the containing directory is `sync_all`-ed afterwards
//! (best-effort) so the rename itself is durable. Reads check the file
//! kind via `symlink_metadata` BEFORE opening (only a regular file is
//! admitted; a directory, symlink, or FIFO is refused without ever being
//! opened) and never read more than the byte bound plus one (the
//! proof-of-oversize byte). A malformed parse must fail as `Corrupt`
//! before validation; the document is flat and its entry count is
//! validated, so no nesting-depth guard is needed (a depth explosion
//! cannot produce a valid version-1 document).

use std::fs;
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::format::{DecodeStatus, Document};
use super::policy::AddressPolicy;
use super::{LoadStatus, Loaded, MAX_FILE_BYTES, WriteStatus};

/// Load and validate the persisted document with a fixed, redacted
/// [`LoadStatus`] classification of any refusal; at most
/// [`MAX_FILE_BYTES`] plus one byte are ever read. On EVERY refusal the
/// entry list is empty and `dropped` is 0 (it counts only policy drops of
/// a VALID document).
#[allow(dead_code)] // wired by leaf B2
pub(crate) fn read_cache(path: &Path, now_secs: u64, policy: AddressPolicy) -> Loaded {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) => {
            let status = if error.kind() == std::io::ErrorKind::NotFound {
                LoadStatus::Absent
            } else {
                LoadStatus::Io
            };
            return Loaded {
                status,
                entries: Vec::new(),
                dropped: 0,
            };
        }
    };
    if !meta.is_file() {
        // Wrong kind (directory, symlink, FIFO, ...): refused WITHOUT
        // opening it, identically on Windows and Unix.
        return Loaded {
            status: LoadStatus::NotRegularFile,
            entries: Vec::new(),
            dropped: 0,
        };
    }
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(_) => {
            return Loaded {
                status: LoadStatus::Io,
                entries: Vec::new(),
                dropped: 0,
            };
        }
    };
    // Bounded read: cap + 1 so an oversized file is detected without
    // buffering arbitrary content (the extra byte is the oversize proof).
    let mut bounded = file.take(MAX_FILE_BYTES + 1);
    let mut bytes = Vec::new();
    if bounded.read_to_end(&mut bytes).is_err() {
        return Loaded {
            status: LoadStatus::Io,
            entries: Vec::new(),
            dropped: 0,
        };
    }
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Loaded {
            status: LoadStatus::Oversized,
            entries: Vec::new(),
            dropped: 0,
        };
    }
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => {
            return Loaded {
                status: LoadStatus::Corrupt,
                entries: Vec::new(),
                dropped: 0,
            };
        }
    };
    // Parse BEFORE validation: a malformed document fails as Corrupt
    // before any validation rule runs.
    let document: Document = match ktav::from_str(&text) {
        Ok(document) => document,
        Err(_) => {
            return Loaded {
                status: LoadStatus::Corrupt,
                entries: Vec::new(),
                dropped: 0,
            };
        }
    };
    match document.validated(now_secs, policy) {
        Ok((entries, dropped)) => Loaded {
            status: LoadStatus::Loaded,
            entries,
            dropped,
        },
        Err(DecodeStatus::WrongVersion) => Loaded {
            status: LoadStatus::WrongVersion,
            entries: Vec::new(),
            dropped: 0,
        },
        Err(DecodeStatus::Corrupt) => Loaded {
            status: LoadStatus::Corrupt,
            entries: Vec::new(),
            dropped: 0,
        },
    }
}

/// Render and atomically write the document; `Ok(count)` is the number of
/// entries the written document contains. The size guard runs BEFORE any
/// filesystem touch.
#[allow(dead_code)] // wired by leaf B2
pub(crate) fn write_cache(path: &Path, document: &Document) -> Result<usize, WriteStatus> {
    let text = match ktav::to_string(document) {
        Ok(text) => text,
        Err(_) => return Err(WriteStatus::Io),
    };
    if text.len() > MAX_FILE_BYTES as usize {
        return Err(WriteStatus::TooLarge);
    }
    commit(path, &text)?;
    Ok(document.entries.len())
}

/// The atomic replacement flow. Size bound proof: the longest address
/// text is "255.255.255.255:65535" (21 bytes) and one entry renders as
/// roughly `[{address: "255.255.255.255:65535", verified_at_secs:
/// 9999999999}]` — about 60 bytes — so 16 entries render well under 1000
/// bytes, far below the 4096-byte cap (asserted by a test).
fn commit(path: &Path, text: &str) -> Result<(), WriteStatus> {
    let Some(parent) = path.parent() else {
        return Err(WriteStatus::Io);
    };
    let Some(temp) = unique_temp_sibling(path) else {
        return Err(WriteStatus::Io);
    };
    let result = write_via_temp(&temp, text);
    if result.is_err() {
        // Any post-create failure: remove the temp file best-effort so no
        // `.tmp` litter survives a failed write.
        let _ = fs::remove_file(&temp);
        return result;
    }
    // The rename is atomic within one filesystem volume; no unlink-first
    // step exists. On Windows it replaces an existing target atomically.
    if fs::rename(&temp, path).is_err() {
        let _ = fs::remove_file(&temp);
        return Err(WriteStatus::Io);
    }
    // Unix only: make the directory entry itself durable (best-effort;
    // Windows has no portable directory-handle equivalent for this).
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}

/// Write `text` to the unique temp path and flush it.
fn write_via_temp(temp: &Path, text: &str) -> Result<(), WriteStatus> {
    // `create_new`: the temp file exists ONLY if this writer created it —
    // a collided or stale name fails closed instead of clobbering another
    // writer's in-flight replacement.
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temp)
    {
        Ok(file) => file,
        Err(_) => return Err(WriteStatus::Io),
    };
    if file.write_all(text.as_bytes()).is_err() || file.sync_all().is_err() {
        return Err(WriteStatus::Io);
    }
    // Close BEFORE the rename: an open handle must never outlive the
    // replacement it participates in.
    drop(file);
    Ok(())
}

/// A UNIQUE `.tmp` sibling path per writer: pinned file name, process id,
/// and a process-wide counter, so concurrent writers and crashed
/// predecessors can never share (or silently reuse) a temp path.
fn unique_temp_sibling(path: &Path) -> Option<PathBuf> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let name = path.file_name()?.to_os_string();
    Some(path.with_file_name(format!(
        "{}.{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::super::format::{Document, Entry, VERSION};
    use super::super::{MAX_ENTRIES, Stored, candidates};
    use super::*;

    const NOW: u64 = 2_000_000_000;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    /// Unique temp path per test process: pid plus a static counter, so
    /// concurrently running tests never share a path and the real user
    /// data dir is never touched.
    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "shaar-warm-b1-{}-{}-{}.ktav",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            tag
        ))
    }

    fn stored(octets: [u8; 4], port: u16, verified_at_secs: u64) -> Stored {
        Stored {
            address: SocketAddrV4::new(Ipv4Addr::from(octets), port),
            verified_at_secs,
        }
    }

    /// (t1) Round trip: 3 newest-first entries write and read back
    /// identical, file order preserved; `candidates` returns the
    /// addresses newest-first.
    #[test]
    fn round_trip_preserves_order_and_candidates_are_newest_first() {
        let path = temp_path("t1");
        let entries = vec![
            stored([93, 184, 216, 1], 6881, NOW),
            stored([93, 184, 216, 2], 6882, NOW - 1),
            stored([93, 184, 216, 3], 6883, NOW - 2),
        ];
        assert_eq!(
            super::super::write_cache(&path, &entries, AddressPolicy::PublicOnly),
            Ok(3)
        );
        let loaded = read_cache(&path, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.status, LoadStatus::Loaded);
        assert_eq!(loaded.entries, entries);
        assert_eq!(loaded.dropped, 0);
        let addresses: Vec<SocketAddrV4> = entries.iter().map(|s| s.address).collect();
        assert_eq!(candidates(&loaded), addresses);
        let _ = fs::remove_file(&path);
    }

    /// (t2) A missing path is Absent with an empty list; candidates empty.
    #[test]
    fn absent_path_is_absent_with_empty_entries() {
        let path = temp_path("t2");
        let loaded = read_cache(&path, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.status, LoadStatus::Absent);
        assert!(loaded.entries.is_empty());
        assert_eq!(loaded.dropped, 0);
        assert!(candidates(&loaded).is_empty());
    }

    /// (t3) A 4097-byte regular file is Oversized with an EMPTY list.
    #[test]
    fn oversized_file_is_oversized() {
        let path = temp_path("t3");
        fs::write(&path, vec![b'v'; 4097]).expect("temp write");
        let loaded = read_cache(&path, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.status, LoadStatus::Oversized);
        assert!(loaded.entries.is_empty());
        assert_eq!(loaded.dropped, 0);
        let _ = fs::remove_file(&path);
    }

    /// (t4) A directory at the path is NotRegularFile (pre-open check).
    #[test]
    fn directory_target_is_not_regular_file() {
        let dir = temp_path("t4");
        fs::create_dir_all(&dir).expect("temp dir");
        let loaded = read_cache(&dir, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.status, LoadStatus::NotRegularFile);
        assert!(loaded.entries.is_empty());
        fs::remove_dir(&dir).expect("cleanup");
    }

    /// (t5) A hand-rendered version-2 document is WrongVersion, empty.
    #[test]
    fn wrong_version_document_is_wrong_version() {
        let path = temp_path("t5");
        let document = Document {
            version: VERSION + 1,
            entries: vec![Entry {
                address: "203.0.113.1:6881".to_owned(),
                verified_at_secs: 1,
            }],
        };
        let text = ktav::to_string(&document).expect("ktav render");
        fs::write(&path, text).expect("temp write");
        let loaded = read_cache(&path, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.status, LoadStatus::WrongVersion);
        assert!(loaded.entries.is_empty());
        assert_eq!(loaded.dropped, 0);
        let _ = fs::remove_file(&path);
    }

    /// (t6) Garbage bytes are Corrupt, empty.
    #[test]
    fn garbage_bytes_are_corrupt() {
        let path = temp_path("t6");
        fs::write(&path, "not a ktav doc {").expect("temp write");
        let loaded = read_cache(&path, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.status, LoadStatus::Corrupt);
        assert!(loaded.entries.is_empty());
        let _ = fs::remove_file(&path);
    }

    /// (t7) A duplicate-address document is Corrupt, empty.
    #[test]
    fn duplicate_address_document_is_corrupt() {
        let path = temp_path("t7");
        let document = Document {
            version: VERSION,
            entries: vec![
                Entry {
                    address: "203.0.113.1:6881".to_owned(),
                    verified_at_secs: 2,
                },
                Entry {
                    address: "203.0.113.1:6881".to_owned(),
                    verified_at_secs: 1,
                },
            ],
        };
        let text = ktav::to_string(&document).expect("ktav render");
        fs::write(&path, text).expect("temp write");
        let loaded = read_cache(&path, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.status, LoadStatus::Corrupt);
        assert!(loaded.entries.is_empty());
        let _ = fs::remove_file(&path);
    }

    /// (t8) A port-0 entry is Corrupt.
    #[test]
    fn port_zero_document_is_corrupt() {
        let path = temp_path("t8");
        let document = Document {
            version: VERSION,
            entries: vec![Entry {
                address: "203.0.113.1:0".to_owned(),
                verified_at_secs: 1,
            }],
        };
        let text = ktav::to_string(&document).expect("ktav render");
        fs::write(&path, text).expect("temp write");
        let loaded = read_cache(&path, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.status, LoadStatus::Corrupt);
        assert!(loaded.entries.is_empty());
        let _ = fs::remove_file(&path);
    }

    /// (t9) An IPv6-text entry is Corrupt.
    #[test]
    fn ipv6_text_document_is_corrupt() {
        let path = temp_path("t9");
        let document = Document {
            version: VERSION,
            entries: vec![Entry {
                address: "::1:6881".to_owned(),
                verified_at_secs: 1,
            }],
        };
        let text = ktav::to_string(&document).expect("ktav render");
        fs::write(&path, text).expect("temp write");
        let loaded = read_cache(&path, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.status, LoadStatus::Corrupt);
        assert!(loaded.entries.is_empty());
        let _ = fs::remove_file(&path);
    }

    /// (t10) POLICY ON LOAD: a well-formed document naming a private
    /// address loads with an EMPTY entry list and dropped == 1.
    #[test]
    fn policy_rejected_entry_is_dropped_and_counted_on_load() {
        let path = temp_path("t10");
        let document = Document {
            version: VERSION,
            entries: vec![Entry {
                address: "10.0.0.1:6881".to_owned(),
                verified_at_secs: 5,
            }],
        };
        let text = ktav::to_string(&document).expect("ktav render");
        fs::write(&path, text).expect("temp write");
        let loaded = read_cache(&path, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.status, LoadStatus::Loaded);
        assert!(loaded.entries.is_empty());
        assert_eq!(loaded.dropped, 1);
        let _ = fs::remove_file(&path);
    }

    /// (t11) REDACTION: Debug and Display of every status variant render
    /// only fixed phrases — no path separators, no dots, no address
    /// digits, no "ktav", no "temp".
    #[test]
    fn statuses_are_redacted_in_debug_and_display() {
        let load_samples = [
            LoadStatus::Absent,
            LoadStatus::Loaded,
            LoadStatus::Corrupt,
            LoadStatus::Oversized,
            LoadStatus::WrongVersion,
            LoadStatus::NotRegularFile,
            LoadStatus::Io,
        ];
        for status in load_samples {
            let debug = format!("{status:?}");
            let display = format!("{status}");
            for rendered in [debug, display] {
                assert!(!rendered.contains('\\'), "{rendered}");
                assert!(!rendered.contains('.'), "{rendered}");
                assert!(!rendered.contains("255"), "{rendered}");
                assert!(!rendered.contains("ktav"), "{rendered}");
                assert!(!rendered.contains("temp"), "{rendered}");
            }
        }
        let write_samples = [
            WriteStatus::Written(3),
            WriteStatus::Empty,
            WriteStatus::TooLarge,
            WriteStatus::Io,
        ];
        for status in write_samples {
            let debug = format!("{status:?}");
            let display = format!("{status}");
            for rendered in [debug, display] {
                assert!(!rendered.contains('\\'), "{rendered}");
                assert!(!rendered.contains('.'), "{rendered}");
                assert!(!rendered.contains("255"), "{rendered}");
                assert!(!rendered.contains("ktav"), "{rendered}");
                assert!(!rendered.contains("temp"), "{rendered}");
            }
        }
        // The write count itself is a bare number, allowed in redaction.
        assert_eq!(format!("{}", WriteStatus::Written(2)), "written 2 entries");
    }

    /// (t12) A successful atomic write leaves NO `*.tmp` file behind.
    #[test]
    fn successful_write_leaves_no_tmp_files() {
        let dir = std::env::temp_dir().join(format!(
            "shaar-warm-b1-{}-{}-t12",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join(super::super::FILE_NAME);
        let entries = vec![
            stored([93, 184, 216, 1], 6881, NOW),
            stored([93, 184, 216, 2], 6882, NOW - 1),
        ];
        assert_eq!(
            super::super::write_cache(&path, &entries, AddressPolicy::PublicOnly),
            Ok(2)
        );
        let leftovers: Vec<String> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// (t13) A write whose parent directory does not exist — the temp file
    /// cannot even be created there — returns Io, and NO stray file with
    /// the temp-name prefix "dht-warm-v1.ktav." exists in temp_dir.
    #[test]
    fn missing_parent_dir_fails_as_io_without_tmp_litter() {
        let dir = std::env::temp_dir().join(format!(
            "shaar-warm-b1-{}-{}-t13",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let path = dir.join(super::super::FILE_NAME);
        let entries = vec![stored([93, 184, 216, 1], 6881, NOW)];
        assert_eq!(
            super::super::write_cache(&path, &entries, AddressPolicy::PublicOnly),
            Err(WriteStatus::Io)
        );
        let litter: Vec<String> = fs::read_dir(std::env::temp_dir())
            .expect("read temp dir")
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.starts_with("dht-warm-v1.ktav."))
            .collect();
        assert!(litter.is_empty(), "{litter:?}");
        assert!(!dir.exists());
    }

    /// (t14) A second write replaces the first document completely.
    #[test]
    fn second_write_replaces_the_first_completely() {
        let path = temp_path("t14");
        let first = vec![
            stored([93, 184, 216, 1], 6881, NOW),
            stored([93, 184, 216, 2], 6882, NOW - 1),
            stored([93, 184, 216, 3], 6883, NOW - 2),
        ];
        assert_eq!(
            super::super::write_cache(&path, &first, AddressPolicy::PublicOnly),
            Ok(3)
        );
        let second = vec![stored([8, 8, 8, 8], 53, NOW - 5)];
        assert_eq!(
            super::super::write_cache(&path, &second, AddressPolicy::PublicOnly),
            Ok(1)
        );
        let loaded = read_cache(&path, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.entries, second);
        let _ = fs::remove_file(&path);
    }

    /// (t15) An all-rejected input returns Empty and does NOT touch the
    /// filesystem (the file does not exist afterwards).
    #[test]
    fn empty_filtered_input_writes_nothing() {
        let path = temp_path("t15");
        let entries = vec![stored([10, 0, 0, 1], 6881, NOW)];
        assert_eq!(
            super::super::write_cache(&path, &entries, AddressPolicy::PublicOnly),
            Err(WriteStatus::Empty)
        );
        assert!(!path.exists());
    }

    /// (t16) SIZE PROOF: 16 entries with the longest address text and the
    /// widest timestamp render well under the 4096-byte cap.
    #[test]
    fn sixteen_longest_entries_render_under_the_cap() {
        let entries: Vec<Stored> = (0..MAX_ENTRIES)
            .map(|index| stored([255, 255, 255, 255], 65535, u64::MAX - index as u64))
            .collect();
        let document = Document::new(&entries);
        let text = ktav::to_string(&document).expect("ktav render");
        assert!(text.len() <= 4096, "rendered {} bytes", text.len());
    }

    /// Defensive cap: an over-long input is truncated to the first
    /// MAX_ENTRIES after filtering.
    #[test]
    fn over_long_input_is_capped_before_writing() {
        let path = temp_path("cap");
        let entries: Vec<Stored> = (0..MAX_ENTRIES + 2)
            .map(|index| stored([93, 184, 216, index as u8 + 1], 6881, NOW - index as u64))
            .collect();
        let written = super::super::write_cache(&path, &entries, AddressPolicy::PublicOnly)
            .expect("write succeeds");
        assert_eq!(written, MAX_ENTRIES);
        let loaded = read_cache(&path, NOW, AddressPolicy::PublicOnly);
        assert_eq!(loaded.entries.len(), MAX_ENTRIES);
        let _ = fs::remove_file(&path);
    }
}
