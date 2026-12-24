//! Filesystem layer of the persisted cache: plain `std::fs` only.
//!
//! Writes are best-effort and interruption-safe: the document is fully
//! rendered through `ktav` first, written to a UNIQUE sibling temp file
//! (per-writer: pid plus a process-wide counter, so concurrent writers or
//! crashed predecessors can never collide), flushed with `sync_all`, closed,
//! and then atomically renamed onto the target WITHOUT unlinking the target
//! first. `std::fs::rename` is atomic within one filesystem volume; on
//! Windows it maps to `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`, so an
//! existing target is replaced in one atomic step — an unlink-first window
//! would leave NO document on disk after a crash and is never used. On Unix
//! the containing directory is `sync_all`-ed afterwards (best-effort) so
//! the rename itself is durable; Windows exposes no portable directory
//! handle for this and skips it. A deterministic test seam
//! (`save_with_hook`) runs a caller hook — receiving the temp path —
//! between the temp write and the rename, so a crash/truncation is
//! simulated at the EXACT interruption point of the real replacement flow.
//! Reads check the file kind via `symlink_metadata` BEFORE opening (only a
//! regular file is admitted; a directory, symlink, or FIFO is rejected as
//! the fixed `NotRegular` class without ever being opened, on every
//! platform) and never read more than the byte bound plus one (the
//! proof-of-oversize byte); no permission, ACL, or other privileged work
//! is performed.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::format::Document;
use super::{CacheIoStatus as Status, Exported, MAX_FILE_BYTES};

/// Maximum structural depth the loader admits BEFORE deserialization,
/// measured on the PARSED ktav structure (real `ktav::parse` `Value` tree),
/// never on raw delimiters. The documented depth-2 shape: the document root
/// object sits at 0, the `entries` array at 1, and each entry map at 2.
/// ktav nests through BOTH brackets and dotted keys, and the parser merges
/// dotted keys into nested objects, so one walk over the parsed tree counts
/// both mechanisms exactly; scalar values (including brackets inside a
/// quoted or raw `key::` literal) and comment text are leaves and can never
/// contribute depth. This is a cheap pre-deserialization guard (a hostile
/// document with pathological nesting must fail closed as a fixed class),
/// not a replacement parser.
const MAX_NESTING_DEPTH: usize = 2;

/// Parse `text` with the REAL `ktav::parse` and reject it as the fixed
/// redacted class unless the parsed tree nests within
/// [`MAX_NESTING_DEPTH`]. The returned `Ok` value is the parsed root, so a
/// caller (and every test) can observe that the guard specifically ACCEPTED
/// a document — a parse failure is `Err(Status::InvalidFormat)` here, never
/// silently folded into "not too deep".
pub(crate) fn parse_within_depth_bound(text: &str) -> Result<ktav::Value, Status> {
    let root = ktav::parse(text).map_err(|_| Status::InvalidFormat)?;
    if nests_deeper_than_bound(&root) {
        return Err(Status::InvalidFormat);
    }
    Ok(root)
}

/// Whether the parsed `Value` tree's maximum object/array nesting LEVEL
/// exceeds the bound. The root sits at level 0 and every object/array child
/// increments the level; scalars (including brackets inside quoted or raw
/// `key::` bodies) and comment text are leaves and contribute nothing.
fn nests_deeper_than_bound(root: &ktav::Value) -> bool {
    let mut stack = vec![(root, 0usize)];
    while let Some((value, depth)) = stack.pop() {
        match value {
            ktav::Value::Object(map) => {
                if depth > MAX_NESTING_DEPTH {
                    return true;
                }
                stack.extend(map.iter().map(|(_, child)| (child, depth + 1)));
            }
            ktav::Value::Array(items) => {
                if depth > MAX_NESTING_DEPTH {
                    return true;
                }
                stack.extend(items.iter().map(|child| (child, depth + 1)));
            }
            _ => {}
        }
    }
    false
}

/// Load and validate the persisted document with a fixed, redacted failure
/// class ([`Status`]); at most [`MAX_FILE_BYTES`] plus one byte are ever
/// read from disk. The file KIND is checked from its symlink metadata
/// BEFORE anything is opened: a missing path is `Missing`, any non-regular
/// target (directory, symlink, FIFO) is the fixed `NotRegular` class on
/// every platform, and only a regular file is opened and read. The
/// remaining classes distinguish oversize, invalid format (UTF-8, ktav
/// structure depth, parse), and validation mismatch.
pub(crate) fn load(path: &Path, fingerprint: u64, now_ms: u64) -> Result<Vec<Exported>, Status> {
    let meta = fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Status::Missing
        } else {
            Status::Io
        }
    })?;
    if !meta.is_file() {
        // Wrong kind (directory, symlink, FIFO, ...): rejected WITHOUT
        // opening it, identically on Windows and Unix.
        return Err(Status::NotRegular);
    }
    read_bounded(
        fs::File::open(path).map_err(|_| Status::Io)?,
        fingerprint,
        now_ms,
    )
}

/// The bounded read of [`load`], split out at crate visibility so the test
/// suite can wrap the reader in a byte-counting proxy and prove EXACTLY how
/// much was read.
pub(crate) fn read_bounded<R: Read>(
    reader: R,
    fingerprint: u64,
    now_ms: u64,
) -> Result<Vec<Exported>, Status> {
    // Bounded read: cap + 1 so an oversized file is detected without
    // buffering arbitrary content (the extra byte is the oversize proof).
    let mut bounded = reader.take(MAX_FILE_BYTES + 1);
    let mut bytes = Vec::new();
    bounded.read_to_end(&mut bytes).map_err(|_| Status::Io)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(Status::Oversize);
    }
    let text = String::from_utf8(bytes).map_err(|_| Status::InvalidFormat)?;
    // Pre-deserialization depth gate: a too-deep (or unparseable) document
    // fails closed as `InvalidFormat` BEFORE the deserializer runs.
    parse_within_depth_bound(&text)?;
    let document: Document = ktav::from_str(&text).map_err(|_| Status::InvalidFormat)?;
    document
        .validated(fingerprint, now_ms)
        .ok_or(Status::Mismatch)
}

/// Render and atomically write the document; `Ok(())` only on full success.
pub(crate) fn save(path: &Path, document: &Document) -> Result<(), Status> {
    commit(path, document, |_| true)
}

/// The real replacement flow with a deterministic interruption seam: the
/// `hook` receives the already-written temp path and runs after the temp
/// file is fully written and BEFORE the rename; returning `false` aborts
/// the flow exactly like a crash at that point (the rename never happens).
/// Production passes a no-op that returns `true`; tests simulate a crash
/// at the EXACT interruption point (a direct-overwrite mutation would
/// already have destroyed the target when the hook fires and cannot pass
/// the oracle).
#[cfg(test)]
pub(crate) fn save_with_hook(
    path: &Path,
    document: &Document,
    hook: impl FnOnce(&Path) -> bool,
) -> Result<(), Status> {
    commit(path, document, hook)
}

fn commit(
    path: &Path,
    document: &Document,
    hook: impl FnOnce(&Path) -> bool,
) -> Result<(), Status> {
    let Ok(text) = ktav::to_string(document) else {
        return Err(Status::InvalidFormat);
    };
    if text.len() > MAX_FILE_BYTES as usize {
        return Err(Status::Oversize);
    }
    let Some(parent) = path.parent() else {
        return Err(Status::Io);
    };
    if fs::create_dir_all(parent).is_err() {
        return Err(Status::Io);
    }
    let Some(temp) = unique_temp_sibling(path) else {
        return Err(Status::Io);
    };
    // `create_new`: the temp file exists ONLY if this writer created it —
    // a collided or stale name fails closed instead of clobbering another
    // writer's in-flight replacement.
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
    {
        Ok(file) => file,
        Err(_) => return Err(Status::Io),
    };
    if file.write_all(text.as_bytes()).is_err() || file.sync_all().is_err() {
        drop(file);
        return Err(discard(&temp));
    }
    // Close BEFORE the rename: an open handle must never outlive the
    // replacement it participates in.
    drop(file);
    // `false` models a crash right here: the process dies between the temp
    // write and the rename, so the rename below never runs.
    if !hook(&temp) {
        return Err(Status::Io);
    }
    // The rename is atomic within one filesystem volume; no unlink-first
    // step exists (see the module header for the Windows semantics).
    if fs::rename(&temp, path).is_err() {
        return Err(discard(&temp));
    }
    // Unix only: make the directory entry itself durable (best-effort;
    // Windows has no portable directory-handle equivalent for this).
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Removes the temporary file of a failed replacement (best-effort). The
/// crash seam of [`commit`] does not use it: a crash leaves the file.
fn discard(temp: &Path) -> Status {
    let _ = fs::remove_file(temp);
    Status::Io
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
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::super::MAX_ENTRIES;
    use super::super::format::{Document, Entry};
    use super::{Status, load};

    /// Unique temp file per test process: pid plus a static counter, so
    /// concurrently running tests never share a path and the real user
    /// data dir is never touched.
    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "shaar-dns-cache-b2-depth-{}-{}-{}.ktav",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            tag
        ))
    }

    /// A non-regular target at the path is the fixed `NotRegular` class on
    /// EVERY platform (checked from symlink metadata before opening): the
    /// same expectation holds on Windows and Unix for a directory.
    #[test]
    fn non_regular_targets_are_rejected_without_being_opened() {
        let dir = temp_path("kind");
        std::fs::create_dir_all(&dir).expect("temp dir");
        assert_eq!(load(&dir, 7, 2_000_000_000_000), Err(Status::NotRegular));
        assert_eq!(
            load(&dir.join("absent.ktav"), 7, 2_000_000_000_000),
            Err(Status::Missing)
        );
        std::fs::remove_dir(&dir).expect("cleanup");
    }

    /// Unix only: a FIFO at the path is classified `NotRegular` from its
    /// symlink metadata BEFORE any open, so the loader can never block on
    /// it (a FIFO with no writer would hang forever if it were opened).
    #[cfg(unix)]
    #[test]
    fn a_fifo_target_is_not_regular_and_is_never_opened() {
        let dir = temp_path("fifo");
        std::fs::create_dir_all(&dir).expect("temp dir");
        let fifo = dir.join("pipe.ktav");
        let created = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !created {
            // No `mkfifo` on this system: the directory classification
            // above already proves the pre-open kind check.
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        // Bounded wait: the synchronous loader runs on a thread and the
        // result arrives over a channel. If an open-first regression ever
        // opens the FIFO (and blocks with no writer), the receive times out
        // here instead of hanging the whole test harness.
        let (sender, receiver) = std::sync::mpsc::channel();
        let fifo_for_loader = fifo.clone();
        std::thread::spawn(move || {
            let _ = sender.send(load(&fifo_for_loader, 7, 2_000_000_000_000));
        });
        let outcome = receiver
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("loader must not block on a FIFO");
        assert_eq!(outcome, Err(Status::NotRegular));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// Structured invalid documents rendered through the real `ktav`
    /// serializer: the loader must reject each with the fixed redacted
    /// class (`Mismatch`) — no raw hand-rolled parser, no real data dir.
    #[test]
    fn structured_invalid_documents_fail_closed_as_mismatch() {
        let row = |name: &str, address: &str, agreed_at_secs: u64| Entry {
            name: name.to_string(),
            address: address.to_string(),
            agreed_at_secs,
        };
        let doc = |version: u32, entries: Vec<Entry>| Document {
            version,
            fingerprint: 7,
            entries,
        };
        let mut cases: Vec<(&str, Document)> = vec![
            (
                "wrong-version",
                doc(
                    super::super::format::VERSION + 1,
                    vec![row("a.test", "9.9.9.7", 1)],
                ),
            ),
            (
                "duplicate-names",
                doc(
                    super::super::format::VERSION,
                    vec![row("a.test", "9.9.9.7", 1), row("a.test", "9.9.9.9", 1)],
                ),
            ),
            (
                "future-agreement",
                // A future agreement timestamp: 2_001 s == 2_001_000 ms,
                // strictly greater than `now_ms` below.
                doc(
                    super::super::format::VERSION,
                    vec![row("b.test", "9.9.9.8", 2_001)],
                ),
            ),
        ];
        // Entry-count bound: one entry over `MAX_ENTRIES`, but every other
        // rule holds (canonical distinct names, public addresses, agreement
        // timestamps not in the future) — so `Mismatch` must be caused by
        // the entry-count bound alone, not the address policy or time check.
        let overflow_entries: Vec<Entry> = (0..=MAX_ENTRIES)
            .map(|index| {
                row(
                    &format!("n{index}.test"),
                    &format!("9.9.9.{}", index + 1),
                    1,
                )
            })
            .collect();
        cases.push((
            "too-many-entries",
            doc(super::super::format::VERSION, overflow_entries),
        ));
        let now_ms = 2_000_000u64;
        for (tag, document) in cases {
            let path = temp_path(tag);
            let text = ktav::to_string(&document).expect("ktav render");
            std::fs::write(&path, text).expect("temp write");
            assert_eq!(load(&path, 7, now_ms), Err(Status::Mismatch), "{tag}");
            std::fs::remove_file(&path).expect("cleanup");
        }
    }
}
