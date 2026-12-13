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
//! a fixed class without ever being opened, on every platform) and never
//! read more than the byte bound plus one (the proof-of-oversize byte); no
//! permission, ACL, or other privileged work is performed.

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

/// Whether `text` nests deeper than [`MAX_NESTING_DEPTH`]: the maximum
/// object/array nesting LEVEL of the parsed `ktav::Value` tree exceeds the
/// bound. A parse failure is NOT a depth violation (the deserializer below
/// classifies it); only a successfully parsed tree that nests too deep
/// rejects here.
fn exceeds_nesting_depth(text: &str) -> bool {
    let Ok(root) = ktav::parse(text) else {
        return false;
    };
    let mut stack = vec![(root, 0usize)];
    while let Some((value, depth)) = stack.pop() {
        match value {
            ktav::Value::Object(map) => {
                if depth > MAX_NESTING_DEPTH {
                    return true;
                }
                stack.extend(map.into_iter().map(|(_, child)| (child, depth + 1)));
            }
            ktav::Value::Array(items) => {
                if depth > MAX_NESTING_DEPTH {
                    return true;
                }
                stack.extend(items.into_iter().map(|child| (child, depth + 1)));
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
/// target (directory, symlink, FIFO) is the fixed rejected-kind class `Io`
/// on every platform, and only a regular file is opened and read. The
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
        return Err(Status::Io);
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
    if exceeds_nesting_depth(&text) {
        return Err(Status::InvalidFormat);
    }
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
        return Err(Status::Io);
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
        return Err(Status::Io);
    }
    // Unix only: make the directory entry itself durable (best-effort;
    // Windows has no portable directory-handle equivalent for this).
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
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
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::super::MAX_ENTRIES;
    use super::super::format::{Document, Entry};
    use super::{Status, exceeds_nesting_depth, load};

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

    #[test]
    fn nesting_beyond_the_bound_is_invalid_format() {
        // Mutation caught: `extra` is an UNKNOWN field serde silently
        // ignores, so WITHOUT the pre-deserialization depth gate this
        // depth-3 document (root, extra array, x object, y object) would
        // parse; the guard alone rejects it with the redacted fixed class
        // BEFORE the deserializer runs.
        let path = temp_path("deep");
        let body = "version: 1\nfingerprint: 7\nentries: \
            [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1}]\n\
            extra: [{x: {y: 1}}]\n";
        std::fs::write(&path, body).expect("temp write");
        assert_eq!(
            load(&path, 7, 2_000_000_000_000),
            Err(Status::InvalidFormat)
        );
        // Boundary sanity: the same base document plus an exactly-depth-2
        // unknown `extra` array parses (the gate rejects only nesting
        // beyond the bound of 2).
        let ok_body = "version: 1\nfingerprint: 7\nentries: \
            [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1}]\n\
            extra: [{y: 1}]\n";
        std::fs::write(&path, ok_body).expect("temp write");
        assert!(load(&path, 7, 2_000_000_000_000).is_ok());
        // A dotted key INSIDE an entry map (map depth 2 + the merged key
        // tables `x` at 3) is beyond the bound with zero extra brackets.
        let dotted = "version: 1\nfingerprint: 7\nentries: \
            [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1, x.y: 2}]\n";
        std::fs::write(&path, dotted).expect("temp write");
        assert_eq!(
            load(&path, 7, 2_000_000_000_000),
            Err(Status::InvalidFormat)
        );
        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn depth_is_measured_on_the_parsed_ktav_structure_not_delimiters() {
        // The stated limit is structural depth 2: document root = 0, the
        // `entries` array = 1, entry maps = 2. The gate walks the REAL
        // `ktav::parse` tree (dotted keys merge into nested objects; scalar
        // leaves, quoted strings, raw `key::` bodies, and comment text
        // contribute nothing), so:
        // … a dotted key landing exactly AT the limit is accepted …
        assert!(!exceeds_nesting_depth("version: 1\na.b.c: 1\n"));
        assert!(!exceeds_nesting_depth("a: {b: {c: 1}}\n"));
        // … one level past it is rejected, via either mechanism …
        assert!(exceeds_nesting_depth("a: {b: {c: {d: 1}}}\n"));
        assert!(exceeds_nesting_depth("extra.foo.bar: {leaf: 1}\n"));
        // Sibling dotted keys never accumulate: many depth-2 dotted keys in
        // a row stay legal.
        assert!(!exceeds_nesting_depth("a.b: 1\nc.d: 1\ne.f: 1\n"));
        // The schema's own shape parses exactly at the bound.
        assert!(!exceeds_nesting_depth(
            "version: 1\nfingerprint: 7\nentries: \
             [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1}]\n"
        ));
        // Dots in VALUE position are scalar content (`a.test`, `9.9.9.9`).
        assert!(!exceeds_nesting_depth("version: a.test\n"));
        // A bracket inside a scalar value — quoted or raw — does not count,
        // and comment text never alters the parsed structure either.
        assert!(!exceeds_nesting_depth("note: \"[x]\"\n"));
        assert!(!exceeds_nesting_depth("note:: [x] }\n"));
        assert!(!exceeds_nesting_depth("version: 1\n## ]\n## [\n"));
        assert!(!exceeds_nesting_depth("version: \"a.b.c\"\n"));
        assert!(!exceeds_nesting_depth(
            "version: \"quote \\\" then a.b.c dots\"\n"
        ));
        // A plain one-level table is fine; only the third level rejects.
        assert!(!exceeds_nesting_depth("a: {b: 1}\n"));
    }

    /// A non-regular target at the path is the fixed rejected-kind class on
    /// EVERY platform (checked from symlink metadata before opening): the
    /// same expectation holds on Windows and Unix for a directory.
    #[test]
    fn non_regular_targets_are_rejected_without_being_opened() {
        let dir = temp_path("kind");
        std::fs::create_dir_all(&dir).expect("temp dir");
        assert_eq!(load(&dir, 7, 2_000_000_000_000), Err(Status::Io));
        assert_eq!(
            load(&dir.join("absent.ktav"), 7, 2_000_000_000_000),
            Err(Status::Missing)
        );
        std::fs::remove_dir(&dir).expect("cleanup");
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
