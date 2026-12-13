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
//! Reads reject anything that is not a regular file and never read more
//! than the byte bound plus one (the proof-of-oversize byte); no
//! permission, ACL, or other privileged work is performed.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::format::Document;
use super::{Exported, MAX_FILE_BYTES, CacheIoStatus as Status};

/// Maximum structural nesting the loader admits BEFORE deserialization.
/// The bound covers ktav's TWO nesting mechanisms, not just delimiter
/// counts: brackets (`{`/`[`, with quoted strings and backslash escapes
/// respected) AND dotted keys — ktav nests through `a.b` key paths with
/// zero brackets, so key dots outside string values count exactly like an
/// open bracket, ONE level per dot at the current local key. Depth 2 is the
/// documented shape exactly: the `entries` array (1) and the inline entry
/// maps (2). This is a cheap pre-ktav guard (a hostile document with
/// pathological nesting must fail closed as a fixed class, not stress the
/// deserializer), not a replacement parser.
const MAX_NESTING_DEPTH: usize = 2;

/// Whether `text` nests deeper than [`MAX_NESTING_DEPTH`] by EITHER
/// mechanism: bracket structure outside quoted strings and comments, or
/// dots in KEY position (between a structural boundary and the key's `:`
/// separator — dots after the separator are scalar value content such as
/// `9.9.9.9` or `a.test` and never nest). Comments (`##`) and raw (`key::`)
/// or quoted literal VALUES never alter nesting: a `[` or `]` inside them
/// is literal text. The effective level is the bracket depth plus the
/// CURRENT key's dot count, reset at every new key position (line, comma,
/// opener) so sibling dotted keys never accumulate across the document.
fn exceeds_nesting_depth(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut depth: usize = 0;
    let mut key_dots: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    // A `##` comment or a `key::` raw literal value: literal text to EOL,
    // nothing inside nests (not even bracket characters).
    let mut skip_line = false;
    // True until the current entry's key separator has been seen; reset by
    // every structural boundary (line, comma, opener) that starts a new
    // key position.
    let mut in_key = true;
    for index in 0..chars.len() {
        let ch = chars[index];
        if skip_line && ch == '\n' { skip_line = false; in_key = true; key_dots = 0; }
        if skip_line || in_string {
            if in_string && escaped {
                escaped = false;
            } else if in_string && ch == '\\' {
                escaped = true;
            } else if in_string && ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => { in_string = true; escaped = false; }
            '#' if chars.get(index + 1) == Some(&'#') => skip_line = true,
            '\n' | ',' => { in_key = true; key_dots = 0; }
            '{' | '[' => {
                depth += 1;
                if depth > MAX_NESTING_DEPTH {
                    return true;
                }
                in_key = true;
                key_dots = 0;
            }
            '}' | ']' => { depth = depth.saturating_sub(1); in_key = false; }
            ':' if in_key => {
                in_key = false;
                skip_line = chars.get(index + 1) == Some(&':');
            }
            // A key dot nests ONE level; the local key's dots sit on TOP of
            // the bracket depth and never accumulate across sibling keys.
            '.' if in_key => {
                key_dots += 1;
                if depth + key_dots > MAX_NESTING_DEPTH {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Load and validate the persisted document with a fixed, redacted failure
/// class ([`Status`]); at most [`MAX_FILE_BYTES`] plus one byte are ever
/// read from disk. The classes distinguish: missing file, oversize,
/// invalid format (UTF-8/ktav), validation mismatch, and I/O.
pub(crate) fn load(path: &Path, fingerprint: u64, now_ms: u64) -> Result<Vec<Exported>, Status> {
    let file = fs::File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Status::Missing
        } else {
            Status::Io
        }
    })?;
    if !file.metadata().map_err(|_| Status::Io)?.is_file() {
        return Err(Status::Missing);
    }
    read_bounded(file, fingerprint, now_ms)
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
    document.validated(fingerprint, now_ms).ok_or(Status::Mismatch)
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

    use super::super::format::{Document, Entry};
    use super::super::MAX_ENTRIES;
    use super::{exceeds_nesting_depth, load, Status};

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
        // ignores, so WITHOUT the pre-deserialization nesting gate this
        // depth-4 document (entries array, entry map, extra array, extra
        // map) would parse; the guard alone rejects it with the redacted
        // fixed class BEFORE the parser runs.
        let path = temp_path("deep");
        let body = "version: 1\nfingerprint: 7\nentries: \
            [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1}]\n\
            extra: [{x: [{y: 1}]}]\n";
        std::fs::write(&path, body).expect("temp write");
        assert_eq!(
            load(&path, 7, 2_000_000_000_000),
            Err(Status::InvalidFormat)
        );
        // Boundary sanity: the same base document plus an exactly-depth-2
        // unknown `extra` array parses (the guard rejects only nesting beyond
        // the bound of 2).
        let ok_body = "version: 1\nfingerprint: 7\nentries: \
            [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1}]\n\
            extra: [{y: 1}]\n";
        std::fs::write(&path, ok_body).expect("temp write");
        assert!(load(&path, 7, 2_000_000_000_000).is_ok());
        // Dotted-key nesting AT THE LOADER: an unknown dotted key inside an
        // entry map is bracket depth 2 plus ONE key dot (level 3) with zero
        // brackets, beyond the bound (ktav would ignore it).
        let dotted = "version: 1\nfingerprint: 7\nentries: \
            [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1, x.y: 2}]\n";
        std::fs::write(&path, dotted).expect("temp write");
        assert_eq!(load(&path, 7, 2_000_000_000_000), Err(Status::InvalidFormat));
        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn dotted_keys_count_as_nesting_like_brackets_do() {
        // ktav nests through DOTTED KEY paths (`a.b` creates nested tables)
        // with zero brackets, so a delimiter-only depth count would admit
        // unbounded structural depth. The key-level model: one level per dot
        // AT THE CURRENT LOCAL KEY, added to the bracket depth — top-level
        // `a.b` sits exactly at the bound of 2, `a.b.c` is level 3 and
        // rejected (an `a.b.c` key can never fit the depth-2 schema).
        assert!(!exceeds_nesting_depth("version: 1\na.b: 1\n"));
        assert!(exceeds_nesting_depth("version: 1\na.b.c: 1\n"));
        // …and a dotted key INSIDE an entry map (bracket depth 2 + the key
        // dots) exceeds the bound just the same.
        assert!(exceeds_nesting_depth(
            "entries: [{name: \"a.test\", x.y.z: 1}]\n"
        ));
        // Sibling dotted keys never ACCUMULATE: each key's dots reset at its
        // own key position, so many depth-2 dotted keys in a row stay legal.
        assert!(!exceeds_nesting_depth("a.b: 1\nc.d: 1\ne.f: 1\n"));
        // Dots in VALUE position never count: the pinned schema's own
        // dotted scalar values (`a.test`, `9.9.9.9`) parse at depth 2.
        assert!(!exceeds_nesting_depth(
            "version: 1\nfingerprint: 7\nentries: \
             [{name: \"a.test\", address: \"9.9.9.9\", agreed_at_secs: 1}]\n"
        ));
        // A dot inside a quoted string (even in key position context) is
        // string content, not a key separator.
        assert!(!exceeds_nesting_depth("version: \"a.b.c\"\n"));
        // Escape sequences keep the string state intact.
        assert!(!exceeds_nesting_depth(
            "version: \"quote \\\" then a.b.c dots\"\n"
        ));
        // COMMENTS never alter nesting in either direction: a `]` or `[`
        // inside a `##` comment line is literal text (an unguarded scanner
        // would miscount the bracket and corrupt the depth).
        assert!(!exceeds_nesting_depth("version: 1\n## ]\n## [\n"));
        // A RAW (`key::`) literal value is likewise literal to EOL: bracket
        // characters inside it do not open or close any structure.
        assert!(!exceeds_nesting_depth("note:: [x] }\n"));
        // Same for a QUOTED value holding brackets.
        assert!(!exceeds_nesting_depth("note: \"[x]\"\n"));
        // Nested table-in-table is EXACTLY the depth-2 bound; one more
        // bracket level is over the bound.
        assert!(!exceeds_nesting_depth("a: {b: 1}\n"));
        assert!(exceeds_nesting_depth("a: {b: {c: 1}}\n"));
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
                doc(super::super::format::VERSION + 1, vec![row("a.test", "9.9.9.7", 1)]),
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
                doc(super::super::format::VERSION, vec![row("b.test", "9.9.9.8", 2_001)]),
            ),
        ];
        // Entry-count bound: one entry over `MAX_ENTRIES`, but every other
        // rule holds (canonical distinct names, public addresses, agreement
        // timestamps not in the future) — so `Mismatch` must be caused by
        // the entry-count bound alone, not the address policy or time check.
        let overflow_entries: Vec<Entry> = (0..=MAX_ENTRIES)
            .map(|index| row(&format!("n{index}.test"), &format!("9.9.9.{}", index + 1), 1))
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
