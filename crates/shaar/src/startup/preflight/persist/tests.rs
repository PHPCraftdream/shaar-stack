//! Persistence acceptance tests (leaf DNS-CACHE-B2). Every test uses its
//! own temporary directory — never the real user data dir — and each one
//! names the mutation it catches. Oracles are the loaded values themselves
//! (round-trip equality, typed rejection results), no timing or network.

use std::fs;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::file;
use super::format::{Document, Entry, VERSION};
use super::{CacheIoStatus as Status, Exported, FILE_NAME, MAX_ENTRIES, MAX_FILE_BYTES};

/// Monotonic counter so every temp directory is unique per test process.
static NEXT: AtomicUsize = AtomicUsize::new(0);

/// A fresh unique temporary directory for one test.
fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "shaar-dns-cache-b2-{}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
        tag
    ));
    fs::create_dir_all(&dir).expect("temp dir creation");
    dir
}

/// Fixed validation clock (Unix ms); agreement seconds at or before it are
/// accepted, anything later rejects the whole document.
const NOW_MS: u64 = 2_000_000_000_000;

fn entry(name: &str, address: Ipv4Addr, agreed_at_secs: u64) -> Entry {
    Entry::from_parts(name.to_owned(), address, agreed_at_secs * 1_000)
}

/// The left-over `.tmp` files of a directory (the unique-per-writer temp
/// names end in `.tmp`), sorted for stable assertions.
fn temp_siblings(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut temps: Vec<std::path::PathBuf> = fs::read_dir(dir)
        .expect("dir readable")
        .filter_map(|item| item.ok().map(|item| item.path()))
        .filter(|path| path.to_string_lossy().ends_with(".tmp"))
        .collect();
    temps.sort();
    temps
}

fn sample() -> Vec<Exported> {
    // Second-normalized by construction: persistence floors agreement times
    // to whole Unix seconds, so the round-trip sample carries no sub-second
    // remainder and full-payload equality is exact.
    vec![
        (
            "a.test".to_owned(),
            Ipv4Addr::new(9, 9, 9, 7),
            1_700_000_001_000,
        ),
        (
            "b.test".to_owned(),
            Ipv4Addr::new(9, 9, 9, 8),
            1_700_000_002_000,
        ),
    ]
}

#[test]
fn round_trip_preserves_agreement_seconds_exactly() {
    let dir = temp_dir("roundtrip");
    let path = dir.join(super::FILE_NAME);
    // Mutation caught: a reload that recomputed the agreement time from
    // "now" (or misconverted seconds/milliseconds) would break the exact
    // equality below — the whole point of Unix-second persistence.
    assert!(file::save(&path, &Document::new(7, &sample())).is_ok());
    let loaded = file::load(&path, 7, NOW_MS).expect("valid document loads");
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].0, "a.test");
    assert_eq!(loaded[0].1, Ipv4Addr::new(9, 9, 9, 7));
    assert_eq!(loaded[0].2, 1_700_000_001_000);
    assert_eq!(loaded[1].0, "b.test");
    assert_eq!(loaded[1].2, 1_700_000_002_000);
    // Whole-payload equality: a changed ADDRESS (any field) is caught.
    assert_eq!(loaded, sample());
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn the_persisted_file_name_is_pinned_verbatim() {
    // Mutation caught: a renamed file would orphan the previous document
    // across an upgrade. The name is pinned against the literal.
    assert_eq!(FILE_NAME, "bootstrap-dns-v1.ktav");
}

#[test]
fn oversize_detection_reads_exactly_the_cap_plus_one_byte() {
    let dir = temp_dir("oversize-count");
    let path = dir.join(FILE_NAME);
    // A VALID-looking document prefix: it parses on its own.
    let mut text = ktav::to_string(&Document::new(7, &sample())).expect("document renders");
    // …followed by a VALID parseable ktav tail (comment lines are ordinary
    // ktav content) pushed STRICTLY past the byte cap plus one, so the file
    // itself is longer than the read bound.
    while text.len() as u64 <= MAX_FILE_BYTES + 1 {
        text.push_str("## pad\n");
    }
    assert!(
        text.len() as u64 > MAX_FILE_BYTES + 1,
        "strictly over cap+1"
    );
    // Independent proof that the FULL content is a parseable ktav document:
    // the whole file parses through the real parser, so the Oversize class
    // below comes purely from the byte bound, never from a parse failure.
    let parsed: Document = ktav::from_str(&text).expect("full content parses");
    assert_eq!(parsed.version, VERSION);
    fs::write(&path, &text).expect("oversize document write");
    // Byte-counting reader proxy: the oracle is HOW MUCH was read.
    let total = Arc::new(AtomicUsize::new(0));
    let counted = CountingReader {
        inner: fs::File::open(&path).expect("file opens"),
        total: total.clone(),
    };
    // Only cap + 1 bytes may ever leave the file: the extra byte is the
    // oversize proof. Mutation caught: removing the `.take` bound would read
    // the whole (valid!) file — file.len() >= cap + 2 here — and this exact
    // count assertion fails.
    assert_eq!(
        file::read_bounded(counted, 7, NOW_MS),
        Err(Status::Oversize)
    );
    assert_eq!(total.load(Ordering::Relaxed), (MAX_FILE_BYTES + 1) as usize);
    // The content itself is valid — the Oversize class comes purely from
    // the bound, never from a parse or validation failure.
    assert!(file::load(&path, 7, NOW_MS) == Err(Status::Oversize));
    fs::remove_dir_all(dir).expect("cleanup");
}

/// Reader proxy counting every byte actually pulled from the inner reader.
struct CountingReader<R> {
    inner: R,
    total: Arc<AtomicUsize>,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.total.fetch_add(read, Ordering::Relaxed);
        Ok(read)
    }
}

#[test]
fn interrupted_write_invokes_the_real_replacement_flow_at_its_seam() {
    let dir = temp_dir("interrupted");
    let path = dir.join(FILE_NAME);
    // The FIRST payload is deliberately DIFFERENT from the interrupted
    // second one: the oracle must prove the OLD document survived byte-
    // semantics intact, not just "some document".
    let old_payload = sample();
    let new_payload = vec![(
        "z.test".to_owned(),
        Ipv4Addr::new(9, 9, 9, 5),
        1_900_000_000_000,
    )];
    assert!(file::save(&path, &Document::new(7, &old_payload)).is_ok());
    // Byte oracle: the EXACT original target bytes before the interruption.
    let before = fs::read(&path).expect("target bytes before the interruption");
    // Deterministic crash seam: the REAL save flow runs — render, write the
    // full unique temp file, sync, close — and the hook fires exactly at the
    // interruption point (after the temp write, before the rename),
    // truncating the NEW payload's temp body as a crash mid-replacement
    // would. Mutation caught: a direct-overwrite save (no unique temp +
    // rename) would have already destroyed the target when the hook fires,
    // and the oracle below fails.
    let saved = file::save_with_hook(&path, &Document::new(7, &new_payload), |temp| {
        fs::write(temp, "version: 1\nfingerp").expect("partial temp write");
        false // crash: the rename never runs
    });
    assert!(
        saved.is_err(),
        "the interrupted replacement must not report success"
    );
    // Byte oracle: the EXACT original target bytes AFTER the interruption —
    // not merely an equal decoded document: the untouched target must be
    // byte-identical to what was on disk before the crashed replacement.
    let after = fs::read(&path).expect("target bytes after the interruption");
    assert_eq!(before, after, "original target BYTES survive intact");
    // The previous (old-payload) document still loads fully and completely.
    let loaded = file::load(&path, 7, NOW_MS).expect("previous document survives");
    assert_eq!(loaded, old_payload);
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].0, "a.test");
    assert_eq!(loaded[0].2, 1_700_000_001_000);
    assert_eq!(loaded[1].0, "b.test");
    assert_eq!(loaded[1].2, 1_700_000_002_000);
    // Exactly one crashed-writer temp is left behind; the partial temp body
    // itself is a rejected document (redacted fixed class) and is IGNORED by
    // every subsequent load of the real target.
    let temps = temp_siblings(&dir);
    assert_eq!(temps.len(), 1, "exactly one crashed temp");
    assert_eq!(file::load(&temps[0], 7, NOW_MS), Err(Status::InvalidFormat));
    assert_eq!(
        file::load(&path, 7, NOW_MS).expect("target unaffected by the temp"),
        loaded
    );
    // A later real save replaces both: target = new payload, and the stale
    // temp is simply never consulted (unique names mean it can never be
    // mistaken for an in-flight write).
    assert!(file::save(&path, &Document::new(7, &new_payload)).is_ok());
    let after = file::load(&path, 7, NOW_MS).expect("replacement loads");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].0, "z.test");
    assert_eq!(after[0].2, 1_900_000_000_000);
    fs::remove_dir_all(dir).expect("cleanup");
}

/// A replacement that fails at the rename removes its temporary file. A directory at the
/// target refuses the rename on every platform.
#[test]
fn a_failed_replacement_leaves_no_temporary_file() {
    let dir = temp_dir("leftover");
    let path = dir.join(FILE_NAME);
    fs::create_dir_all(&path).expect("a directory at the target");
    assert_eq!(
        file::save(&path, &Document::new(7, &sample())),
        Err(Status::Io)
    );
    assert!(temp_siblings(&dir).is_empty());
    assert!(path.is_dir(), "the target is untouched");
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn failure_statuses_are_fixed_and_redacted_and_distinguishable() {
    // CacheIoStatus acceptance (leaf DNS-CACHE-B2): every persistence
    // failure carries exactly one fixed class and never any path, file
    // name, or content. The classes distinguish oversize, format,
    // mismatch, missing, and I/O.
    use super::CacheIoStatus as Status;
    // Redaction: `Debug` must equal the derived fixed variant name (which
    // is data-free) and `Display` must name the class without any path
    // separator or document-shaped content.
    let classes = [
        Status::Missing,
        Status::Oversize,
        Status::InvalidFormat,
        Status::Mismatch,
        Status::Io,
        Status::NotRegular,
        Status::Timeout,
    ];
    let names = [
        "Missing",
        "Oversize",
        "InvalidFormat",
        "Mismatch",
        "Io",
        "NotRegular",
        "Timeout",
    ];
    for (class, name) in classes.iter().zip(names) {
        let shown = class.to_string();
        // Redaction oracles: neither rendering may carry a path separator,
        // the document file name, or any document content.
        assert!(!shown.contains('/') && !shown.contains('\\'), "{shown}");
        assert!(!shown.contains(".ktav"), "{shown}");
        let debug = format!("{class:?}");
        assert_eq!(debug, name, "Debug must be the fixed variant name");
    }
    let dir = temp_dir("status");
    let path = dir.join(super::FILE_NAME);
    // A missing file is not a failure of the run: fixed Missing class.
    assert_eq!(file::load(&path, 7, NOW_MS), Err(Status::Missing));
    // A directory target is the fixed `NotRegular` class (checked from
    // symlink metadata BEFORE opening, identically on Windows and Unix).
    assert_eq!(file::load(&dir, 7, NOW_MS), Err(Status::NotRegular));
    // An oversize blob is classified Oversize, not InvalidFormat or Io.
    let blob = vec![b'x'; MAX_FILE_BYTES as usize + 1];
    fs::write(&path, &blob).expect("oversize write");
    assert_eq!(file::load(&path, 7, NOW_MS), Err(Status::Oversize));
    // A parseable but non-document body is InvalidFormat; a fully valid
    // ktav document with a FOREIGN fingerprint parses but fails validation,
    // so it is distinguishable at file load: fixed Mismatch class.
    fs::write(&path, "version: 1\n").expect("small non-document write");
    assert_eq!(file::load(&path, 7, NOW_MS), Err(Status::InvalidFormat));
    let foreign = Document::new(8, &sample());
    fs::write(&path, ktav::to_string(&foreign).expect("renders")).expect("write");
    assert_eq!(file::load(&path, 7, NOW_MS), Err(Status::Mismatch));
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn oversized_files_and_entry_overflow_fail_closed() {
    let dir = temp_dir("bounds");
    let path = dir.join(super::FILE_NAME);
    // Mutation caught: a missing byte bound (or an unbounded read) would
    // buffer arbitrary file content before any validation could run.
    let blob = vec![b'x'; MAX_FILE_BYTES as usize + 1];
    fs::write(&path, &blob).expect("oversize write");
    assert_eq!(
        file::load(&path, 7, NOW_MS),
        Err(super::CacheIoStatus::Oversize)
    );
    // Mutation caught: dropping the persisted-entry cap would unbound the
    // reloaded live cache (the live cache itself is bounded at 16 names).
    let many: Vec<Exported> = (0..=MAX_ENTRIES)
        .map(|index| {
            (
                format!("n{index}.test"),
                Ipv4Addr::new(192, 0, 2, index as u8),
                1_000,
            )
        })
        .collect();
    // The OLDEST agreements are evicted first, so the newest survive.
    let document = Document::new(7, &many);
    assert_eq!(document.entries.len(), MAX_ENTRIES);
    assert!(document.entries.iter().all(|entry| entry.name != "n0.test"));
    assert!(
        document
            .entries
            .iter()
            .any(|entry| entry.name == format!("n{}.test", MAX_ENTRIES))
    );
    // Mutation caught: an entry cap check removed from validation would
    // admit an oversized document written by hand.
    let hand_oversized = Document {
        version: VERSION,
        fingerprint: 7,
        entries: (0..=MAX_ENTRIES)
            .map(|index| entry(&format!("n{index}.test"), Ipv4Addr::new(10, 0, 0, 1), 1))
            .collect(),
    };
    assert!(hand_oversized.validated(7, NOW_MS).is_none());
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn save_replaces_the_previous_document_atomically() {
    let dir = temp_dir("replace");
    let path = dir.join(super::FILE_NAME);
    assert!(file::save(&path, &Document::new(7, &sample())).is_ok());
    let replacement = vec![(
        "z.test".to_owned(),
        Ipv4Addr::new(9, 9, 9, 5),
        1_800_000_000_000,
    )];
    assert!(file::save(&path, &Document::new(7, &replacement)).is_ok());
    // Mutation caught: appending instead of replacing would surface the
    // old `a.test` entry after the second save.
    let loaded = file::load(&path, 7, NOW_MS).expect("replacement loads");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].0, "z.test");
    assert_eq!(loaded[0].2, 1_800_000_000_000);
    // No `.tmp` file of ANY name is left behind by a successful save: the
    // unique temp is consumed by the atomic rename.
    assert!(temp_siblings(&dir).is_empty());
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn missing_or_directory_targets_load_to_none() {
    let dir = temp_dir("missing");
    let path = dir.join(super::FILE_NAME);
    // Mutation caught: treating a missing file as an error would turn the
    // best-effort cold start into a failure path; the oracle is `Missing`.
    assert_eq!(
        file::load(&path, 7, NOW_MS),
        Err(super::CacheIoStatus::Missing)
    );
    // A directory is NOT Missing: it is the fixed `NotRegular` class
    // agreed for every non-regular target on both platforms.
    assert_eq!(
        file::load(&dir, 7, NOW_MS),
        Err(super::CacheIoStatus::NotRegular)
    );
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn the_document_schema_is_the_approved_set_exactly() {
    // Compile-time schema oracle (leaf DNS-CACHE-B2): the struct literal
    // below names EVERY approved field of `Document`/`Entry`, so an added,
    // removed, or renamed field fails to compile; derived `PartialEq` over
    // the typed ktav round trip then proves the serializer renders exactly
    // that field set with no drift — no hand-rolled parsing of rendered
    // lines, no assumptions about line formatting.
    let document = Document::new(7, &sample());
    let text = ktav::to_string(&document).expect("document renders");
    let parsed: Document = ktav::from_str(&text).expect("document parses");
    assert_eq!(
        parsed,
        Document {
            version: VERSION,
            fingerprint: 7,
            entries: vec![
                Entry {
                    name: "a.test".to_owned(),
                    address: "9.9.9.7".to_owned(),
                    agreed_at_secs: 1_700_000_001,
                },
                Entry {
                    name: "b.test".to_owned(),
                    address: "9.9.9.8".to_owned(),
                    agreed_at_secs: 1_700_000_002,
                },
            ],
        }
    );
}
