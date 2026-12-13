//! Adapter cold-start persistence tests (leaf DNS-CACHE-B2).
//!
//! Physical placement note: this file lives INSIDE the `persist` directory
//! (its entry bound had room), but it is DECLARED by `select/tests/mod.rs`
//! via an explicit `#[path]` attribute — every type under test here
//! (`VerifiedResolver`, the `Selector`, and the shared test fakes) is
//! visible only inside the `select` subtree, so the module must live in
//! that tree even though the file sits in `persist/`.
//!
//! Production-path persistence scenarios: the ADAPTER (`VerifiedResolver`)
//! with its real persistence target in a temporary directory, over the real
//! engine selector — the production `resolve` / `persist_best_effort` code
//! path. Only disk location and transport are injected; fingerprint and
//! wall clock are derived inside the ONE `load_and_restore` exactly as in
//! production, so fixtures use the REAL `catalog_fingerprint()` and an
//! explicitly captured current Unix time. Every test also inspects the
//! fixed redacted `CacheIoStatus` the load function exposes.

use std::sync::Arc;

use super::super::{catalog_fingerprint, unix_now_ms};
use crate::startup::preflight::resolve::persist;
use crate::startup::preflight::secure::VerifiedResolver;

use super::*;

/// The fixed cached answer of the scripted witness pair.
const CACHED: [u8; 4] = [5, 5, 5, 5];

/// Captured current wall Unix time (ms) for fixture rows and assertions.
fn captured_now() -> u64 {
    unix_now_ms()
}
/// Real embedded-catalog fingerprint; the persisted cache is bound to it.
fn fixture_fingerprint() -> u64 {
    catalog_fingerprint().expect("embedded catalog")
}
/// Unique temporary directory per test process; never the real user dir.
fn persisted_dir(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "shaar-dns-cache-b2-adapter-{}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
        tag
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// A `VerifiedResolver` over two scripted endpoints whose persistence data
/// directory is `dir` — the ONLY persistence parameter; the constructor
/// drives the SAME path-only async `load_and_restore` as production, and
/// its exposed load status is returned for the redaction oracles.
async fn persisted_resolver(
    dir: &std::path::Path,
) -> (
    VerifiedResolver,
    Arc<FakeClient>,
    std::path::PathBuf,
    Option<persist::CacheIoStatus>,
) {
    let (selector, client, _clock) = make_selector(
        vec![endpoint(1, 1), endpoint(2, 2)],
        vec![(1, answer(CACHED, 60)), (2, answer(CACHED, 60))],
    );
    let path = dir.join(persist::FILE_NAME);
    let (resolver, status) =
        VerifiedResolver::for_test_with_persistence(selector, dir.to_path_buf()).await;
    (resolver, client, path, status)
}

#[tokio::test]
async fn a_reloaded_snapshot_answers_with_zero_upstream_attempts() {
    bounded(async {
        let dir = persisted_dir("reload");
        let captured = captured_now();
        let (first, client, path, status) = persisted_resolver(&dir).await;
        // The first cold start over an EMPTY directory is a clean
        // first run: the fixed `Missing` class, not a failure.
        assert_eq!(status, Some(persist::CacheIoStatus::Missing));
        assert_eq!(first.resolve("a.test").await, Ok(Ipv4Addr::from(CACHED)));
        assert_eq!(client.call_count(), 2);
        first.persist_best_effort().await;
        assert!(path.is_file(), "flush wrote the snapshot");
        // Raw oracle: name and pinned keys; stamp is flush-time wall now.
        let raw = std::fs::read_to_string(&path).expect("raw snapshot");
        assert!(
            raw.contains("a.test") && raw.contains("agreed_at_secs"),
            "{raw}"
        );
        let flushed_by = captured_now();
        let entries =
            persist::load(&path, fixture_fingerprint(), captured_now()).expect("valid reload");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "a.test");
        assert_eq!(entries[0].1, Ipv4Addr::from(CACHED));
        assert!(entries[0].2 >= captured && entries[0].2 <= flushed_by);
        // A FRESH resolver over the SAME directory loads the file ITSELF
        // (status None: a clean load) and answers with ZERO attempts: the
        // snapshot IS the engine cache.
        let (second, client, _path, status) = persisted_resolver(&dir).await;
        assert_eq!(status, None);
        assert_eq!(second.resolve("a.test").await, Ok(Ipv4Addr::from(CACHED)));
        assert_eq!(client.call_count(), 0);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

#[tokio::test]
async fn corrupt_snapshots_fail_redacted_and_witness_resolution_still_works() {
    bounded(async {
        let rendered = |fingerprint: u64, agreed_at_ms: u64| {
            let row = ("a.test".to_owned(), Ipv4Addr::from(CACHED), agreed_at_ms);
            ktav::to_string(&persist::format::Document::new(fingerprint, &[row]))
                .expect("renders")
                .into_bytes()
        };
        let cases: Vec<(&str, Vec<u8>, persist::CacheIoStatus)> = vec![
            (
                "oversize",
                vec![b'x'; persist::MAX_FILE_BYTES as usize + 1],
                persist::CacheIoStatus::Oversize,
            ),
            (
                "invalid-format",
                b"version: 1\n".to_vec(),
                persist::CacheIoStatus::InvalidFormat,
            ),
            // Rendered with a FOREIGN fingerprint (8) vs the real one.
            (
                "fingerprint-mismatch",
                rendered(8, captured_now()),
                persist::CacheIoStatus::Mismatch,
            ),
            // At least 60s AFTER the load's wall now: stays future.
            (
                "future-corrupt",
                rendered(fixture_fingerprint(), captured_now() + 65_000),
                persist::CacheIoStatus::Mismatch,
            ),
        ];
        for (tag, blob, expected) in cases {
            let dir = persisted_dir(tag);
            let path = dir.join(persist::FILE_NAME);
            std::fs::write(&path, &blob).expect("corrupt snapshot write");
            // The CONSTRUCTOR loads this corrupt file into an empty engine
            // cache; the class is checked BOTH directly against the real
            // clock and fingerprint AND through the status the one async
            // load function exposes.
            let status = persist::load(&path, fixture_fingerprint(), captured_now());
            assert_eq!(status, Err(expected), "{tag}");
            assert_eq!(format!("{status:?}"), format!("Err({expected:?})"), "{tag}");
            let (resolver, client, _path, load_status) = persisted_resolver(&dir).await;
            assert_eq!(load_status, Some(expected), "{tag}");
            // Resolution still works from the empty cache: two witnesses
            // agree upstream, like a first run.
            assert_eq!(
                resolver.resolve("a.test").await,
                Ok(Ipv4Addr::from(CACHED)),
                "{tag}"
            );
            assert_eq!(client.call_count(), 2, "{tag}");
            std::fs::remove_dir_all(dir).expect("cleanup");
        }
    })
    .await;
}

#[tokio::test]
async fn a_missing_snapshot_leaves_b1_behavior_unchanged() {
    bounded(async {
        let dir = persisted_dir("missing");
        let path = dir.join(persist::FILE_NAME);
        assert_eq!(
            persist::load(&path, fixture_fingerprint(), captured_now()),
            Err(persist::CacheIoStatus::Missing)
        );
        // The SAME async load path over the MISSING path: the exposed
        // status is the fixed `Missing` class and B1 behavior is
        // identical, exactly the two witnesses.
        let (resolver, client, _path, status) = persisted_resolver(&dir).await;
        assert_eq!(status, Some(persist::CacheIoStatus::Missing));
        assert_eq!(resolver.resolve("a.test").await, Ok(Ipv4Addr::from(CACHED)));
        assert_eq!(client.call_count(), 2);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}

#[tokio::test]
async fn a_non_regular_snapshot_target_is_redacted_and_resolution_works() {
    bounded(async {
        let dir = persisted_dir("not-regular");
        // The snapshot path itself is a DIRECTORY: the load classifies it
        // `NotRegular` from symlink metadata BEFORE any open, on every
        // platform, and resolution proceeds from the empty cache.
        let path = dir.join(persist::FILE_NAME);
        std::fs::create_dir_all(&path).expect("directory at the snapshot path");
        assert_eq!(
            persist::load(&path, fixture_fingerprint(), captured_now()),
            Err(persist::CacheIoStatus::NotRegular)
        );
        let (resolver, client, _path, status) = persisted_resolver(&dir).await;
        assert_eq!(status, Some(persist::CacheIoStatus::NotRegular));
        assert_eq!(resolver.resolve("a.test").await, Ok(Ipv4Addr::from(CACHED)));
        assert_eq!(client.call_count(), 2);
        std::fs::remove_dir_all(dir).expect("cleanup");
    })
    .await;
}
