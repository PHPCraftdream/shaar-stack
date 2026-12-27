// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Process-level coordinator of the warm-start endpoint cache (leaf
//! DHT-WARM-1, part B2).
//!
//! ONE coordinator per process: every role (Server, Client) shares the
//! static state below, and every read-merge-write critical section runs
//! SYNCHRONOUSLY on the tokio blocking pool under one process-wide
//! `std::sync::Mutex` — the lock is never held across an `.await`, so two
//! roles can never interleave a read-merge-write against one file and can
//! never lose each other's nodes. The bounded cold read is raced against
//! [`READ_BOUND`]: a read that finishes after the bound is DROPPED and the
//! actor starts cold. No file I/O ever runs on the async executor, and no
//! thread is created per call. Every fault is a typed, redacted status
//! logged at most once per process, and never changes a lookup result.

use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use n0_mainline::OwnedDhtHandle;

use super::merge::{Fresh, merge};
use super::policy::AddressPolicy;
use super::{LoadStatus, MAX_AGE_SECS, Stored, candidates, default_path, read_cache, write_cache};

/// The cold read is dropped when it does not finish within this bound;
/// the actor then starts cold (never applied late).
pub(crate) const READ_BOUND: Duration = Duration::from_millis(250);
/// At most one spontaneous write per running interval after the first
/// write; the joined close path always writes.
pub(crate) const WRITE_INTERVAL: Duration = Duration::from_secs(300);

#[cfg(not(test))]
const PERSIST_POLICY: AddressPolicy = AddressPolicy::PublicOnly;
#[cfg(test)]
const PERSIST_POLICY: AddressPolicy = AddressPolicy::AllowLoopback;

/// The warm cache file's data directory, resolved exactly like the DNS
/// answer cache (DNS-CACHE-1): the program data directory, or `None` when
/// it cannot be resolved (the cache is disabled).
#[cfg(not(test))]
pub(crate) fn data_dir() -> Option<PathBuf> {
    crate::identity::default_data_dir().ok()
}

/// Test builds NEVER touch the real user data directory; warm-cache tests
/// pass explicit directories through `RuntimeOwner::start_mirrored`.
#[cfg(test)]
pub(crate) fn data_dir() -> Option<PathBuf> {
    None
}

/// Per-directory coordinator state. Production resolves ONE directory per
/// process; tests isolate themselves through temporary directories.
#[derive(Default)]
struct DirState {
    entries: Vec<Stored>,
    last_write: Option<std::time::Instant>,
}

static STATE: LazyLock<Mutex<HashMap<PathBuf, DirState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static READ_FAULT_LOGGED: AtomicBool = AtomicBool::new(false);
static WRITE_FAULT_LOGGED: AtomicBool = AtomicBool::new(false);

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
static SLOW_READ_PATHS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// The longest a test waits for a read that is expected to succeed, and the longest an armed
/// read is held before it gives up.
#[cfg(test)]
const TEST_READ_BOUND: Duration = Duration::from_secs(60);

/// Test-only: holds the cold reads of exactly this directory until it is disarmed, so they cannot
/// finish within [`READ_BOUND`] (no other directory is affected). Concurrent tests arm their own
/// directories independently.
#[cfg(test)]
pub(crate) fn arm_slow_read_for_test(dir: &Path) -> bool {
    let mut paths = SLOW_READ_PATHS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if paths.iter().any(|armed| armed == dir) {
        return false;
    }
    paths.push(dir.to_path_buf());
    true
}

/// Test-only: disarms the slow-read fault of exactly this directory.
#[cfg(test)]
pub(crate) fn disarm_slow_read_for_test(dir: &Path) {
    SLOW_READ_PATHS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|armed| armed != dir);
}

#[cfg(test)]
fn slow_read_armed(dir: &Path) -> bool {
    SLOW_READ_PATHS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|armed| armed == dir)
}

#[cfg(test)]
fn hold_if_slow_read_for_test(dir: &Path) {
    let limit = std::time::Instant::now() + TEST_READ_BOUND;
    while slow_read_armed(dir) && std::time::Instant::now() < limit {
        std::thread::park_timeout(Duration::from_millis(5));
    }
}

/// The bound of one cold read of this directory.
#[cfg(not(test))]
fn read_bound(_dir: &Path) -> Duration {
    READ_BOUND
}

/// In tests only an armed directory keeps the real bound. Every other test expects its read to
/// succeed, and a loaded runner can need more than [`READ_BOUND`] to schedule and do it (the
/// likely cause of the failure in lifecycle run 52090286511).
#[cfg(test)]
fn read_bound(dir: &Path) -> Duration {
    if slow_read_armed(dir) {
        READ_BOUND
    } else {
        TEST_READ_BOUND
    }
}

/// The bounded cold read of the persisted warm candidates, run BEFORE the
/// Mainline actor is created. A read slower than [`READ_BOUND`] is dropped
/// (its late result is never applied anywhere); every refusal yields an
/// empty warm list.
pub(crate) async fn warm_candidates(dir: &Path) -> Vec<SocketAddrV4> {
    let path = default_path(dir);
    let now = unix_now_secs();
    let read_path = path.clone();
    #[cfg(test)]
    let armed_dir = dir.to_path_buf();
    let bound = read_bound(dir);
    let read = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        hold_if_slow_read_for_test(&armed_dir);
        read_cache(&read_path, now, PERSIST_POLICY)
    });
    let mut loaded = match tokio::time::timeout(bound, read).await {
        Ok(Ok(loaded)) => loaded,
        Ok(Err(_)) => {
            if !READ_FAULT_LOGGED.swap(true, Ordering::Relaxed) {
                tracing::warn!("warm cache read failed");
            }
            return Vec::new();
        }
        Err(_) => {
            if !READ_FAULT_LOGGED.swap(true, Ordering::Relaxed) {
                tracing::warn!("warm cache read exceeded the bound; dropped");
            }
            return Vec::new();
        }
    };
    if !matches!(loaded.status, LoadStatus::Loaded | LoadStatus::Absent)
        && !READ_FAULT_LOGGED.swap(true, Ordering::Relaxed)
    {
        tracing::warn!(status = %loaded.status, "warm cache read refused");
    }
    if loaded.dropped > 0 && !READ_FAULT_LOGGED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            dropped = loaded.dropped,
            "warm cache dropped policy-rejected entries on load"
        );
    }
    // The loader refuses future dates only; an old entry is no node to start from.
    loaded
        .entries
        .retain(|stored| now.saturating_sub(stored.verified_at_secs) <= MAX_AGE_SECS);
    let addresses = candidates(&loaded);
    prime(path, loaded.entries).await;
    addresses
}

/// Folds the loaded entries into the coordinator state so a later write of
/// this run keeps nodes it has not re-verified yet.
async fn prime(path: PathBuf, entries: Vec<Stored>) {
    let _ = tokio::task::spawn_blocking(move || {
        let mut state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir_state = state.entry(path).or_default();
        let now = unix_now_secs();
        let fresh = as_fresh(&entries, now);
        dir_state.entries = merge(&dir_state.entries, &fresh, now, PERSIST_POLICY);
    })
    .await;
}

fn as_fresh(entries: &[Stored], now_secs: u64) -> Vec<Fresh> {
    entries
        .iter()
        .map(|stored| Fresh {
            address: stored.address,
            // `now - verified_at` cannot underflow: the loader drops
            // future-dated stamps.
            age: Duration::from_secs(now_secs.saturating_sub(stored.verified_at_secs)),
        })
        .collect()
}

/// One merge+write critical section on the blocking pool. `stop` bypasses
/// the [`WRITE_INTERVAL`] gate: the joined close path always writes.
async fn write_entries(dir: &Path, fresh: Vec<Fresh>, stop: bool) {
    let path = default_path(dir);
    let outcome = tokio::task::spawn_blocking(move || {
        let mut state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir_state = state.entry(path.clone()).or_default();
        let now = unix_now_secs();
        dir_state.entries = merge(&dir_state.entries, &fresh, now, PERSIST_POLICY);
        // At most one spontaneous write per interval after the first write.
        if !stop
            && dir_state
                .last_write
                .is_some_and(|last| last.elapsed() < WRITE_INTERVAL)
        {
            return None;
        }
        let status = write_cache(&path, &dir_state.entries, PERSIST_POLICY).err();
        if status.is_none() {
            dir_state.last_write = Some(std::time::Instant::now());
        }
        status
    })
    .await;
    if let Ok(Some(status)) = outcome
        && !WRITE_FAULT_LOGGED.swap(true, Ordering::Relaxed)
    {
        tracing::warn!(status = %status, "warm cache write failed");
    }
}

/// The running export ticker: the first tick fires immediately (the first
/// write), then once per [`WRITE_INTERVAL`]. Aborted by `WarmRole` at the
/// joined close.
async fn export_loop(handle: OwnedDhtHandle, dir: PathBuf) {
    let mut ticker = tokio::time::interval(WRITE_INTERVAL);
    loop {
        ticker.tick().await;
        match handle.warm_export().await {
            Ok(export) => {
                if export.is_empty() {
                    continue;
                }
                let fresh: Vec<Fresh> = export
                    .iter()
                    .map(|endpoint| Fresh {
                        address: endpoint.address,
                        age: endpoint.age,
                    })
                    .collect();
                write_entries(&dir, fresh, false).await;
            }
            Err(_) => {
                if !WRITE_FAULT_LOGGED.swap(true, Ordering::Relaxed) {
                    tracing::warn!("warm cache export failed");
                }
            }
        }
    }
}

/// The owner-side handle of the per-process coordinator: resolves the
/// directory, owns the running export ticker, and flushes the final export
/// on the joined close path.
pub(crate) struct WarmRole {
    dir: Option<PathBuf>,
    ticker: Option<tokio::task::JoinHandle<()>>,
}

impl WarmRole {
    /// The bounded cold read BEFORE the actor is created; `None` disables
    /// the cache entirely (no read, no write, no ticker).
    pub(crate) async fn prepare(dir: Option<PathBuf>) -> (Self, Vec<SocketAddrV4>) {
        let Some(dir) = dir else {
            return (
                Self {
                    dir: None,
                    ticker: None,
                },
                Vec::new(),
            );
        };
        let candidates = warm_candidates(&dir).await;
        (
            Self {
                dir: Some(dir),
                ticker: None,
            },
            candidates,
        )
    }

    /// Spawns the running export ticker (once; never without a directory).
    pub(crate) fn spawn_ticker(&mut self, handle: OwnedDhtHandle) {
        if self.dir.is_none() || self.ticker.is_some() {
            return;
        }
        let dir = self.dir.as_ref().expect("directory held").clone();
        self.ticker = Some(tokio::spawn(export_loop(handle, dir)));
    }

    /// The joined-close flush: abort the ticker, export the verified
    /// endpoints from the live actor, and write once (gate bypassed).
    /// Idempotent: only the first call writes. A failed export or write is
    /// logged once and never fails the close.
    pub(crate) async fn flush(&mut self, dht: Option<&n0_mainline::OwnedDht>) {
        if let Some(ticker) = self.ticker.take() {
            ticker.abort();
            // Join the cancelled ticker so no late export can race the final
            // write; an aborted task resolves its handle promptly.
            let _ = ticker.await;
        }
        let Some(dir) = self.dir.take() else {
            return;
        };
        let fresh = match dht {
            Some(dht) => match dht.warm_export().await {
                Ok(export) => export
                    .iter()
                    .map(|endpoint| Fresh {
                        address: endpoint.address,
                        age: endpoint.age,
                    })
                    .collect(),
                Err(_) => {
                    if !WRITE_FAULT_LOGGED.swap(true, Ordering::Relaxed) {
                        tracing::warn!("warm cache export failed");
                    }
                    Vec::new()
                }
            },
            None => Vec::new(),
        };
        write_entries(&dir, fresh, true).await;
    }

    /// Abort-only ticker shutdown (no blocking work while dropping).
    fn abort_ticker(&mut self) {
        if let Some(ticker) = self.ticker.take() {
            ticker.abort();
        }
    }
}

impl Drop for WarmRole {
    fn drop(&mut self) {
        self.abort_ticker();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn unique_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "shaar-warm-b2-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("test directory");
        dir
    }

    fn stored(address: SocketAddrV4, verified_at_secs: u64) -> Stored {
        Stored {
            address,
            verified_at_secs,
        }
    }

    fn public(octets: [u8; 4], port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(std::net::Ipv4Addr::from(octets), port)
    }

    fn has(entries: &[Stored], address: SocketAddrV4) -> bool {
        entries.iter().any(|stored| stored.address == address)
    }

    /// Gating: the first write lands, later spontaneous writes within the
    /// interval are skipped (the state still merges), and the stop write
    /// lands with the accumulated entries.
    #[tokio::test]
    async fn spontaneous_writes_are_gated_and_the_stop_write_always_lands() {
        let dir = unique_dir("gate");
        let a = public([93, 184, 216, 1], 6881);
        let b = public([93, 184, 216, 2], 6881);
        let c = public([93, 184, 216, 3], 6881);
        let now = unix_now_secs();
        write_entries(&dir, as_fresh(&[stored(a, now)], now), true).await;
        let path = default_path(&dir);
        let loaded = read_cache(&path, unix_now_secs(), PERSIST_POLICY);
        assert_eq!(loaded.entries.len(), 1, "the first write lands");
        assert!(has(&loaded.entries, a));
        // Two spontaneous writes within the interval: gated, nothing lands.
        write_entries(&dir, as_fresh(&[stored(b, now)], unix_now_secs()), false).await;
        write_entries(&dir, as_fresh(&[stored(c, now)], unix_now_secs()), false).await;
        let loaded = read_cache(&path, unix_now_secs(), PERSIST_POLICY);
        assert_eq!(loaded.entries.len(), 1, "spontaneous writes are gated");
        // The stop write bypasses the gate and carries the merged state.
        write_entries(&dir, Vec::new(), true).await;
        let loaded = read_cache(&path, unix_now_secs(), PERSIST_POLICY);
        assert_eq!(loaded.entries.len(), 3, "the stop write lands merged");
        assert!(has(&loaded.entries, a) && has(&loaded.entries, b) && has(&loaded.entries, c));
    }

    /// A write failure (missing parent directory) is typed, non-fatal, and
    /// touches no file.
    #[tokio::test]
    async fn a_write_failure_is_non_fatal_and_touches_no_file() {
        let dir = unique_dir("fault").join("missing-parent");
        let a = public([93, 184, 216, 4], 6881);
        let now = unix_now_secs();
        write_entries(&dir, as_fresh(&[stored(a, now)], now), true).await;
        assert!(!default_path(&dir).exists(), "no document was written");
    }

    /// The loaded entries survive a later write of the same run (the prime
    /// keeps nodes this run has not re-verified yet).
    #[tokio::test]
    async fn the_prime_keeps_loaded_entries_across_a_later_write() {
        let dir = unique_dir("prime");
        let a = public([93, 184, 216, 5], 6881);
        let b = public([93, 184, 216, 6], 6881);
        let now = unix_now_secs();
        write_entries(&dir, as_fresh(&[stored(a, now)], now), true).await;
        let loaded = warm_candidates(&dir).await;
        assert_eq!(loaded, vec![a], "the persisted candidate loads");
        // A joined-close write: a spontaneous one right after the first write is gated.
        write_entries(&dir, as_fresh(&[stored(b, now)], unix_now_secs()), true).await;
        let path = default_path(&dir);
        let loaded = read_cache(&path, unix_now_secs(), PERSIST_POLICY);
        assert_eq!(loaded.entries.len(), 2, "the loaded entry is not lost");
        assert!(has(&loaded.entries, a) && has(&loaded.entries, b));
    }

    /// A read slower than the bound is dropped: no candidates and no prime.
    #[tokio::test]
    async fn a_read_slower_than_the_bound_is_dropped() {
        let dir = unique_dir("slow");
        let a = public([93, 184, 216, 7], 6881);
        let now = unix_now_secs();
        write_entries(&dir, as_fresh(&[stored(a, now)], now), true).await;
        assert!(arm_slow_read_for_test(&dir), "the hook arms once");
        let dropped = warm_candidates(&dir).await;
        disarm_slow_read_for_test(&dir);
        assert!(dropped.is_empty(), "the slow read is not applied");
        let loaded = warm_candidates(&dir).await;
        let file = read_cache(&default_path(&dir), unix_now_secs(), PERSIST_POLICY);
        assert_eq!(
            loaded,
            vec![a],
            "a timely read still applies (file status {}, entries {})",
            file.status,
            file.entries.len()
        );
    }
}
