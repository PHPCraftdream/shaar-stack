//! The truthful startup receipt of the bootstrap DNS answer cache (leaf
//! DNS-CACHE-B3c).
//!
//! ONE immutable receipt is computed at the adapter's cold load
//! (`program::load_and_restore`): the fixed redacted load class, the entry
//! counts by age at load, and the expired-row count. The age boundaries are
//! the cache's own constants: a row younger than the one-week fresh window
//! (`FRESH_SECS`) is fresh, exactly seven days or older but within the
//! 30-day stale window (`MAX_STALE_MS`, boundary inclusive) is stale, and
//! anything older is dropped as expired BEFORE the restore — the filter
//! lives at this adapter cold path only; the lower-level persist round trip
//! and the exported fields are unchanged. The receipt line carries NO path,
//! file name, address, name, key, or document content: only the fixed class
//! words and the counts.

use std::fmt;

use super::super::super::VerifiedResolver;
use super::super::{FRESH_SECS, MAX_STALE_MS};
use crate::network::observe::SinkContext;
use crate::startup::preflight::resolve::persist;

/// The fixed load-status word of the receipt: `loaded`, `disabled` (no
/// persistence target), or the typed redacted [`persist::CacheIoStatus`]
/// text.
#[derive(Clone, Copy)]
pub(in crate::startup::preflight) enum LoadStatus {
    Loaded,
    Disabled,
    Class(persist::CacheIoStatus),
}

impl fmt::Display for LoadStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Loaded => f.write_str("loaded"),
            Self::Disabled => f.write_str("disabled"),
            Self::Class(status) => fmt::Display::fmt(status, f),
        }
    }
}

/// One immutable startup receipt of the cold snapshot load (leaf
/// DNS-CACHE-B3c). Ages are the ages AT LOAD; every count is derived from
/// the loaded rows only, and the value is never recomputed afterwards.
#[derive(Clone, Copy)]
pub(in crate::startup::preflight) struct CacheReceipt {
    pub(in crate::startup::preflight) load_status: LoadStatus,
    pub(in crate::startup::preflight) restored_entries: u64,
    pub(in crate::startup::preflight) fresh_entries: u64,
    pub(in crate::startup::preflight) stale_entries: u64,
    pub(in crate::startup::preflight) dropped_expired_entries: u64,
    pub(in crate::startup::preflight) youngest_age_secs: u64,
    pub(in crate::startup::preflight) oldest_age_secs: u64,
    pub(in crate::startup::preflight) document_rejected: bool,
}

impl CacheReceipt {
    /// The receipt of a load that returned the fixed class: zero restored
    /// rows and no age. `document_rejected` is true ONLY for the two CONTENT
    /// rejection classes (a malformed row or an unparseable document rejects
    /// the WHOLE document — the existing all-or-nothing behavior, unchanged).
    pub(in crate::startup::preflight) fn failed(status: persist::CacheIoStatus) -> Self {
        Self {
            load_status: LoadStatus::Class(status),
            restored_entries: 0,
            fresh_entries: 0,
            stale_entries: 0,
            dropped_expired_entries: 0,
            youngest_age_secs: 0,
            oldest_age_secs: 0,
            document_rejected: matches!(
                status,
                persist::CacheIoStatus::Mismatch | persist::CacheIoStatus::InvalidFormat
            ),
        }
    }

    /// The production cold-read timeout fallback target (leaf DNS-CACHE-B3c):
    /// the bounded read did not finish within the coordinator bound, so the
    /// reported class is `Timeout` — really constructed on the production
    /// path.
    pub(in crate::startup::preflight) fn timeout() -> Self {
        Self::failed(persist::CacheIoStatus::Timeout)
    }

    /// No persistence target: nothing was loaded and nothing ever will be
    /// from this resolver.
    pub(in crate::startup::preflight) fn disabled() -> Self {
        Self {
            load_status: LoadStatus::Disabled,
            restored_entries: 0,
            fresh_entries: 0,
            stale_entries: 0,
            dropped_expired_entries: 0,
            youngest_age_secs: 0,
            oldest_age_secs: 0,
            document_rejected: false,
        }
    }

    /// The ONE redacted receipt line: fixed class words and counts only.
    pub(in crate::startup::preflight) fn line(&self) -> String {
        format!(
            "shaar: bootstrap-dns-cache load_status={} restored_entries={} \
             fresh_entries={} stale_entries={} dropped_expired_entries={} \
             youngest_age_secs={} oldest_age_secs={} document_rejected={}",
            self.load_status,
            self.restored_entries,
            self.fresh_entries,
            self.stale_entries,
            self.dropped_expired_entries,
            self.youngest_age_secs,
            self.oldest_age_secs,
            if self.document_rejected {
                "true"
            } else {
                "false"
            },
        )
    }
}

/// The ONE adapter cold-path classification (leaf DNS-CACHE-B3c): filters
/// the validated rows by their age AT LOAD and computes the immutable
/// receipt beside them. A row older than the 30-day stale window
/// (`MAX_STALE_MS`, boundary inclusive) is dropped as expired and never
/// restored; exactly 30 days is still eligible. The returned vector keeps
/// the caller's row order for [`super::restore_entries`].
pub(in crate::startup::preflight) fn classify_at_load(
    entries: &[persist::Exported],
    now_ms: u64,
) -> (Vec<persist::Exported>, CacheReceipt) {
    let mut kept = Vec::new();
    let mut fresh = 0u64;
    let mut stale = 0u64;
    let mut dropped = 0u64;
    let mut youngest = u64::MAX;
    let mut oldest = 0u64;
    for (name, address, agreed_ms) in entries {
        // Validated rows are never in the future of the load clock, so the
        // age is non-negative; `saturating_sub` keeps the math total.
        let age_ms = now_ms.saturating_sub(*agreed_ms);
        if age_ms > MAX_STALE_MS {
            dropped += 1;
            continue;
        }
        if age_ms >= FRESH_SECS * 1_000 {
            stale += 1;
        } else {
            fresh += 1;
        }
        let age_secs = age_ms / 1_000;
        youngest = youngest.min(age_secs);
        oldest = oldest.max(age_secs);
        kept.push((name.clone(), *address, *agreed_ms));
    }
    if kept.is_empty() {
        youngest = 0;
        oldest = 0;
    }
    (
        kept,
        CacheReceipt {
            load_status: LoadStatus::Loaded,
            restored_entries: fresh + stale,
            fresh_entries: fresh,
            stale_entries: stale,
            dropped_expired_entries: dropped,
            youngest_age_secs: youngest,
            oldest_age_secs: oldest,
            document_rejected: false,
        },
    )
}

/// Emit the ONE truthful receipt line of the cold load on the CALLING
/// role's sink context (the pattern of `resolve.rs::emit_downgrade_lines`).
/// Never called from the shared writer or the loader: a completed
/// verified-host preflight emits exactly one line, also when the later
/// resolution fails, and the system-resolver and numeric-only paths never
/// reach this (they return before the resolver is built). Nothing is
/// emitted without a receipt (test assemblies without a cold load).
pub(in crate::startup::preflight) fn emit_receipt_line(resolver: &VerifiedResolver) {
    let Some(receipt) = resolver.receipt.as_ref() else {
        return;
    };
    SinkContext::capture().emit(receipt.line());
}
