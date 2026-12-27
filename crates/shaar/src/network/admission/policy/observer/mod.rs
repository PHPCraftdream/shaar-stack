//! The optional bounded observer of refused authenticated data peer keys
//! (#963.2): a live table can carry one shared log that names the peer key a
//! data handshake was denied for because the table did not hold it.
//!
//! Recording is bounded: the sink is a preallocated queue under a short
//! standard-library lock, held for one push or one drain and never across
//! `.await`, and a full log counts the refusal in a saturating atomic
//! overflow counter instead of growing. No explicit refusals
//! ([`super::KeyAccess::Refused`]), control-only attempts or source
//! mismatches are recorded; the call sites decide that. A restart starts an
//! empty log; the application reads records through [`RefusalReceiver`].

use std::{
    collections::VecDeque,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use crate::identity::PeerKey;

/// The most records one log holds. Further refusals coalesce into the
/// overflow count until the application drains the queue.
pub(crate) const REFUSAL_LOG_LIMIT: usize = 32;

/// One observed refusal: an authenticated peer key that the live table did
/// not hold, closed like an unknown key on the data path.
///
/// More fields may be added in later versions: construct with struct syntax.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnlistedRefusal {
    /// The refused peer key.
    pub key: PeerKey,
    /// Local wall-clock time of the refusal, in milliseconds since the Unix
    /// epoch; `0` when the clock has not reached the epoch.
    pub at_millis: u64,
}

/// The shared sink inside one live allowlist table. Clones of the table
/// record into the same log; [`RefusalReceiver`] reads it.
pub(crate) struct RefusalLog {
    records: Mutex<RefusalRecords>,
    /// Refusals that found the queue full: one count each, saturating and
    /// never reset.
    overflow: AtomicU64,
}

struct RefusalRecords {
    /// Preallocated to [`REFUSAL_LOG_LIMIT`] at construction: recording
    /// never grows the queue.
    queue: VecDeque<UnlistedRefusal>,
}

impl RefusalLog {
    pub(crate) fn new() -> Self {
        Self {
            records: Mutex::new(RefusalRecords {
                queue: VecDeque::with_capacity(REFUSAL_LOG_LIMIT),
            }),
            overflow: AtomicU64::new(0),
        }
    }

    /// Records one absent-key refusal and never allocates: a full queue
    /// counts it instead. Bounded at [`REFUSAL_LOG_LIMIT`].
    pub(crate) fn record(&self, key: PeerKey) {
        // Waiting is bounded by one push or one drain of at most
        // [`REFUSAL_LOG_LIMIT`] records; no refusal is lost unseen.
        let mut records = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if records.queue.len() >= REFUSAL_LOG_LIMIT {
            drop(records);
            return self.count_overflow();
        }
        let at_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| {
                u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
            });
        records.queue.push_back(UnlistedRefusal { key, at_millis });
    }

    /// Saturating, allocation-free count of every coalesced refusal.
    fn count_overflow(&self) {
        let _ = self
            .overflow
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                Some(count.saturating_add(1))
            });
    }
}

/// The application-side receiver of one live table's refusal log. Clones
/// share the same log; `take` drains it.
#[derive(Clone)]
pub struct RefusalReceiver {
    /// Visible to the policy subtree, so the sibling `access` module can
    /// hand out receivers over one installed log; read through `take`.
    pub(super) log: Arc<RefusalLog>,
}

impl fmt::Debug for RefusalReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RefusalReceiver(..)")
    }
}

impl RefusalReceiver {
    /// Drains every buffered record, oldest first, and leaves the overflow
    /// count untouched. Does not wait for new records.
    pub fn take(&self) -> Vec<UnlistedRefusal> {
        let mut records = self
            .log
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        records.queue.drain(..).collect()
    }

    /// How many refusals were coalesced away because the log was full, in
    /// total over the log's lifetime.
    pub fn overflow_count(&self) -> u64 {
        self.log.overflow.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests;
