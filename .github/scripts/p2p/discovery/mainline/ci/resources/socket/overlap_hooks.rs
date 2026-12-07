// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Runtime state of the overlap diagnostic: the per-socket walk tracker and the process-wide
//! publication table. Every hook checks the switch first, so a run without the key never locks,
//! allocates or reads a table.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use super::{
    COUNTERS, Class, Outcome, ProcessCounters, PubLog, State, Status, WalkLog, add, now_ms,
    peer_tag, state, target_tag,
};

/// Open publications and active walks kept at once; further ones are counted as suppressed.
const OPEN_PUBLICATIONS: usize = 16;
const ACTIVE_WALKS: usize = 16;
/// GET requests waiting for their departure or their resolution on one socket.
const PENDING_GETS: usize = 128;

static WALK_IDS: AtomicU64 = AtomicU64::new(0);
static PUB_IDS: AtomicU64 = AtomicU64::new(0);

pub(super) type Table = HashMap<[u8; 20], PubLog>;

/// The publications in flight, by target. A DHT actor reports from its task, which may move
/// between worker threads, so the table is process-wide. The lock is taken for one map
/// operation, never across an await and never while a line is printed.
static PUBLICATIONS: OnceLock<Mutex<Table>> = OnceLock::new();

pub(super) fn table() -> MutexGuard<'static, Table> {
    PUBLICATIONS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn begin_in(
    table: &mut Table,
    target: [u8; 20],
    op: u64,
    publication: u64,
    mode: &State,
    counters: &ProcessCounters,
) {
    let State::On(key) = mode else {
        return;
    };
    if table.len() >= OPEN_PUBLICATIONS || table.contains_key(&target) {
        add(&counters.suppressed, 1);
        return;
    }
    let log = PubLog::new(op, publication, target_tag(key, &target));
    table.insert(target, log);
}

pub(super) fn ack_in(
    table: &mut Table,
    target: &[u8; 20],
    from: SocketAddrV4,
    mode: &State,
    at_ms: u64,
) {
    let State::On(key) = mode else {
        return;
    };
    if let Some(log) = table.get_mut(target) {
        log.ack(peer_tag(key, target, from), at_ms);
    }
}

/// A mutable PUT of `target` became active in operation `op`.
pub(crate) fn overlap_put_begin(target: &[u8; 20], op: u64) {
    let mode = state();
    if matches!(mode, State::On(_)) {
        let publication = PUB_IDS.fetch_add(1, Ordering::Relaxed);
        begin_in(&mut table(), *target, op, publication, mode, &COUNTERS);
    }
}

/// A node confirmed the store of `target`; only a publication begun above counts it.
pub(crate) fn overlap_put_ack(target: &[u8; 20], from: SocketAddrV4) {
    let mode = state();
    if matches!(mode, State::On(_)) {
        ack_in(&mut table(), target, from, mode, now_ms());
    }
}

/// The publication of `target` ended; prints its lines. A no-op when none is open.
pub(crate) fn overlap_put_end(target: &[u8; 20], status: Status) {
    let mode = state();
    if !matches!(mode, State::On(_)) {
        return;
    }
    let log = table().remove(target);
    if let Some(log) = log {
        log.finish_using(status, mode, &COUNTERS);
    }
}

struct ActiveWalk {
    log: WalkLog,
    begin_ms: u64,
}

/// The GET requests of the owned walks of one socket. It exists only while the diagnostic is on.
pub(crate) struct WalkTracker {
    mode: &'static State,
    counters: &'static ProcessCounters,
    /// Admitted GET requests by transaction id: (operation, target).
    pending: HashMap<u32, (u64, [u8; 20])>,
    walks: HashMap<u64, ActiveWalk>,
}

impl fmt::Debug for WalkTracker {
    // Counts only: the tables hold raw targets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalkTracker")
            .field("pending", &self.pending.len())
            .field("walks", &self.walks.len())
            .finish()
    }
}

impl WalkTracker {
    /// `None` unless the diagnostic is on in this process.
    pub(crate) fn enabled() -> Option<Self> {
        let mode = state();
        matches!(mode, State::On(_)).then(|| Self::new(mode, &COUNTERS))
    }

    pub(crate) fn new(mode: &'static State, counters: &'static ProcessCounters) -> Self {
        Self {
            mode,
            counters,
            pending: HashMap::new(),
            walks: HashMap::new(),
        }
    }

    /// A GET request was queued under `tid` for `operation`.
    pub(crate) fn admit(&mut self, tid: u32, operation: u64, target: [u8; 20]) {
        if self.pending.len() >= PENDING_GETS || self.pending.contains_key(&tid) {
            add(&self.counters.suppressed, 1);
            return;
        }
        self.pending.insert(tid, (operation, target));
    }

    /// The request `tid` left the socket as departure `index`, addressed to `to`. The first
    /// departure of an operation without an active walk begins one.
    pub(crate) fn sent(&mut self, tid: u32, to: SocketAddrV4, index: u64) {
        let State::On(key) = self.mode else {
            return;
        };
        let Some(&(operation, target)) = self.pending.get(&tid) else {
            return;
        };
        if !self.walks.contains_key(&operation) {
            if self.walks.len() >= ACTIVE_WALKS {
                add(&self.counters.suppressed, 1);
                return;
            }
            let walk_id = WALK_IDS.fetch_add(1, Ordering::Relaxed);
            let log = WalkLog::new(operation, walk_id, target_tag(key, &target));
            let begin_ms = now_ms();
            self.walks.insert(operation, ActiveWalk { log, begin_ms });
        }
        let Some(walk) = self.walks.get_mut(&operation) else {
            return;
        };
        match u32::try_from(index) {
            Ok(sent) => walk.log.sent(sent, peer_tag(key, &target, to), now_ms()),
            Err(_) => walk.log.suppress(1),
        }
    }

    /// The request `tid` left the table with `outcome`; `sent_index` is its departure index when
    /// it had left. A request that never left is not a departure.
    pub(crate) fn released(&mut self, tid: u32, sent_index: Option<u64>, outcome: Outcome) {
        let Some((operation, _)) = self.pending.remove(&tid) else {
            return;
        };
        let (Some(index), Some(walk)) = (sent_index, self.walks.get_mut(&operation)) else {
            return;
        };
        match u32::try_from(index) {
            Ok(sent) => walk.log.reply(sent, outcome, Class::None, now_ms()),
            Err(_) => walk.log.suppress(1),
        }
    }

    /// The walk of `operation` ended; prints its lines. A no-op when none is active.
    pub(crate) fn finish(&mut self, operation: u64, status: Status, completed: bool, items: usize) {
        if let Some(walk) = self.walks.remove(&operation) {
            let (mode, counters) = (self.mode, self.counters);
            walk.log
                .finish_using(walk.begin_ms, status, items, completed, mode, counters);
        }
    }

    /// Ends every active walk, as the whole actor stops.
    pub(crate) fn finish_all(&mut self, status: Status) {
        let (mode, counters) = (self.mode, self.counters);
        for (_, walk) in self.walks.drain() {
            walk.log
                .finish_using(walk.begin_ms, status, 0, false, mode, counters);
        }
        self.pending.clear();
    }

    /// A tracker with a fixed key and private counters, for tests of other modules.
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        let key =
            super::parse_key("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .expect("valid test key");
        Self::new(
            Box::leak(Box::new(State::On(key))),
            Box::leak(Box::new(ProcessCounters::default())),
        )
    }

    #[cfg(test)]
    pub(crate) fn open_walks(&self) -> usize {
        self.walks.len()
    }

    #[cfg(test)]
    pub(crate) fn pending_gets(&self) -> usize {
        self.pending.len()
    }
}
