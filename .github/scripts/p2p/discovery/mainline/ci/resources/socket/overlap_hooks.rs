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

use crate::MutableItem;
use crate::common::{Id, Message, MessageType, ResponseSpecific};

use super::{
    COUNTERS, Class, Outcome, ProcessCounters, PubLog, ReseedDecision, ReseedReason, State, Status,
    WalkLog, add, now_ms, peer_tag, state, target_tag,
};

/// Open publications and active walks kept at once; further ones are counted as suppressed.
/// Both bounds match the per-process batch limit of 16 walk and 16 publication batches.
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
    if table.remove(&target).is_some() {
        // Two publications of one target overlap: neither is attributed, so the acknowledgements
        // of one actor are never read as the other's.
        add(&counters.suppressed, 2);
        return;
    }
    if table.len() >= OPEN_PUBLICATIONS {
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

/// Whether the diagnostic is on in this process.
pub(crate) fn overlap_enabled() -> bool {
    matches!(state(), State::On(_))
}

/// What a reply to a GET says about the record, as the walk reads it: a responder that claims
/// to be read-only is ignored by the walk, a mutable item counts only when it verifies for the
/// walk's target and salt.
pub(super) fn reply_class(message: &Message, target: &[u8; 20], salt: Option<&[u8]>) -> Class {
    if message.read_only {
        return Class::ReadOnly;
    }
    match &message.message_type {
        MessageType::Error(_) => Class::ProtocolError,
        MessageType::Response(ResponseSpecific::NoValues(_)) => Class::NoValue,
        MessageType::Response(ResponseSpecific::NoMoreRecentValue(_)) => Class::SequenceOnly,
        MessageType::Response(ResponseSpecific::GetMutable(reply)) => {
            let salt = salt.map(|salt| salt.to_vec().into_boxed_slice());
            let checked = MutableItem::from_dht_message(
                Id::from(*target),
                &reply.k,
                reply.v.clone(),
                reply.seq,
                &reply.sig,
                salt,
            );
            if checked.is_ok() {
                Class::MutableAccepted
            } else {
                Class::MutableRejected
            }
        }
        _ => Class::Other,
    }
}

struct ActiveWalk {
    log: WalkLog,
    begin_ms: u64,
}

/// A GET request waiting for its departure or its resolution.
struct Pending {
    operation: u64,
    target: [u8; 20],
    salt: Option<Box<[u8]>>,
    /// The admission round of the batch the request was queued in, counted from 0.
    round: u8,
}

/// A GET request that was answered and waits for the class of its reply.
struct Answered {
    operation: u64,
    sent: u32,
    target: [u8; 20],
    salt: Option<Box<[u8]>>,
}

/// The GET requests of the owned walks of one socket. It exists only while the diagnostic is on.
pub(crate) struct WalkTracker {
    mode: &'static State,
    counters: &'static ProcessCounters,
    pending: HashMap<u32, Pending>,
    /// Answered requests, classified by the actor right after the socket released them.
    answered: HashMap<u32, Answered>,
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
            answered: HashMap::new(),
            walks: HashMap::new(),
        }
    }

    /// A GET request was queued under `tid` for `operation` in the admitted batch `round`.
    pub(crate) fn admit(
        &mut self,
        tid: u32,
        operation: u64,
        target: [u8; 20],
        salt: Option<Box<[u8]>>,
        round: u8,
    ) {
        if self.pending.len() >= PENDING_GETS || self.pending.contains_key(&tid) {
            add(&self.counters.suppressed, 1);
            return;
        }
        let pending = Pending {
            operation,
            target,
            salt,
            round,
        };
        self.pending.insert(tid, pending);
    }

    /// The request `tid` left the socket as departure `index`, addressed to `to`. The first
    /// departure of an operation without an active walk begins one.
    pub(crate) fn sent(&mut self, tid: u32, to: SocketAddrV4, index: u64) {
        let State::On(key) = self.mode else {
            return;
        };
        let Some(pending) = self.pending.get(&tid) else {
            return;
        };
        let (operation, target) = (pending.operation, pending.target);
        let round = pending.round;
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
            Ok(sent) => walk.log.sent(sent, peer_tag(key, &target, to), now_ms(), round),
            Err(_) => walk.log.suppress(1),
        }
    }

    /// The request `tid` left the table with `outcome`; `sent_index` is its departure index when
    /// it had left. A request that never left is not a departure.
    pub(crate) fn released(&mut self, tid: u32, sent_index: Option<u64>, outcome: Outcome) {
        let Some(pending) = self.pending.remove(&tid) else {
            return;
        };
        let (Some(index), Some(walk)) = (sent_index, self.walks.get_mut(&pending.operation)) else {
            return;
        };
        let Ok(sent) = u32::try_from(index) else {
            walk.log.suppress(1);
            return;
        };
        walk.log.reply(sent, outcome, Class::None, now_ms());
        if outcome != Outcome::Answered {
            return;
        }
        if self.answered.len() >= PENDING_GETS {
            add(&self.counters.suppressed, 1);
            return;
        }
        let answered = Answered {
            operation: pending.operation,
            sent,
            target: pending.target,
            salt: pending.salt,
        };
        self.answered.insert(tid, answered);
    }

    /// The reply `message` is about to be processed: puts its class on the departure it answered.
    pub(crate) fn classify(&mut self, message: &Message) {
        let Some(answered) = self.answered.remove(&message.transaction_id) else {
            return;
        };
        let class = reply_class(message, &answered.target, answered.salt.as_deref());
        if let Some(walk) = self.walks.get_mut(&answered.operation) {
            walk.log.classify(answered.sent, class);
        }
    }

    /// Buffers one re-seed decision of the walk of `operation`. A decision with no active
    /// walk counts as suppressed; nothing is allocated and no line is lost silently.
    pub(crate) fn trace_reseed(
        &mut self,
        operation: u64,
        decision: ReseedDecision,
        reason: ReseedReason,
        round: u8,
        initial_shortlist: u16,
        table_size: u16,
    ) {
        match self.walks.get_mut(&operation) {
            Some(walk) => walk
                .log
                .reseed(now_ms(), round, decision, initial_shortlist, table_size, reason),
            None => add(&self.counters.suppressed, 1),
        }
    }

    /// The walk of `operation` ended; prints its lines. A no-op when none is active.
    pub(crate) fn finish(&mut self, operation: u64, status: Status, completed: bool, items: usize) {
        if let Some(walk) = self.walks.remove(&operation) {
            self.answered
                .retain(|_, answered| answered.operation != operation);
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
        self.answered.clear();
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

    #[cfg(test)]
    pub(crate) fn answered_gets(&self) -> usize {
        self.answered.len()
    }

    /// Suppression counter of this tracker's own (fixture) process counters, so a
    /// test can assert the `8 + 1` active-walk bound and the trackerless re-seed
    /// decision suppression without touching the process-wide counters (finding 9).
    #[cfg(test)]
    pub(crate) fn suppressed_count(&self) -> u32 {
        self.counters.suppressed.load(Ordering::Relaxed)
    }
}
