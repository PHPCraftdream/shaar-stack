// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::fmt;
use std::net::SocketAddrV4;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(crate) const ENV_KEY: &str = "SHAAR_DHT_OVERLAP_KEY";
pub(crate) struct Key([u8; 32]);

pub(crate) fn parse_key(value: &str) -> Option<Key> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut key = [0; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        key[index] = (hex(pair[0]) << 4) | hex(pair[1]);
    }
    Some(Key(key))
}
fn hex(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => 0,
    }
}

pub(crate) enum State {
    Off,
    Invalid,
    On(Key),
}
pub(crate) fn state_from(value: Result<String, std::env::VarError>) -> State {
    match value {
        Err(std::env::VarError::NotPresent) => State::Off,
        Ok(value) => parse_key(&value).map_or(State::Invalid, State::On),
        Err(std::env::VarError::NotUnicode(_)) => State::Invalid,
    }
}
fn warn_invalid(guard: &AtomicBool) {
    if invalid_warning_once(guard) {
        tracing::debug!(reason = "invalid-key", "Overlap disabled");
    }
}
fn invalid_warning_once(guard: &AtomicBool) -> bool {
    !guard.swap(true, Ordering::Relaxed)
}
static STATE: OnceLock<State> = OnceLock::new();
static INVALID_WARNED: AtomicBool = AtomicBool::new(false);
pub(crate) fn state() -> &'static State {
    STATE.get_or_init(|| {
        let value = state_from(std::env::var(ENV_KEY));
        if matches!(&value, State::Invalid) {
            warn_invalid(&INVALID_WARNED);
        }
        value
    })
}

pub(crate) fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut normalized = [0u8; 64];
    if key.len() > normalized.len() {
        let mut hash = sha1_smol::Sha1::new();
        hash.update(key);
        normalized[..20].copy_from_slice(&hash.digest().bytes());
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36; 64];
    let mut outer_pad = [0x5c; 64];
    for index in 0..64 {
        inner_pad[index] ^= normalized[index];
        outer_pad[index] ^= normalized[index];
    }
    let mut inner = sha1_smol::Sha1::new();
    inner.update(&inner_pad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest = inner.digest().bytes();
    let mut outer = sha1_smol::Sha1::new();
    outer.update(&outer_pad);
    outer.update(&inner_digest);
    outer.digest().bytes()
}
fn tag(key: &Key, parts: &[&[u8]]) -> u64 {
    u64::from_be_bytes(
        hmac_sha1(&key.0, parts)[..8]
            .try_into()
            .expect("fixed tag length"),
    )
}
pub(crate) fn peer_tag(key: &Key, target: &[u8; 20], address: SocketAddrV4) -> u64 {
    let ip = address.ip().octets();
    let port = address.port().to_be_bytes();
    tag(key, &[b"shaar/dht/peer/v1\0", target, &ip, &port])
}
pub(crate) fn target_tag(key: &Key, target: &[u8; 20]) -> u64 {
    tag(key, &[b"shaar/dht/target/v1\0", target])
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Outcome {
    Answered,
    Expired,
    Dropped,
    Open,
}
impl Outcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Answered => "answered",
            Self::Expired => "expired",
            Self::Dropped => "dropped",
            Self::Open => "open",
        }
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Class {
    NoValue,
    SequenceOnly,
    ReadOnly,
    ProtocolError,
    MutableAccepted,
    MutableRejected,
    Other,
    None,
}
impl Class {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::NoValue => "no-value",
            Self::SequenceOnly => "sequence-only",
            Self::ReadOnly => "read-only",
            Self::ProtocolError => "protocol-error",
            Self::MutableAccepted => "mutable-accepted",
            Self::MutableRejected => "mutable-rejected",
            Self::Other => "other",
            Self::None => "none",
        }
    }
}
/// The transitions of the keyed `Overlap reseed` trace: one decision of the explicit
/// re-seed walk. `Skipped` carries the closed reason that ended the walk's re-seed path.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum ReseedDecision {
    Parked,
    Released,
    Offered,
    Deferred,
    Scheduled,
    Skipped(&'static str),
}
impl fmt::Display for ReseedDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parked => f.write_str("parked"),
            Self::Released => f.write_str("released"),
            Self::Offered => f.write_str("offered"),
            Self::Deferred => f.write_str("deferred"),
            Self::Scheduled => f.write_str("scheduled"),
            Self::Skipped(reason) => write!(f, "skipped:{reason}"),
        }
    }
}
/// Why a re-seed transition happened; `none` for ordinary events.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum ReseedReason {
    None,
    TableReady,
    OtherWorkDrained,
    Cutoff,
    PutJoin,
    IneligibleAtCreation,
    NoMatchedResponse,
    ProtocolError,
    StoredItem,
    RoundCap,
    Deadline,
    Cancellation,
    AlreadyUsed,
    NoNewAddress,
    NoSurvivingCandidate,
}
impl ReseedReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::TableReady => "table-ready",
            Self::OtherWorkDrained => "other-work-drained",
            Self::Cutoff => "cutoff",
            Self::PutJoin => "put-join",
            Self::IneligibleAtCreation => "ineligible-at-creation",
            Self::NoMatchedResponse => "no-matched-response",
            Self::ProtocolError => "protocol-error",
            Self::StoredItem => "stored-item",
            Self::RoundCap => "round-cap",
            Self::Deadline => "deadline",
            Self::Cancellation => "cancellation",
            Self::AlreadyUsed => "already-used",
            Self::NoNewAddress => "no-new-address",
            Self::NoSurvivingCandidate => "no-surviving-candidate",
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Status {
    Done,
    Failed,
    Cancelled,
}
impl Status {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

static CLOCK: OnceLock<(SystemTime, Instant)> = OnceLock::new();
pub(crate) fn now_ms() -> u64 {
    let (wall, monotonic) = CLOCK.get_or_init(|| (SystemTime::now(), Instant::now()));
    let base = wall
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let elapsed = monotonic.elapsed().as_millis();
    let max = u128::from(u64::MAX);
    u64::try_from(base.saturating_add(elapsed).min(max)).unwrap_or(u64::MAX)
}

const WALK_EVENTS: usize = 96; // At most 192 walk detail lines, 8 re-seed lines, one receipt.
/// Buffered `Overlap reseed` decision records per walk; further ones count as suppressed.
const RESEED_EVENTS: usize = 8;
const PUB_ACKS: usize = 16; // At most 16 ACK detail lines plus one receipt.
const BATCHES: u32 = 16; // At most 16 walk and 16 publication batches per process.
#[derive(Clone, Copy)]
struct Departure {
    sent: u32,
    peer_tag: u64,
    at_ms: u64,
    terminal: bool,
    /// The admission round of the batch the request belonged to, counted from 0.
    round: u8,
}
/// One buffered walk detail event, sequenced among all recorded events so the finish
/// can interleave the separate bounded decision buffer with it (finding 7).
#[derive(Clone, Copy)]
struct WalkEvent {
    seq: u64,
    kind: WalkEventKind,
}
#[derive(Clone, Copy)]
enum WalkEventKind {
    Sent(usize),
    Reply {
        index: usize,
        outcome: Outcome,
        class: Class,
        at_ms: u64,
        terminal: bool,
    },
}

/// One buffered re-seed decision; `at_ms` was captured at the transition itself.
struct ReseedEvent {
    /// The sequence number that interleaves the decision with the walk's details.
    seq: u64,
    at_ms: u64,
    round: u8,
    decision: ReseedDecision,
    initial_shortlist: u16,
    table_size: u16,
    reason: ReseedReason,
}
pub(crate) struct WalkLog {
    op: u64,
    walk: u64,
    target_tag: u64,
    departures: Vec<Departure>,
    order: Vec<WalkEvent>,
    reseed: Vec<ReseedEvent>,
    suppressed: u32,
    /// Sequence numbers of the recorded events, in arrival order.
    next_seq: u64,
    /// The operation-wide round of the first departure: rounds print relative to it.
    round_base: Option<u8>,
}
impl WalkLog {
    pub(crate) fn new(op: u64, walk: u64, target_tag: u64) -> Self {
        Self {
            op,
            walk,
            target_tag,
            departures: Vec::with_capacity(WALK_EVENTS),
            order: Vec::with_capacity(WALK_EVENTS * 2),
            reseed: Vec::with_capacity(RESEED_EVENTS),
            suppressed: 0,
            next_seq: 0,
            round_base: None,
        }
    }
    pub(crate) fn sent(&mut self, sent: u32, peer_tag: u64, at_ms: u64, round: u8) {
        if self.departures.iter().any(|entry| entry.sent == sent)
            || self.departures.len() == WALK_EVENTS
        {
            self.suppressed = self.suppressed.saturating_add(1);
            return;
        }
        let index = self.departures.len();
        // A walk recreated on a retained operation starts again at round 0.
        let round = round.saturating_sub(*self.round_base.get_or_insert(round));
        self.departures.push(Departure {
            sent,
            peer_tag,
            at_ms,
            terminal: false,
            round,
        });
        let seq = self.next_seq;
        self.next_seq += 1;
        self.order.push(WalkEvent {
            seq,
            kind: WalkEventKind::Sent(index),
        });
    }
    pub(crate) fn reply(&mut self, sent: u32, outcome: Outcome, class: Class, at_ms: u64) {
        let found = self.departures.iter().position(|entry| entry.sent == sent);
        match found {
            Some(index) if !self.departures[index].terminal => {
                self.departures[index].terminal = true;
                let seq = self.next_seq;
                self.next_seq += 1;
                self.order.push(WalkEvent {
                    seq,
                    kind: WalkEventKind::Reply {
                        index,
                        outcome,
                        class,
                        at_ms,
                        terminal: true,
                    },
                });
            }
            _ => self.suppressed = self.suppressed.saturating_add(1),
        }
    }
    /// Sets the content class of the reply that answered departure `sent`.
    pub(crate) fn classify(&mut self, sent: u32, new_class: Class) {
        let Some(found) = self.departures.iter().position(|entry| entry.sent == sent) else {
            return;
        };
        for event in &mut self.order {
            if let WalkEventKind::Reply {
                index,
                class,
                terminal: true,
                ..
            } = &mut event.kind
                && *index == found
            {
                *class = new_class;
            }
        }
    }
    /// Buffers one re-seed decision in its own bounded buffer, sequenced among the
    /// walk's other events so the finish interleaves it exactly where it happened
    /// (finding 7). The decision cap `RESEED_EVENTS` is enforced independently of the
    /// walk-detail bound: even a walk whose departure and reply slots are exhausted
    /// keeps its first eight decisions, and a ninth only counts as suppressed.
    pub(crate) fn reseed(
        &mut self,
        at_ms: u64,
        round: u8,
        decision: ReseedDecision,
        initial_shortlist: u16,
        table_size: u16,
        reason: ReseedReason,
    ) {
        if self.reseed.len() >= RESEED_EVENTS {
            self.suppressed = self.suppressed.saturating_add(1);
            return;
        }
        let round = round.saturating_sub(*self.round_base.get_or_insert(round));
        let seq = self.next_seq;
        self.next_seq += 1;
        self.reseed.push(ReseedEvent {
            seq,
            at_ms,
            round,
            decision,
            initial_shortlist,
            table_size,
            reason,
        });
    }
    /// Counts events dropped by the caller's own bounds.
    pub(crate) fn suppress(&mut self, amount: u32) {
        self.suppressed = self.suppressed.saturating_add(amount);
    }
    pub(crate) fn finish(self, begin_ms: u64, status: Status, items: usize, completed: bool) {
        self.finish_using(begin_ms, status, items, completed, state(), &COUNTERS);
    }
    fn finish_using(
        mut self,
        begin_ms: u64,
        status: Status,
        items: usize,
        completed: bool,
        mode: &State,
        counters: &ProcessCounters,
    ) {
        if !matches!(mode, State::On(_)) {
            return;
        }
        if !reserve_batch(&counters.walks, &counters.suppressed, self.suppressed) {
            return;
        }
        let mut replies = 0u32;
        for (index, departure) in self.departures.iter().enumerate() {
            if !departure.terminal {
                self.order.push(WalkEvent {
                    seq: self.next_seq,
                    kind: WalkEventKind::Reply {
                        index,
                        outcome: Outcome::Open,
                        class: Class::None,
                        at_ms: now_ms(),
                        terminal: false,
                    },
                });
                self.next_seq += 1;
            }
        }
        // Two bounded streams, merged by sequence number: the walk details and the
        // decisions interleave exactly as they were recorded (finding 7).
        let mut reseed_index = 0usize;
        for event in &self.order {
            while reseed_index < self.reseed.len()
                && self.reseed[reseed_index].seq < event.seq
            {
                let decision = &self.reseed[reseed_index];
                tracing::debug!(
                    at_ms = decision.at_ms,
                    op = self.op,
                    walk = self.walk,
                    target_tag = self.target_tag,
                    round = u64::from(decision.round),
                    decision = %decision.decision,
                    initial_shortlist = u64::from(decision.initial_shortlist),
                    table_size = u64::from(decision.table_size),
                    reason = decision.reason.as_str(),
                    "Overlap reseed"
                );
                reseed_index += 1;
            }
            match event.kind {
                WalkEventKind::Sent(index) => {
                    let departure = self.departures[index];
                    tracing::debug!(
                        at_ms = departure.at_ms,
                        op = self.op,
                        walk = self.walk,
                        round = u64::from(departure.round),
                        sent = departure.sent,
                        target_tag = self.target_tag,
                        peer_tag = departure.peer_tag,
                        "Overlap get-sent"
                    );
                }
                WalkEventKind::Reply {
                    index,
                    outcome,
                    class,
                    at_ms,
                    terminal,
                } => {
                    let departure = self.departures[index];
                    if terminal {
                        replies = replies.saturating_add(1);
                    }
                    tracing::debug!(
                        at_ms,
                        op = self.op,
                        walk = self.walk,
                        sent = departure.sent,
                        target_tag = self.target_tag,
                        peer_tag = departure.peer_tag,
                        outcome = outcome.as_str(),
                        class = class.as_str(),
                        "Overlap get-reply"
                    );
                }
            }
        }
        for decision in &self.reseed[reseed_index..] {
            tracing::debug!(
                at_ms = decision.at_ms,
                op = self.op,
                walk = self.walk,
                target_tag = self.target_tag,
                round = u64::from(decision.round),
                decision = %decision.decision,
                initial_shortlist = u64::from(decision.initial_shortlist),
                table_size = u64::from(decision.table_size),
                reason = decision.reason.as_str(),
                "Overlap reseed"
            );
        }
        tracing::debug!(
            at_ms = now_ms(),
            begin_ms,
            op = self.op,
            walk = self.walk,
            target_tag = self.target_tag,
            status = status.as_str(),
            items = usize_as_u64(items),
            completed,
            sends = usize_as_u64(self.departures.len()),
            replies = u64::from(replies),
            suppressed = u32_as_u64(self.suppressed),
            "Overlap walk-end"
        );
        add(&counters.suppressed, self.suppressed);
    }
}

pub(crate) struct PubLog {
    op: u64,
    publication: u64,
    target_tag: u64,
    acks: Vec<(u64, u64)>,
    suppressed: u32,
}
impl PubLog {
    pub(crate) fn new(op: u64, publication: u64, target_tag: u64) -> Self {
        Self {
            op,
            publication,
            target_tag,
            acks: Vec::with_capacity(PUB_ACKS),
            suppressed: 0,
        }
    }
    pub(crate) fn ack(&mut self, peer_tag: u64, at_ms: u64) {
        if self.acks.len() == PUB_ACKS {
            self.suppressed = self.suppressed.saturating_add(1);
        } else {
            self.acks.push((peer_tag, at_ms));
        }
    }
    pub(crate) fn finish(self, status: Status) {
        self.finish_using(status, state(), &COUNTERS);
    }
    fn finish_using(self, status: Status, mode: &State, counters: &ProcessCounters) {
        if !matches!(mode, State::On(_)) {
            return;
        }
        if !reserve_batch(&counters.pubs, &counters.suppressed, self.suppressed) {
            return;
        }
        for (peer_tag, at_ms) in &self.acks {
            tracing::debug!(
                at_ms = *at_ms,
                op = self.op,
                publication = self.publication,
                target_tag = self.target_tag,
                peer_tag = *peer_tag,
                "Overlap put-ack"
            );
        }
        tracing::debug!(
            at_ms = now_ms(),
            op = self.op,
            publication = self.publication,
            target_tag = self.target_tag,
            status = status.as_str(),
            acks = usize_as_u64(self.acks.len()),
            suppressed = u32_as_u64(self.suppressed),
            "Overlap pub-end"
        );
        add(&counters.suppressed, self.suppressed);
    }
}

#[derive(Default)]
pub(crate) struct ProcessCounters {
    walks: AtomicU32,
    pubs: AtomicU32,
    suppressed: AtomicU32,
}
static COUNTERS: ProcessCounters = ProcessCounters {
    walks: AtomicU32::new(0),
    pubs: AtomicU32::new(0),
    suppressed: AtomicU32::new(0),
};
fn usize_as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}
fn u32_as_u64(value: u32) -> u64 {
    u64::from(value)
}
fn add(counter: &AtomicU32, amount: u32) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(amount))
    });
}
fn reserve(counter: &AtomicU32) -> bool {
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            (value < BATCHES).then_some(value + 1)
        })
        .is_ok()
}
fn reserve_batch(counter: &AtomicU32, suppressed: &AtomicU32, local_suppressed: u32) -> bool {
    if reserve(counter) {
        true
    } else {
        add(suppressed, local_suppressed.saturating_add(1));
        false
    }
}
pub(crate) fn emit_footer() {
    emit_footer_using(state(), &COUNTERS);
}

/// Counts one keyed re-seed decision that arrived with no WalkTracker to buffer it in
/// the process suppression counters (finding 9).
pub(crate) fn note_reseed_suppressed() {
    add(&COUNTERS.suppressed, 1);
}

/// Test-only: the process suppression counter, for asserting trackerless decisions.
#[cfg(test)]
pub(crate) fn suppressed_for_test() -> u32 {
    COUNTERS.suppressed.load(Ordering::Relaxed)
}
fn emit_footer_using(mode: &State, counters: &ProcessCounters) {
    if matches!(mode, State::On(_)) {
        tracing::debug!(
            walks = u64::from(counters.walks.load(Ordering::Relaxed)),
            pubs = u64::from(counters.pubs.load(Ordering::Relaxed)),
            suppressed = u64::from(counters.suppressed.load(Ordering::Relaxed)),
            "Overlap end"
        );
    }
}

#[path = "overlap_hooks.rs"]
mod hooks;
pub(crate) use hooks::{
    WalkTracker, overlap_enabled, overlap_put_ack, overlap_put_begin, overlap_put_end,
};

#[cfg(test)]
#[path = "overlap_tests.rs"]
mod tests;
