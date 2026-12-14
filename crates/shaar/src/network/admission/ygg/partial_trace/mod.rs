// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
//! Failure-only observation of the second connection of the partial-proxy case.
//!
//! Each end gets its own path-event subscription before the second path is
//! validated, and each connection is sampled at the four checkpoints. Event
//! history is a bounded first+last ring and the server-report channel is bounded
//! too: a full channel drops a report and counts it. This module only reads: no
//! stream is accepted, opened, reset or consumed. The one block is rendered by the
//! existing `FailureTimeline` panic-only `Drop`.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use futures::StreamExt;
use iroh::endpoint::{Connection, PathEvent, PathId};
use iroh_base::TransportAddr;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::standby_tests::block::{GateHandle, GateSnapshot};

#[cfg(test)]
mod tests;

/// Event records kept of a bounded history: the first and the last this many.
const RING: usize = 4;
/// Bound of every other retained list of this trace.
const BOUND: usize = 8;
/// Bound of the per-path latest-event table.
const PATHS: usize = 16;
/// Longest `Debug` form retained of an unclassified path event.
const DETAIL: usize = 96;
/// Event kind shown for a path without a retained event.
const UNSEEN: &str = "-";
/// Capacity of the bounded server-report channel; a full channel drops the report
/// and counts it, so the accept loop is never stalled.
const REPORTS: usize = 32;

/// The four checkpoints of the second connection, in the order they are taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Validated,
    BeforeBlock,
    AfterBlock,
    Failure,
}

impl Phase {
    fn label(self) -> &'static str {
        match self {
            Self::Validated => "direct-path-validated",
            Self::BeforeBlock => "before-proxy-block",
            Self::AfterBlock => "after-proxy-block",
            Self::Failure => "failure",
        }
    }
}

fn elapsed_ms(start: Instant, at: Instant) -> f64 {
    at.saturating_duration_since(start).as_secs_f64() * 1000.0
}

/// One retained path event, relative to the test start.
#[derive(Clone, Debug, PartialEq, Eq)]
struct EventRecord {
    at_ms: u64,
    event: &'static str,
    path: Option<String>,
    remote: Option<String>,
    detail: String,
}

/// Bounded history that keeps the first and the last [`RING`] records.
#[derive(Default)]
struct EventRing {
    first: Vec<EventRecord>,
    last: VecDeque<EventRecord>,
    total: usize,
    omitted: usize,
}

impl EventRing {
    fn push(&mut self, record: EventRecord) {
        self.total += 1;
        if self.first.len() < RING {
            self.first.push(record);
            return;
        }
        if self.last.len() == RING {
            self.last.pop_front();
            self.omitted += 1;
        }
        self.last.push_back(record);
    }

    fn render(&self) -> String {
        let mut out = String::from("{\"first\":");
        render_records(&self.first, &mut out);
        out.push_str(",\"last\":");
        render_records(self.last.iter(), &mut out);
        let _ = write!(
            out,
            ",\"total\":{},\"omitted\":{}}}",
            self.total, self.omitted
        );
        out
    }
}

fn render_records<'a>(records: impl IntoIterator<Item = &'a EventRecord>, out: &mut String) {
    let rendered: Vec<String> = records.into_iter().map(render_record).collect();
    let _ = write!(out, "[{}]", rendered.join(","));
}

fn render_record(record: &EventRecord) -> String {
    format!(
        "{{\"at_ms\":{},\"event\":{:?},\"path\":{},\"remote\":{},\"detail\":{:?}}}",
        record.at_ms,
        record.event,
        quoted(record.path.as_deref()),
        quoted(record.remote.as_deref()),
        record.detail
    )
}

fn quoted(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| format!("{value:?}"))
}

/// Classifies one event into the fields the ring renders.
fn classify(event: &PathEvent) -> (&'static str, Option<String>, Option<String>, String) {
    match event {
        PathEvent::Opened {
            id, remote_addr, ..
        } => event_pair("opened", id, remote_addr),
        PathEvent::Selected {
            id, remote_addr, ..
        } => event_pair("selected", id, remote_addr),
        PathEvent::Closed {
            id,
            remote_addr,
            last_stats,
            ..
        } => (
            "closed",
            Some(format!("{id:?}")),
            Some(format!("{remote_addr:?}")),
            format!(
                "stream_tx={} stream_rx={} ack_tx={} ack_rx={}",
                last_stats.frame_tx.stream,
                last_stats.frame_rx.stream,
                last_stats.frame_tx.acks,
                last_stats.frame_rx.acks
            ),
        ),
        PathEvent::Lagged { missed, .. } => ("lagged", None, None, format!("missed={missed}")),
        other => (
            "other",
            None,
            None,
            format!("{other:?}").chars().take(DETAIL).collect(),
        ),
    }
}

fn event_pair(
    kind: &'static str,
    id: &PathId,
    remote: &TransportAddr,
) -> (&'static str, Option<String>, Option<String>, String) {
    (
        kind,
        Some(format!("{id:?}")),
        Some(format!("{remote:?}")),
        String::new(),
    )
}

/// Write side of one end: the event ring and the latest event per path.
struct Sink {
    start: Instant,
    events: Mutex<EventRing>,
    last_events: Mutex<Vec<(String, &'static str)>>,
}

impl Sink {
    fn new(start: Instant) -> Self {
        Self {
            start,
            events: Mutex::new(EventRing::default()),
            last_events: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, event: PathEvent) {
        let (kind, path, remote, detail) = classify(&event);
        if let Some(id) = path.as_ref() {
            self.note_event(id, kind);
        }
        let at_ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(EventRecord {
                at_ms,
                event: kind,
                path,
                remote,
                detail,
            });
    }

    fn note_event(&self, id: &str, kind: &'static str) {
        let mut last = self
            .last_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = last.iter_mut().find(|(seen, _)| seen.as_str() == id) {
            entry.1 = kind;
            return;
        }
        if last.len() < PATHS {
            last.push((id.to_owned(), kind));
        }
    }

    fn render(&self) -> String {
        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        events.render()
    }
}

/// One path at one checkpoint; `status_event` is its latest retained path event,
/// never the transport path status, so `path_status` renders as `null`.
struct PathRow {
    id: String,
    remote: String,
    selected: bool,
    status_event: &'static str,
    rtt_ms: f64,
    ping_tx: u64,
    ping_rx: u64,
    stream_tx: u64,
    stream_rx: u64,
    ack_tx: u64,
    ack_rx: u64,
}

impl PathRow {
    /// One row object: it closes exactly the brace it opened.
    fn render(&self, out: &mut String) {
        let (id, remote, selected) = (&self.id, &self.remote, self.selected);
        let _ = write!(
            out,
            "{{\"id\":{id:?},\"remote\":{remote:?},\"selected\":{selected},"
        );
        let _ = write!(
            out,
            "\"path_status\":null,\"status_event\":{:?},",
            self.status_event
        );
        let _ = write!(out, "\"rtt_ms\":{:.3},", self.rtt_ms);
        let _ = write!(
            out,
            "\"ping_tx\":{},\"ping_rx\":{},",
            self.ping_tx, self.ping_rx
        );
        let _ = write!(
            out,
            "\"stream_tx\":{},\"stream_rx\":{},",
            self.stream_tx, self.stream_rx
        );
        let _ = write!(
            out,
            "\"ack_tx\":{},\"ack_rx\":{}}}",
            self.ack_tx, self.ack_rx
        );
    }
}

/// One end: its independent subscription, read-only connection handle and rows.
pub(super) struct Side {
    connection: Connection,
    sink: Arc<Sink>,
    observer: JoinHandle<()>,
    subscribed_ms: f64,
}

/// Subscribes to `connection` and starts its bounded first+last event ring.
pub(super) fn side(connection: &Connection, start: Instant) -> Side {
    let sink = Arc::new(Sink::new(start));
    let events = Arc::clone(&sink);
    let mut stream = connection.path_events();
    let observer = tokio::spawn(async move {
        while let Some(event) = stream.next().await {
            events.record(event);
        }
    });
    Side {
        connection: connection.clone(),
        sink,
        observer,
        subscribed_ms: elapsed_ms(start, Instant::now()),
    }
}

impl Side {
    /// Reads the current paths; it never accepts, opens or resets a stream.
    fn sample(&mut self) -> Vec<PathRow> {
        let sink = Arc::clone(&self.sink);
        let last = sink
            .last_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.connection
            .paths()
            .iter()
            .map(|path| {
                let id = format!("{:?}", path.id());
                let stats = path.stats();
                PathRow {
                    remote: format!("{:?}", path.remote_addr()),
                    selected: path.is_selected(),
                    status_event: last
                        .iter()
                        .rev()
                        .find(|(seen, _)| seen.as_str() == id.as_str())
                        .map_or(UNSEEN, |entry| entry.1),
                    rtt_ms: path.rtt().as_secs_f64() * 1000.0,
                    ping_tx: stats.frame_tx.ping,
                    ping_rx: stats.frame_rx.ping,
                    stream_tx: stats.frame_tx.stream,
                    stream_rx: stats.frame_rx.stream,
                    ack_tx: stats.frame_tx.acks,
                    ack_rx: stats.frame_rx.acks,
                    id,
                }
            })
            .collect()
    }
}

impl Drop for Side {
    fn drop(&mut self) {
        self.observer.abort();
    }
}

/// Both ends and the relay counters taken at one label.
struct Checkpoint {
    phase: Phase,
    at_ms: f64,
    gate: Option<GateSnapshot>,
    client: Vec<PathRow>,
    server: Vec<PathRow>,
}

impl Checkpoint {
    fn render(&self, out: &mut String) {
        let _ = write!(
            out,
            "{{\"phase\":{:?},\"at_ms\":{:.3},\"gate\":",
            self.phase.label(),
            self.at_ms
        );
        render_gate(&self.gate, out);
        out.push_str(",\"client_paths\":[");
        render_rows(&self.client, out);
        out.push_str("],\"server_paths\":[");
        render_rows(&self.server, out);
        out.push_str("]}");
    }
}

fn render_rows(rows: &[PathRow], out: &mut String) {
    for (index, row) in rows.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        row.render(out);
    }
}

fn render_gate(gate: &Option<GateSnapshot>, out: &mut String) {
    let Some(gate) = gate else {
        out.push_str("null");
        return;
    };
    let _ = write!(
        out,
        "{{\"c2s\":{{\"passed\":{},\"dropped\":{}}},\"s2c\":{{\"passed\":{},\"dropped\":{}}},",
        gate.client_passed, gate.client_dropped, gate.server_passed, gate.server_dropped
    );
    let _ = write!(
        out,
        "\"relay_finished\":{},\"errors\":{},\"first_error\":",
        gate.finished, gate.errors
    );
    match &gate.error {
        Some(error) => {
            let _ = write!(
                out,
                "{{\"direction\":{:?},\"os_code\":{:?},\"local\":{:?}}}",
                error.direction, error.os_code, error.local
            );
        }
        None => out.push_str("null"),
    }
    out.push('}');
}

/// One TCP or forward leg result and the instant it returned.
pub(super) struct Leg {
    pub(super) at: Instant,
    pub(super) result: String,
}

impl Leg {
    fn render(&self, start: Instant, out: &mut String) {
        let at = elapsed_ms(start, self.at);
        let _ = write!(out, "{{\"at_ms\":{at:.3},\"result\":{:?}}}", self.result);
    }
}

/// Separately timestamped forward, TCP write, TCP shutdown and TCP read results.
pub(super) struct LegTrace {
    pub(super) forward: Leg,
    pub(super) write: Leg,
    pub(super) shutdown: Leg,
    pub(super) read: Leg,
}

fn render_legs(legs: &Option<LegTrace>, start: Instant, out: &mut String) {
    let Some(legs) = legs else {
        out.push_str("null");
        return;
    };
    out.push_str("{\"forward\":");
    legs.forward.render(start, out);
    out.push_str(",\"write\":");
    legs.write.render(start, out);
    out.push_str(",\"shutdown\":");
    legs.shutdown.render(start, out);
    out.push_str(",\"read\":");
    legs.read.render(start, out);
    out.push('}');
}

struct Sockets {
    client: SocketAddr,
    proxy: SocketAddr,
    server: SocketAddr,
}

/// Bounded accept receipts of the echo target with ordinals and the monotonic total.
pub(super) struct AcceptLog {
    /// Monotonic total accepts; this trace only reads it, never increments it.
    total: Arc<AtomicUsize>,
    /// Ordinal and instant of the first bounded accepts.
    receipts: Arc<Mutex<Vec<(usize, Instant)>>>,
}

impl AcceptLog {
    /// Read-only pair of handles: the total counter and the bounded receipts.
    pub(super) fn new(
        total: Arc<AtomicUsize>,
        receipts: Arc<Mutex<Vec<(usize, Instant)>>>,
    ) -> Self {
        Self { total, receipts }
    }
}

/// What the server task reports; it never touches the serve stream loop.
pub(super) enum ServerEvent {
    Admitted(Side),
    Denied(String),
}

/// The server task's end of the trace: report channel and test-start clock.
#[derive(Clone)]
pub(super) struct TraceLink {
    pub(super) events: mpsc::Sender<ServerEvent>,
    pub(super) start: Instant,
    pub(super) dropped: Arc<AtomicUsize>,
}

impl TraceLink {
    /// Non-blocking report into the bounded channel; a full or closed channel drops
    /// the report and counts it, so diagnostic reporting never stalls the accept loop.
    pub(super) fn report(&self, event: ServerEvent) {
        if self.events.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Awaits the server's two admission receipts; a closed channel is reported, not asserted.
pub(super) async fn await_second_admission(admitted: &mut mpsc::Receiver<Instant>) -> bool {
    for _ in 0..2 {
        if admitted.recv().await.is_none() {
            return false;
        }
    }
    true
}

/// Every failure-only observation of one test, rendered once by the caller.
pub(super) struct PartialTrace {
    start: Instant,
    sockets: Option<Sockets>,
    client: Option<Side>,
    server: Option<Side>,
    gate: Option<GateHandle>,
    target: Option<AcceptLog>,
    causes: Vec<String>,
    checkpoints: Vec<Checkpoint>,
    legs: Option<LegTrace>,
    admitted: usize,
    synced: Option<bool>,
    report_drops: Arc<AtomicUsize>,
    sent: mpsc::Sender<ServerEvent>,
    arrived: mpsc::Receiver<ServerEvent>,
}

impl PartialTrace {
    pub(super) fn new(start: Instant) -> Self {
        let (sent, arrived) = mpsc::channel(REPORTS);
        Self {
            start,
            sockets: None,
            client: None,
            server: None,
            gate: None,
            target: None,
            causes: Vec::new(),
            checkpoints: Vec::new(),
            legs: None,
            admitted: 0,
            synced: None,
            report_drops: Arc::new(AtomicUsize::new(0)),
            sent,
            arrived,
        }
    }

    /// The server task's end: the report channel and the shared test-start clock.
    pub(super) fn server_link(&self) -> TraceLink {
        TraceLink {
            events: self.sent.clone(),
            start: self.start,
            dropped: Arc::clone(&self.report_drops),
        }
    }

    /// Subscribes to the second (direct) client connection before validation.
    pub(super) fn observe_client(&mut self, connection: &Connection) {
        self.client = Some(side(connection, self.start));
    }

    pub(super) fn attach_gate(&mut self, gate: GateHandle) {
        self.gate = Some(gate);
    }

    pub(super) fn attach_sockets(
        &mut self,
        client: SocketAddr,
        proxy: SocketAddr,
        server: SocketAddr,
    ) {
        self.sockets = Some(Sockets {
            client,
            proxy,
            server,
        });
    }

    pub(super) fn attach_target(&mut self, log: AcceptLog) {
        self.target = Some(log);
    }

    /// Records whether the server's second admission receipt preceded validation.
    pub(super) fn note_admission_sync(&mut self, received: bool) {
        self.synced = Some(received);
    }

    /// Takes one checkpoint of both ends and of the relay counters; reads only.
    pub(super) fn checkpoint(&mut self, phase: Phase) {
        self.drain();
        let client = self.client.as_mut().map(Side::sample).unwrap_or_default();
        let server = self.server.as_mut().map(Side::sample).unwrap_or_default();
        self.checkpoints.push(Checkpoint {
            phase,
            at_ms: elapsed_ms(self.start, Instant::now()),
            gate: self.gate.as_ref().map(GateHandle::snapshot),
            client,
            server,
        });
    }

    /// Keeps the separately timestamped TCP and forward leg results.
    pub(super) fn forward_legs(&mut self, legs: LegTrace) {
        self.legs = Some(legs);
    }

    /// Appends the failure checkpoint unless the failed forward took it, and renders
    /// the block; a panic-site checkpoint keeps the rows unwinding would drop.
    pub(super) fn finish(&mut self) -> String {
        if self.checkpoints.last().map(|checkpoint| checkpoint.phase) != Some(Phase::Failure) {
            self.checkpoint(Phase::Failure);
        }
        self.render()
    }

    fn drain(&mut self) {
        while let Ok(event) = self.arrived.try_recv() {
            match event {
                ServerEvent::Admitted(end) => {
                    self.admitted += 1;
                    self.cause(format!("admission#{}", self.admitted));
                    self.server = Some(end);
                }
                ServerEvent::Denied(cause) => self.cause(format!("denied {cause}")),
            }
        }
    }

    fn cause(&mut self, cause: String) {
        if self.causes.len() < BOUND {
            let at = elapsed_ms(self.start, Instant::now());
            self.causes.push(format!("{at:.1}ms {cause}"));
        }
    }

    fn render(&self) -> String {
        let mut out = String::with_capacity(4096);
        out.push_str("{\"sockets\":");
        match &self.sockets {
            Some(sockets) => {
                let _ = write!(
                    out,
                    "{{\"client\":{:?},\"proxy\":{:?},\"server\":{:?}}}",
                    sockets.client, sockets.proxy, sockets.server
                );
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"subscribed_ms\":{\"client\":");
        render_ms(self.client.as_ref().map(|end| end.subscribed_ms), &mut out);
        out.push_str(",\"server\":");
        render_ms(self.server.as_ref().map(|end| end.subscribed_ms), &mut out);
        out.push_str("},\"admission_sync\":");
        let synced = self
            .synced
            .map_or_else(|| "null".to_owned(), |value| value.to_string());
        out.push_str(&synced);
        out.push_str(",\"checkpoints\":[");
        for (index, checkpoint) in self.checkpoints.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            checkpoint.render(&mut out);
        }
        out.push_str("],\"client_events\":");
        render_events(self.client.as_ref(), &mut out);
        out.push_str(",\"server_events\":");
        render_events(self.server.as_ref(), &mut out);
        out.push_str(",\"server_causes\":[");
        render_strings(&self.causes, &mut out);
        out.push_str("],\"server_report_drops\":");
        out.push_str(&self.report_drops.load(Ordering::Relaxed).to_string());
        out.push_str(",\"target_accepts\":[");
        render_accepts(&self.target, self.start, &mut out);
        out.push_str(",\"accept_bi\":\"unavailable: serve_loop owns accept_bi\",\"legs\":");
        render_legs(&self.legs, self.start, &mut out);
        out.push('}');
        out
    }
}

fn render_ms(value: Option<f64>, out: &mut String) {
    match value {
        Some(ms) => out.push_str(&format!("{ms:.3}")),
        None => out.push_str("null"),
    }
}

fn render_events(end: Option<&Side>, out: &mut String) {
    match end {
        Some(end) => out.push_str(&end.sink.render()),
        None => out.push_str("null"),
    }
}

fn render_strings(values: &[String], out: &mut String) {
    let quoted: Vec<String> = values.iter().map(|value| format!("{value:?}")).collect();
    out.push_str(&quoted.join(","));
}

/// Renders the bounded accept receipts, then the monotonic total at failure time,
/// which stays truthful when receipts are capped; every path closes the array.
fn render_accepts(log: &Option<AcceptLog>, start: Instant, out: &mut String) {
    let Some(log) = log else {
        out.push_str("],\"target_accept_total\":null");
        return;
    };
    let total = log.total.load(Ordering::Relaxed);
    let receipts = log.receipts.lock().unwrap_or_else(PoisonError::into_inner);
    let rendered: Vec<String> = receipts
        .iter()
        .map(|(ordinal, at)| {
            let at = elapsed_ms(start, *at);
            format!("{{\"ordinal\":{ordinal},\"at_ms\":{at:.3}}}")
        })
        .collect();
    out.push_str(&rendered.join(","));
    let _ = write!(out, "],\"target_accept_total\":{total}");
}
