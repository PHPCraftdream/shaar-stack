// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use futures::StreamExt;
use iroh::endpoint::{Connection, NativePacketGate, PathEvent, PathEventStream, PathId, PathStats};
use iroh_base::TransportAddr;
use tokio::sync::oneshot;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::sleep;

use crate::network::Session;

const TEST: &str = "native_loss_is_observed_while_the_same_signaling_connection_stays_alive";
const CAPACITY: usize = 32;
const HEARTBEAT: Duration = Duration::from_millis(50);
const HEARTBEAT_SAMPLES: usize = 32;

pub(super) struct Trace {
    shared: Arc<Mutex<Record>>,
}

impl Trace {
    pub(super) fn capture() -> Self {
        Self {
            shared: Arc::new(Mutex::new(Record::new(TEST, CAPACITY, Instant::now()))),
        }
    }

    pub(super) fn recorder(
        &self,
        client: &Session,
        server: &Session,
        gate: Arc<NativePacketGate>,
    ) -> Recorder {
        let context = Context {
            shared: Arc::clone(&self.shared),
            client: client.connection.clone(),
            server: server.connection.clone(),
            gate,
        };
        let mut tasks = JoinSet::new();
        tasks.spawn(observe_paths(
            "client",
            context.clone(),
            context.client.path_events(),
        ));
        tasks.spawn(observe_paths(
            "server",
            context.clone(),
            context.server.path_events(),
        ));
        let client_receipt = close_receipt(&context.client);
        let server_receipt = close_receipt(&context.server);
        tasks.spawn(observe_close("client", context.clone(), client_receipt));
        tasks.spawn(observe_close("server", context.clone(), server_receipt));
        Recorder { context, tasks }
    }

    pub(super) fn print_outer(&self) {
        self.print_once();
    }

    fn print_once(&self) {
        let mut record = lock(&self.shared);
        if record.printed {
            return;
        }
        record.printed = true;
        let gap = record
            .heartbeat
            .unfinished_gap(Instant::now(), record.started);
        let rendered = record.render(gap);
        drop(record);
        eprintln!("[native-loss trace] {rendered}");
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.print_once();
        }
    }
}

pub(super) struct Recorder {
    context: Context,
    tasks: JoinSet<()>,
}

impl Recorder {
    pub(super) fn phase(&self, event: &str) {
        self.context.record("fixture", event, None);
    }

    pub(super) fn mark_gate_on(&self) {
        lock(&self.context.shared).gate_on = Some(Instant::now());
    }

    pub(super) async fn begin_heartbeat(&mut self, lag: Arc<AtomicU64>) -> AbortHandle {
        let (ready, armed) = oneshot::channel();
        let handle = self
            .tasks
            .spawn(heartbeat(self.context.clone(), lag, ready));
        armed.await.expect("heartbeat task became ready");
        handle
    }

    pub(super) async fn shutdown(mut self, heartbeat: AbortHandle) {
        heartbeat.abort();
        while self.tasks.join_next().await.is_some() {}
    }
}

#[derive(Clone)]
struct Context {
    shared: Arc<Mutex<Record>>,
    client: Connection,
    server: Connection,
    gate: Arc<NativePacketGate>,
}

impl Context {
    fn record(&self, side: &str, event: &str, stats: Option<FrameCounts>) {
        let observed = Instant::now();
        let entry = Entry {
            seq: 0,
            observed_at_ms: 0,
            since_gate_observed_ms: None,
            side: side.to_owned(),
            local_id: self.local_id(side),
            event: event.to_owned(),
            client_paths: snapshot(&self.client),
            server_paths: snapshot(&self.server),
            gate_counts: format!("{:?}", self.gate.counts()),
            client_close: close_label(&self.client),
            server_close: close_label(&self.server),
            event_stats: stats,
        };
        lock(&self.shared).push(entry, observed);
    }

    fn local_id(&self, side: &str) -> String {
        match side {
            "client" => format!("{:?}", self.client.stable_id()),
            "server" => format!("{:?}", self.server.stable_id()),
            _ => format!(
                "client={:?} server={:?}",
                self.client.stable_id(),
                self.server.stable_id()
            ),
        }
    }

    fn heartbeat_armed(&self, scheduled: Instant) {
        let mut record = lock(&self.shared);
        let started = record.started;
        record.heartbeat.arm(started, scheduled);
    }

    fn heartbeat(&self, scheduled: Instant, actual: Instant, late: Duration) {
        let client = custom_rx(&self.client);
        let server = custom_rx(&self.server);
        let mut record = lock(&self.shared);
        let started = record.started;
        record.heartbeat.observe(started, scheduled, actual, late);
        let at_ms = actual.saturating_duration_since(started).as_millis();
        record.heartbeat.observe_rx(&client, &server, at_ms);
    }
}

type CloseReceipt = Pin<Box<dyn Future<Output = Option<iroh::endpoint::Closed>> + Send + 'static>>;

fn close_receipt(connection: &Connection) -> CloseReceipt {
    let weak = connection.weak_handle();
    let receipt: CloseReceipt = Box::pin(weak.closed());
    receipt
}

async fn observe_close(side: &'static str, context: Context, receipt: CloseReceipt) {
    let event = match receipt.await {
        Some(_) => "close observer receipt",
        None => "close observer receipt lost",
    };
    context.record(side, event, None);
}

async fn observe_paths(side: &'static str, context: Context, mut events: PathEventStream) {
    while let Some(event) = events.next().await {
        match event {
            PathEvent::Opened {
                id, remote_addr, ..
            } => {
                let label = path_event_label("Opened", id, &remote_addr);
                context.record(side, &label, None);
            }
            PathEvent::Selected {
                id, remote_addr, ..
            } => {
                let label = path_event_label("Selected", id, &remote_addr);
                context.record(side, &label, None);
            }
            PathEvent::Closed {
                id,
                remote_addr,
                last_stats,
                ..
            } => {
                let label = path_event_label("Closed", id, &remote_addr);
                let stats = FrameCounts::from_stats(&last_stats);
                context.record(side, &label, Some(stats));
            }
            PathEvent::Lagged { missed, .. } => {
                context.record(side, &format!("path Lagged missed={missed}"), None);
            }
            other => context.record(side, &format!("path event {other:?}"), None),
        }
    }
    context.record(side, "path event stream end", None);
}

async fn heartbeat(context: Context, lag: Arc<AtomicU64>, ready: oneshot::Sender<()>) {
    let mut ready = Some(ready);
    loop {
        let started = Instant::now();
        let scheduled = started + HEARTBEAT;
        context.heartbeat_armed(scheduled);
        if let Some(ready) = ready.take() {
            let _ = ready.send(());
        }
        sleep(HEARTBEAT).await;
        let actual = Instant::now();
        let late = actual.saturating_duration_since(scheduled);
        lag.fetch_max(
            u64::try_from(late.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        context.heartbeat(scheduled, actual, late);
    }
}

fn snapshot(connection: &Connection) -> Vec<PathSnapshot> {
    connection
        .paths()
        .iter()
        .map(|path| {
            let stats = path.stats();
            PathSnapshot {
                id: format!("{:?}", path.id()),
                transport: transport_kind(path.remote_addr()),
                address: transport_address(path.remote_addr()),
                selected: path.is_selected(),
                rtt: format!("{:?}", path.rtt()),
                ping_tx: stats.frame_tx.ping,
                ping_rx: stats.frame_rx.ping,
                ack_tx: stats.frame_tx.acks,
                ack_rx: stats.frame_rx.acks,
            }
        })
        .collect()
}

fn custom_rx(connection: &Connection) -> Vec<(String, u64)> {
    connection
        .paths()
        .iter()
        .filter(|path| matches!(path.remote_addr(), TransportAddr::Custom(_)))
        .map(|path| (format!("{:?}", path.id()), path.stats().frame_rx.ping))
        .collect()
}

fn transport_kind(remote: &TransportAddr) -> &'static str {
    match remote {
        TransportAddr::Ip(_) => "ip",
        TransportAddr::Custom(_) => "custom",
        TransportAddr::Relay(_) => "relay",
        _ => "other",
    }
}

fn transport_address(remote: &TransportAddr) -> Option<String> {
    match remote {
        TransportAddr::Ip(address) => Some(address.to_string()),
        _ => None,
    }
}

fn path_event_label(kind: &str, id: PathId, remote: &TransportAddr) -> String {
    format!(
        "path {kind} id={id:?} transport={} address={}",
        transport_kind(remote),
        transport_address(remote).unwrap_or_else(|| "none".to_owned())
    )
}

fn close_label(connection: &Connection) -> String {
    format!("{:?}", connection.close_reason())
}

struct PathSnapshot {
    id: String,
    transport: &'static str,
    address: Option<String>,
    selected: bool,
    rtt: String,
    ping_tx: u64,
    ping_rx: u64,
    ack_tx: u64,
    ack_rx: u64,
}

impl PathSnapshot {
    fn render(&self) -> String {
        format!(
            concat!(
                "{{\"id\":{},\"transport\":{},\"address\":{},\"selected\":{},",
                "\"rtt\":{},\"ping_tx\":{},\"ping_rx\":{},\"ack_tx\":{},\"ack_rx\":{}}}"
            ),
            json_string(&self.id),
            json_string(self.transport),
            self.address
                .as_deref()
                .map_or_else(|| "null".to_owned(), json_string),
            self.selected,
            json_string(&self.rtt),
            self.ping_tx,
            self.ping_rx,
            self.ack_tx,
            self.ack_rx,
        )
    }
}

struct FrameCounts {
    ping_tx: u64,
    ping_rx: u64,
    ack_tx: u64,
    ack_rx: u64,
    stream_tx: u64,
    stream_rx: u64,
    datagram_tx: u64,
    datagram_rx: u64,
}

impl FrameCounts {
    fn from_stats(stats: &PathStats) -> Self {
        Self {
            ping_tx: stats.frame_tx.ping,
            ping_rx: stats.frame_rx.ping,
            ack_tx: stats.frame_tx.acks,
            ack_rx: stats.frame_rx.acks,
            stream_tx: stats.frame_tx.stream,
            stream_rx: stats.frame_rx.stream,
            datagram_tx: stats.frame_tx.datagram,
            datagram_rx: stats.frame_rx.datagram,
        }
    }

    fn render(&self) -> String {
        format!(
            concat!(
                "{{\"ping_tx\":{},\"ping_rx\":{},\"ack_tx\":{},\"ack_rx\":{},",
                "\"stream_tx\":{},\"stream_rx\":{},\"datagram_tx\":{},\"datagram_rx\":{}}}"
            ),
            self.ping_tx,
            self.ping_rx,
            self.ack_tx,
            self.ack_rx,
            self.stream_tx,
            self.stream_rx,
            self.datagram_tx,
            self.datagram_rx,
        )
    }
}

struct Entry {
    seq: u64,
    observed_at_ms: u128,
    since_gate_observed_ms: Option<u128>,
    side: String,
    local_id: String,
    event: String,
    client_paths: Vec<PathSnapshot>,
    server_paths: Vec<PathSnapshot>,
    gate_counts: String,
    client_close: String,
    server_close: String,
    event_stats: Option<FrameCounts>,
}

impl Entry {
    fn render(&self) -> String {
        format!(
            concat!(
                "{{\"seq\":{},\"observed_at_ms\":{},\"since_gate_observed_ms\":{},",
                "\"side\":{},\"local_connection_id\":{},\"event\":{},",
                "\"client_paths\":[{}],\"server_paths\":[{}],\"gate_counts\":{},",
                "\"client_close\":{},\"server_close\":{},\"event_stats\":{}}}"
            ),
            self.seq,
            self.observed_at_ms,
            option_u128(self.since_gate_observed_ms),
            json_string(&self.side),
            json_string(&self.local_id),
            json_string(&self.event),
            render_paths(&self.client_paths),
            render_paths(&self.server_paths),
            json_string(&self.gate_counts),
            json_string(&self.client_close),
            json_string(&self.server_close),
            self.event_stats
                .as_ref()
                .map_or_else(|| "null".to_owned(), FrameCounts::render),
        )
    }
}

fn render_paths(paths: &[PathSnapshot]) -> String {
    paths
        .iter()
        .map(PathSnapshot::render)
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Clone, Copy)]
struct Sample {
    scheduled_ms: u128,
    actual_ms: u128,
}

impl Sample {
    fn render(&self) -> String {
        format!(
            "{{\"scheduled_ms\":{},\"actual_ms\":{}}}",
            self.scheduled_ms, self.actual_ms
        )
    }
}

#[derive(Default)]
struct Heartbeat {
    wakes: u64,
    last_scheduled_ms: Option<u128>,
    last_actual_ms: Option<u128>,
    max_late_ms: u128,
    samples: Vec<Sample>,
    client_rx: SideRx,
    server_rx: SideRx,
}

impl Heartbeat {
    fn arm(&mut self, started: Instant, scheduled: Instant) {
        self.last_scheduled_ms = Some(scheduled.saturating_duration_since(started).as_millis());
    }

    fn observe(&mut self, started: Instant, scheduled: Instant, actual: Instant, late: Duration) {
        self.wakes += 1;
        let scheduled_ms = scheduled.saturating_duration_since(started).as_millis();
        let actual_ms = actual.saturating_duration_since(started).as_millis();
        self.last_scheduled_ms = Some(scheduled_ms);
        self.last_actual_ms = Some(actual_ms);
        self.max_late_ms = self.max_late_ms.max(late.as_millis());
        self.sample(scheduled_ms, actual_ms);
    }

    fn observe_rx(&mut self, client: &[(String, u64)], server: &[(String, u64)], at_ms: u128) {
        self.client_rx.sample("client", client, at_ms);
        self.server_rx.sample("server", server, at_ms);
    }

    fn sample(&mut self, scheduled_ms: u128, actual_ms: u128) {
        let sample = Sample {
            scheduled_ms,
            actual_ms,
        };
        if self.samples.len() < HEARTBEAT_SAMPLES {
            self.samples.push(sample);
        } else {
            let terminal = HEARTBEAT_SAMPLES - 1;
            self.samples[terminal] = sample;
        }
    }

    fn unfinished_gap(&self, now: Instant, started: Instant) -> Option<u128> {
        let reference = self.last_actual_ms.or(self.last_scheduled_ms)?;
        let now_ms = now.saturating_duration_since(started).as_millis();
        Some(now_ms.saturating_sub(reference))
    }

    fn render(&self, unfinished_gap_ms: Option<u128>) -> String {
        let samples = self
            .samples
            .iter()
            .map(Sample::render)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            concat!(
                "{{\"period_ms\":{},\"wakes\":{},",
                "\"last_scheduled_observed_ms\":{},\"last_actual_observed_ms\":{},",
                "\"max_late_ms\":{},\"unfinished_observed_gap_ms\":{},",
                "\"rx_ping_advance\":{},\"samples\":[{}]}}"
            ),
            HEARTBEAT.as_millis(),
            self.wakes,
            option_u128(self.last_scheduled_ms),
            option_u128(self.last_actual_ms),
            self.max_late_ms,
            option_u128(unfinished_gap_ms),
            rx_json(&self.client_rx, &self.server_rx),
            samples,
        )
    }
}

fn rx_json(client: &SideRx, server: &SideRx) -> String {
    format!(
        "{{\"client\":{},\"server\":{}}}",
        client.render(),
        server.render()
    )
}

#[derive(Default)]
struct SideRx {
    seen: Vec<PathRx>,
    latest: Option<RxAdvance>,
}

struct PathRx {
    id: String,
    count: u64,
}

struct RxAdvance {
    side: &'static str,
    path_id: String,
    rx_ping: u64,
    observed_ms: u128,
}

impl SideRx {
    fn sample(&mut self, side: &'static str, open: &[(String, u64)], at_ms: u128) {
        self.seen
            .retain(|old| open.iter().any(|(id, _)| *id == old.id));
        for (id, count) in open {
            match self.seen.iter().position(|old| old.id == *id) {
                Some(index) => self.advance(side, index, *count, at_ms),
                None => self.remember(id, *count),
            }
        }
    }

    fn advance(&mut self, side: &'static str, index: usize, count: u64, at_ms: u128) {
        let entry = &mut self.seen[index];
        if count > entry.count {
            let path_id = entry.id.clone();
            self.latest = Some(RxAdvance {
                side,
                path_id,
                rx_ping: count,
                observed_ms: at_ms,
            });
        }
        entry.count = count;
    }

    fn remember(&mut self, id: &str, count: u64) {
        let fresh = PathRx {
            id: id.to_owned(),
            count,
        };
        if self.seen.len() < HEARTBEAT_SAMPLES {
            self.seen.push(fresh);
        } else {
            let terminal = HEARTBEAT_SAMPLES - 1;
            self.seen[terminal] = fresh;
        }
    }

    fn render(&self) -> String {
        self.latest
            .as_ref()
            .map_or_else(|| "null".to_owned(), RxAdvance::render)
    }
}

impl RxAdvance {
    fn render(&self) -> String {
        format!(
            "{{\"side\":{},\"path_id\":{},\"rx_ping\":{},\"observed_ms\":{}}}",
            json_string(self.side),
            json_string(&self.path_id),
            self.rx_ping,
            self.observed_ms,
        )
    }
}

struct Record {
    test: &'static str,
    started: Instant,
    gate_on: Option<Instant>,
    capacity: usize,
    next_seq: u64,
    dropped: u64,
    printed: bool,
    heartbeat: Heartbeat,
    entries: Vec<Entry>,
}

impl Record {
    fn new(test: &'static str, capacity: usize, started: Instant) -> Self {
        assert!(capacity >= 2, "trace needs first and terminal slots");
        Self {
            test,
            started,
            gate_on: None,
            capacity,
            next_seq: 0,
            dropped: 0,
            printed: false,
            heartbeat: Heartbeat::default(),
            entries: Vec::new(),
        }
    }

    fn push(&mut self, mut entry: Entry, observed: Instant) {
        entry.seq = self.next_seq;
        self.next_seq += 1;
        entry.observed_at_ms = observed.saturating_duration_since(self.started).as_millis();
        entry.since_gate_observed_ms = self
            .gate_on
            .map(|gate| observed.saturating_duration_since(gate).as_millis());
        if self.entries.len() < self.capacity {
            self.entries.push(entry);
        } else {
            self.dropped += 1;
            let terminal = self.capacity - 1;
            self.entries[terminal] = entry;
        }
    }

    fn render(&self, unfinished_gap_ms: Option<u128>) -> String {
        let entries = self
            .entries
            .iter()
            .map(Entry::render)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            concat!(
                "{{\"test\":{},\"capacity\":{},\"dropped\":{},",
                "\"gate_on_observed\":{},\"entries\":[{}],\"heartbeat\":{}}}"
            ),
            json_string(self.test),
            self.capacity,
            self.dropped,
            self.gate_on.is_some(),
            entries,
            self.heartbeat.render(unfinished_gap_ms),
        )
    }
}

fn lock(state: &Mutex<Record>) -> MutexGuard<'_, Record> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn option_u128(value: Option<u128>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| value.to_string())
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
#[path = "negotiation_trace_tests.rs"]
mod tests;
